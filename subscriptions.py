"""Stable, revocable per-client subscription links.

State stores only SHA-256 digests of issued tokens, a server secret and a
monotonic generation counter. The token itself is re-derived from those values
so the panel can show the same link again without ever persisting it.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import datetime, timezone
from ipaddress import ip_address
from urllib.parse import quote

import backend as b

PREFIX = "sst_"
PATH_PREFIX = "/s/"
TOKEN_RE = re.compile(r"sst_[A-Za-z0-9_-]{43}")
HOST_RE = re.compile(r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::[0-9]{1,5})?")
SECRET_RE = re.compile(r"[0-9a-f]{64}")
FILE = "subscriptions.json"
VERSION = 1
DEFAULT_DNS = ("1.1.1.1", "1.0.0.1")
_CONTEXT = "saturn-subscription-v1"


class SubscriptionError(ValueError):
    """The subscription store or a subscription setting is invalid."""


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def storage_path():
    return b.STATE / FILE


def token_digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def derive_token(secret, record_id, generation):
    """Derive the opaque token from server-side state only."""
    raw = hmac.new(bytes.fromhex(secret), f"{_CONTEXT}:{record_id}:{generation}".encode("ascii"),
                   hashlib.sha256).digest()
    return PREFIX + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def redact(text):
    """Remove subscription tokens and connection links from free-form text."""
    if not isinstance(text, str):
        return text
    text = TOKEN_RE.sub("sst_[redacted]", text)
    return re.sub(r"saturn://[^\s\"'<>]+", "saturn://[redacted]", text)


def _read():
    path = storage_path()
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {"version": VERSION, "secret": "", "clients": {}}
    if not raw.strip():
        return {"version": VERSION, "secret": "", "clients": {}}
    try:
        data = json.loads(raw)
    except ValueError as error:
        raise SubscriptionError("The subscription store is unreadable.") from error
    if (not isinstance(data, dict) or not isinstance(data.get("clients", {}), dict)):
        raise SubscriptionError("The subscription store is invalid.")
    data.setdefault("clients", {})
    return data


def _write(data):
    path = storage_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    b.atomic(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _secret(data):
    secret = data.get("secret")
    if isinstance(secret, str) and SECRET_RE.fullmatch(secret):
        return secret
    if any(isinstance(record, dict) and record.get("token_hash") for record in data["clients"].values()):
        raise SubscriptionError("The subscription secret is missing or invalid.")
    secret = secrets.token_hex(32)
    data["secret"] = secret
    return secret


def _record(data, username):
    record = data["clients"].get(username)
    if record is None:
        return None
    if (not isinstance(record, dict) or not isinstance(record.get("id"), str)
            or not re.fullmatch(r"[0-9a-f]{32}", record["id"])
            or type(record.get("generation")) is not int or record["generation"] < 1):
        raise SubscriptionError("The subscription record is invalid.")
    return record


def issue(username):
    """Return the client's active token, creating one when needed."""
    if not isinstance(username, str) or not username:
        raise SubscriptionError("A client name is required.")
    with b.LOCK:
        data = _read()
        dirty = not data.get("secret")
        secret = _secret(data)
        record = data["clients"].get(username)
        if record is None:
            record = {"id": secrets.token_hex(16), "generation": 1, "token_hash": "",
                      "created_at": _now(), "revoked_at": ""}
            data["clients"][username] = record
            dirty = True
        else:
            record = _record(data, username)
        token = derive_token(secret, record["id"], record["generation"])
        digest = token_digest(token)
        if record.get("token_hash") != digest:
            record["token_hash"] = digest
            record["created_at"] = record.get("created_at") or _now()
            record["revoked_at"] = ""
            dirty = True
        if dirty:
            _write(data)
        return token


def peek(username):
    """Return the active token without creating one, or None."""
    with b.LOCK:
        try:
            data = _read()
            record = _record(data, username)
        except SubscriptionError:
            return None
        if record is None or not record.get("token_hash"):
            return None
        secret = data.get("secret")
        if not isinstance(secret, str) or not SECRET_RE.fullmatch(secret):
            return None
        token = derive_token(secret, record["id"], record["generation"])
        return token if hmac.compare_digest(token_digest(token), str(record["token_hash"])) else None


def resolve(token):
    """Map a presented token to its client record; unknown tokens return None."""
    if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
        return None
    digest = token_digest(token)
    with b.LOCK:
        try:
            data = _read()
        except SubscriptionError:
            return None
        for username, record in data["clients"].items():
            if not isinstance(record, dict):
                continue
            stored = record.get("token_hash")
            if isinstance(stored, str) and SECRET_RE.fullmatch(stored) and hmac.compare_digest(stored, digest):
                return {"username": username, "created_at": record.get("created_at", ""),
                        "generation": record.get("generation", 1)}
        return None


def revoke(username):
    """Permanently invalidate the client's current token. Returns True if one was active."""
    with b.LOCK:
        data = _read()
        record = _record(data, username)
        if record is None or not record.get("token_hash"):
            return False
        record["generation"] += 1
        record["token_hash"] = ""
        record["revoked_at"] = _now()
        _write(data)
        return True


def remove(username):
    with b.LOCK:
        data = _read()
        if username in data["clients"]:
            del data["clients"][username]
            _write(data)
            return True
        return False


def rename(old, new):
    """Keep the client's token and generation when the username changes."""
    if old == new:
        return
    with b.LOCK:
        data = _read()
        record = data["clients"].get(old)
        if record is None:
            return
        _record(data, old)
        data["clients"].pop(old, None)
        data["clients"][new] = record
        _write(data)


def sync(usernames):
    """Drop records for clients that no longer exist. Returns removed names."""
    keep = set(usernames)
    with b.LOCK:
        data = _read()
        stale = [name for name in data["clients"] if name not in keep]
        if stale:
            for name in stale:
                del data["clients"][name]
            _write(data)
        return stale


def https_origin(scheme, host):
    """Return the HTTPS origin for a request host, or None when unsuitable.

    The panel must really be reached over HTTPS: plain HTTP never yields a share
    link. Loopback hosts are accepted on an HTTPS origin only (for example a
    local Caddy with an internal CA behind a test or an SSH tunnel).
    """
    if scheme != "https" or not isinstance(host, str) or not HOST_RE.fullmatch(host):
        return None
    if host.startswith("["):
        hostname = host[1:host.index("]")]
    else:
        hostname = host.split(":", 1)[0]
    hostname = hostname.lower().rstrip(".")
    if not hostname:
        return None
    try:
        address = ip_address(hostname)
    except ValueError:
        pass
    else:
        if address.is_unspecified:
            return None
    return f"https://{host}"


def deep_link(share_url, name):
    """Build the saturn:// deep link understood by Saturn v1.0 clients."""
    return "saturn://v1?sub=" + quote(share_url, safe="") + "#" + quote(name.strip(), safe="")


def document(name, addresses, sni, pin_sha256, device_key, has_ipv6=True, dns=None):
    """Build the JSON subscription document (C# SubscriptionDocument v1)."""
    if not isinstance(name, str) or not name:
        raise SubscriptionError("A client name is required.")
    addresses = [item.strip() for item in addresses if isinstance(item, str) and item.strip()]
    if not addresses:
        raise SubscriptionError("Set the public export address in Settings.")
    if not isinstance(sni, str) or not sni:
        raise SubscriptionError("Configure a VPN TLS hostname.")
    if pin_sha256 is not None and not SECRET_RE.fullmatch(pin_sha256):
        raise SubscriptionError("The certificate pin is invalid.")
    if not isinstance(device_key, str) or not SECRET_RE.fullmatch(device_key):
        raise SubscriptionError("The client key is unavailable.")
    return {
        "version": 1,
        "name": name,
        "addresses": addresses,
        "sni": sni,
        "pin_sha256": pin_sha256,
        "device_key": device_key,
        "transport": "auto",
        "stealth": True,
        "padding": True,
        "has_ipv6": bool(has_ipv6),
        "dns": [item for item in (dns or DEFAULT_DNS) if isinstance(item, str) and item],
    }

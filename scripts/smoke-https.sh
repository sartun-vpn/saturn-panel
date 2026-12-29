#!/usr/bin/env bash
# HTTPS smoke test: panel behind Caddy (tls internal) with a real invite/subscription link flow.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -e /opt/saturn || -e /etc/saturn/vpn.toml ]] || systemctl cat saturn.service saturn-endpoint.service >/dev/null 2>&1; then
    echo "Run this HTTPS test on a fresh VM or CI runner." >&2
    exit 1
fi
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

echo "== Installing Caddy and the panel behind it (--external-proxy)"
sudo apt-get update -qq
sudo apt-get install -y -qq caddy
sudo bash install.sh --source "$PWD" --external-proxy >"$work/install.log" 2>&1 || {
    sed '/^saturn .* | .* | /d' "$work/install.log" >&2
    exit 1
}
sudo tee /etc/caddy/Caddyfile >/dev/null <<'CADDY'
{
    skip_install_trust
    auto_https disable_redirects
}

localhost {
    bind 127.0.0.1 ::1
    tls internal
    reverse_proxy 127.0.0.1:8080
}
CADDY
sudo chmod 0644 /etc/caddy/Caddyfile
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
if ! sudo systemctl restart caddy.service; then
    sudo systemctl status caddy.service --no-pager || true
    sudo journalctl -u caddy.service -n 50 --no-pager || true
    sudo ss -ltnp || true
    exit 1
fi
for _ in {1..30}; do
    if sudo test -s /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt; then break; fi
    sleep 1
done
sudo cat /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt >"$work/root.crt"
sudo cat /root/saturn-signin.txt >"$work/signin.txt"

echo "== Creating the first node headlessly (localhost behind Caddy internal TLS)"
sudo -u saturn env SATURN_STATE=/var/lib/saturn SATURN_REQUIRE_HTTPS=1 \
    /opt/saturn/venv/bin/python /opt/saturn/app.py --bootstrap-node \
    --hostname localhost --bind 127.0.0.1 --port 8443 --username owner \
    --public-address 127.0.0.1:8443 --public-url https://localhost >"$work/node.txt"
grep -Fq 'client=owner' "$work/node.txt"
grep -Fq 'share_url=https://localhost/s/sst_' "$work/node.txt"
grep -Fq 'deep_link=saturn://v1?sub=https%3A%2F%2Flocalhost%2Fs%2Fsst_' "$work/node.txt"
systemctl is-active --quiet saturn-endpoint.service
node_token=$(sed -n 's#^share_url=.*/s/\(sst_[A-Za-z0-9_-]*\)$#\1#p' "$work/node.txt")
test -n "$node_token"
node_digest=$(printf '%s' "$node_token" | sha256sum | awk '{print $1}')
sudo grep -Fq -- "\"token_hash\": \"$node_digest\"" /var/lib/saturn/subscriptions.json
if sudo grep -Fq -- "$node_token" /var/lib/saturn/subscriptions.json; then
    echo "The subscription store contains the open token instead of its digest." >&2
    exit 1
fi

echo "== Checking the endpoint admin API /health over the loopback metrics listener"
metrics_address=$(sudo -u saturn /opt/saturn/venv/bin/python -c \
    'import sys; sys.path.insert(0, "/opt/saturn"); import backend; print(backend.endpoint_metrics_address() or "")')
test -n "$metrics_address"
curl -fsS --noproxy '*' "http://$metrics_address/health" -o "$work/health.json"
python3 - "$work/health.json" <<'PY'
import json
import sys

health = json.load(open(sys.argv[1], encoding="utf-8"))
assert health.get("status") == "ok", health
PY

echo "== Signing in over HTTPS, exporting owner, fetching the share link anonymously and revoking it"
python3 - "$work" <<'PY'
import html
import json
import re
import ssl
import sys
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlencode, urlparse
from urllib.request import HTTPSHandler, HTTPCookieProcessor, ProxyHandler, Request, build_opener

work = Path(sys.argv[1])
password = re.search(r"^saturn /saturn \| admin \| (\S+)$", (work / "signin.txt").read_text(encoding="utf-8"), re.M)[1]
context = ssl.create_default_context(cafile=str(work / "root.crt"))
admin = build_opener(ProxyHandler({}), HTTPSHandler(context=context), HTTPCookieProcessor(CookieJar()))
anonymous = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
base = "https://localhost/saturn"

# 1. Sign in through Caddy; keep the existing Secure/HttpOnly/SameSite cookie checks.
with admin.open(base + "/login", timeout=20) as response:
    page = response.read().decode()
    cookie = response.headers.get("Set-Cookie", "")
assert all(flag in cookie for flag in ("Secure", "HttpOnly", "SameSite=Strict")), cookie
csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]
body = urlencode({"csrf": csrf, "username": "admin", "password": password}).encode()
with admin.open(base + "/login", body, timeout=20) as response:
    assert "Dashboard" in response.read().decode()

# 2. Export owner as an invite link: the page must offer the share link, not only the direct key link.
with admin.open(base + "/clients", timeout=20) as response:
    clients_page = response.read().decode()
assert "owner" in clients_page
csrf = re.search(r'name="csrf" value="([^"]+)"', clients_page)[1]
export_body = urlencode({"csrf": csrf, "username": "owner", "address": "127.0.0.1:8443",
                         "format": "deeplink"}).encode()
with admin.open(base + "/export", export_body, timeout=60) as response:
    export_page = response.read().decode()
match = re.search(r"https://localhost/s/sst_[A-Za-z0-9_-]{43}", export_page)
assert match, "The HTTPS export page did not include a share link"
share_url = match.group()
token = share_url.rsplit("/", 1)[1]
(work / "token.txt").write_text(token, encoding="utf-8")
assert 'id="invite-value"' in export_page and "Open in Saturn" in export_page and "Revoke link" in export_page
assert "HTTPS required for one-click links" not in export_page
direct_text = html.unescape(re.search(r'<textarea id="export-value"[^>]*>(.*?)</textarea>', export_page, re.S)[1])
assert direct_text.startswith("saturn://v1?"), "The direct link fallback is missing"
direct = parse_qs(urlparse(direct_text).query)
assert direct["addr"] == ["127.0.0.1:8443"], direct.get("addr")
assert direct["sni"] == ["localhost"], direct.get("sni")
assert re.fullmatch(r"[0-9a-f]{64}", direct["pin"][0]) and re.fullmatch(r"[0-9a-f]{64}", direct["key"][0])

# 3a. Browser request without cookies: invitation page, deep link, QR, Copy, no private key.
html_request = Request(share_url, headers={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"})
with anonymous.open(html_request, timeout=20) as response:
    assert response.status == 200
    assert response.headers["Content-Type"].startswith("text/html")
    invite_headers = response.headers
    invite_page = response.read().decode()
assert "Open in Saturn" in invite_page
deep_link = "saturn://v1?sub=" + quote(share_url, safe="") + "#owner"
assert f'href="{deep_link}"' in invite_page
assert "<svg" in invite_page and 'class="qr-figure"' in invite_page
assert 'id="copy-link"' in invite_page and ">Copy<" in invite_page
assert "key=" not in invite_page
assert direct["key"][0] not in invite_page
assert invite_headers["Cache-Control"] == "no-store"
assert invite_headers["Referrer-Policy"] == "no-referrer"
assert invite_headers["X-Robots-Tag"] == "noindex, nofollow"
assert invite_headers["X-Content-Type-Options"] == "nosniff"
assert "default-src 'none'" in invite_headers["Content-Security-Policy"]

# 3b. Saturn client request without cookies: subscription JSON matching the direct export/config.
json_request = Request(share_url, headers={"Accept": "application/json"})
with anonymous.open(json_request, timeout=20) as response:
    assert response.status == 200
    assert response.headers["Content-Type"].startswith("application/json")
    assert response.headers["Cache-Control"] == "no-store"
    payload = json.loads(response.read())
assert set(payload) == {"version", "name", "addresses", "sni", "pin_sha256", "device_key",
                        "transport", "stealth", "padding", "has_ipv6", "dns"}
assert payload["version"] == 1 and payload["name"] == "owner"
assert payload["addresses"] == direct["addr"], payload["addresses"]
assert payload["sni"] == direct["sni"][0] == "localhost"
assert payload["pin_sha256"] == direct["pin"][0]
assert payload["device_key"] == direct["key"][0]
assert payload["transport"] == "auto" and payload["stealth"] is True and payload["padding"] is True
assert isinstance(payload["has_ipv6"], bool) and isinstance(payload["dns"], list) and payload["dns"]
assert "enroll_grant" not in payload

# 4. Revoking the link invalidates it for browsers and clients alike.
revoke_body = urlencode({"csrf": csrf, "username": "owner"}).encode()
with admin.open(base + "/clients/revoke-link", revoke_body, timeout=20) as response:
    assert "Invite link revoked" in response.read().decode()
for accept in ("text/html", "application/json"):
    try:
        anonymous.open(Request(share_url, headers={"Accept": accept}), timeout=20)
    except HTTPError as error:
        assert error.code == 404, error.code
        assert token not in error.read().decode()
    else:
        raise AssertionError("A revoked share link still answered with HTTP 200")
print("HTTPS invite flow OK: export, invite page, JSON subscription, revocation")
PY

echo "== Verifying that the full token never reached the journal or state files"
token=$(cat "$work/token.txt")
rm -f -- "$work/token.txt"
test "$token" = "$node_token"
if sudo journalctl -u saturn.service --no-pager --output=cat 2>/dev/null | grep -Fq -- "$token"; then
    echo "The full subscription token leaked into the saturn.service journal." >&2
    exit 1
fi
if sudo grep -Fq -- "$token" /var/lib/saturn/activity.jsonl; then
    echo "The full subscription token leaked into activity.jsonl." >&2
    exit 1
fi
if sudo grep -Fq -- "$token" /var/lib/saturn/subscriptions.json; then
    echo "The subscription store contains the open token instead of its digest." >&2
    exit 1
fi
sudo grep -Fq -- "revoke_link" /var/lib/saturn/activity.jsonl
sudo grep -Fq -- '"token_hash": ""' /var/lib/saturn/subscriptions.json
echo "HTTPS share-link flow through Caddy passed (export, invite page, JSON, revoke, no token leaks)."

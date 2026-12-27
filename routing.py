"""Compile the panel's ordered routing rules into an Xray configuration."""
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import tomlkit

ROUTER_ADDRESS = "127.0.0.1:19080"
FIRST_CASCADE_PORT = 19100
DEFAULT_ROUTING = {"enabled": False, "domainStrategy": "IPIfNonMatch",
                   "default": "direct", "outbounds": [], "rules": []}

def compile_routing(spec):
    if not isinstance(spec, dict) or type(spec.get("enabled")) is not bool:
        raise ValueError("Set enabled to true or false in the routing configuration.")
    strategy = spec.get("domainStrategy")
    if strategy not in ("AsIs", "IPIfNonMatch", "IPOnDemand"):
        raise ValueError("Unknown DNS strategy.")
    if not all(isinstance(spec.get(key), list) for key in ("outbounds", "rules")):
        raise ValueError("Outbounds and rules must be arrays.")

    outbounds = {"direct": {"tag": "direct", "protocol": "freedom"},
                 "block": {"tag": "block", "protocol": "blackhole"}}
    cascades = {}
    for outbound in spec["outbounds"]:
        if not isinstance(outbound, dict):
            raise ValueError("Each outbound must be an object.")
        tag, protocol = outbound.get("tag"), outbound.get("protocol")
        if not isinstance(tag, str) or not re.fullmatch(r"[\w.-]{1,64}", tag, re.ASCII) or tag in outbounds:
            raise ValueError("Outbound names must be unique (A–Z, 0–9, _, ., -).")
        if protocol == "saturn":
            if len(cascades) >= 32:
                raise ValueError("Up to 32 cascades are supported.")
            port = FIRST_CASCADE_PORT + len(cascades)
            client = saturn_cascade_client(tag, outbound, port)
            cascades[port] = client
            outbounds[tag] = {"tag": tag, "protocol": "socks", "settings": {
                "servers": [{"address": "127.0.0.1", "port": port}]}}
        else:
            if not isinstance(protocol, str) or not re.fullmatch(r"[a-z0-9_-]+", protocol):
                raise ValueError(f"{tag}: specify an Xray protocol.")
            outbounds[tag] = outbound

    default = spec.get("default")
    if not isinstance(default, str) or default not in outbounds:
        raise ValueError("Select an existing default outbound.")
    rules = []
    for rule in spec["rules"]:
        if (not isinstance(rule, dict) or not isinstance(rule.get("outboundTag"), str)
                or rule["outboundTag"] not in outbounds):
            raise ValueError("Each rule must reference an existing outbound.")
        if not any(value for key, value in rule.items() if key not in ("type", "outboundTag")):
            raise ValueError("Each rule needs at least one condition.")
        rules.append({**rule, "type": "field"})
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "saturn", "listen": "127.0.0.1",
                      "port": int(ROUTER_ADDRESS.rsplit(":", 1)[1]), "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"},
                      "sniffing": {"enabled": True, "routeOnly": True,
                                   "destOverride": ["http", "tls", "quic"]}}],
        "outbounds": [outbounds[default], *(v for k, v in outbounds.items() if k != default)],
        "routing": {"domainStrategy": strategy, "rules": rules},
    }, cascades

def _cascade_server(tag, server):
    if not isinstance(server, dict):
        raise ValueError(f"{tag}: provide a Saturn server configuration.")
    addresses = server.get("addresses")
    if (not isinstance(addresses, list) or not addresses
            or not all(isinstance(address, str) and address.strip() for address in addresses)):
        raise ValueError(f"{tag}: provide Saturn server addresses.")
    sni = server.get("sni")
    if not isinstance(sni, str) or not sni.strip():
        raise ValueError(f"{tag}: provide a Saturn TLS hostname (sni).")
    device_key = server.get("device_key")
    enroll_grant = server.get("enroll_grant")
    if not (isinstance(device_key, str) and device_key.strip()) and not (
            isinstance(enroll_grant, str) and enroll_grant.strip()):
        raise ValueError(f"{tag}: provide a Saturn device_key or enroll_grant.")
    transport = server.get("transport", "auto")
    if transport not in ("auto", "quic", "tcp"):
        raise ValueError(f"{tag}: Saturn transport must be auto, quic, or tcp.")
    pin = server.get("pin_sha256")
    if pin is not None and (not isinstance(pin, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", pin.strip())):
        raise ValueError(f"{tag}: Saturn pin_sha256 must be 64 hex characters.")
    normalized = tomlkit.table()
    normalized["addresses"] = [address.strip() for address in addresses]
    normalized["sni"] = sni.strip()
    if isinstance(pin, str) and pin.strip():
        normalized["pin_sha256"] = pin.strip().lower()
    if isinstance(device_key, str) and device_key.strip():
        normalized["device_key"] = device_key.strip().lower()
    if isinstance(enroll_grant, str) and enroll_grant.strip():
        normalized["enroll_grant"] = enroll_grant.strip()
    normalized["transport"] = transport
    for key in ("stealth", "padding"):
        value = server.get(key, True)
        if not isinstance(value, bool):
            raise ValueError(f"{tag}: Saturn {key} must be true or false.")
        normalized[key] = value
    for key in ("keepalive_secs", "idle_timeout_secs"):
        if key in server:
            value = server[key]
            if type(value) is not int or value < 1:
                raise ValueError(f"{tag}: Saturn {key} must be a positive integer.")
            normalized[key] = value
    return normalized


def saturn_cascade_client(tag, outbound, port):
    """Build a Saturn Client v1.0 TOML config whose SOCKS5 listener uses ``port``."""
    if "endpoint" in outbound:
        client = tomlkit.document()
        client["server"] = _cascade_server(tag, outbound["endpoint"])
    else:
        raw = outbound.get("config")
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"{tag}: provide Saturn connection settings.")
        try:
            client = tomlkit.parse(raw)
        except Exception as error:
            raise ValueError(f"{tag}: Saturn client TOML could not be parsed.") from error
        if not isinstance(client, dict) or "server" not in client:
            raise ValueError(f"{tag}: Saturn client TOML needs a [server] table.")
        client["server"] = _cascade_server(tag, client["server"])
    listener = client.get("listener")
    if not isinstance(listener, dict):
        listener = tomlkit.table()
        client["listener"] = listener
    socks = listener.get("socks")
    if not isinstance(socks, dict):
        socks = tomlkit.table()
        listener["socks"] = socks
    socks["enabled"] = True
    socks["enable_udp"] = True
    socks["listen"] = f"127.0.0.1:{port}"
    listener.pop("tun", None)
    return tomlkit.dumps(client)


def xray_env(assets):
    return {**os.environ, "XRAY_LOCATION_ASSET": str(assets)}

def wait_listener(port, process, timeout=12):
    deadline = time.monotonic() + timeout
    while process.poll() is None and time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.15)
    raise RuntimeError(f"The local SOCKS5 listener on port {port} failed to start.")

def run_router(state, xray, client_binary):
    spec = json.loads((state / "routing.json").read_text(encoding="utf-8"))
    config, cascades = compile_routing(spec)
    if not spec["enabled"]:
        raise RuntimeError("Routing is disabled.")
    processes = {}
    env = xray_env(state / "geo")

    def stop(*_):
        sys.exit(0)

    def start(port, identifier, *args):
        if env.get("JOURNAL_STREAM"):
            args = ("/usr/bin/systemd-cat", f"--identifier={identifier}", "--stderr-priority=err", *args)
        processes[port] = subprocess.Popen(args, cwd=state, env=env)

    signal.signal(signal.SIGTERM, stop)
    with tempfile.TemporaryDirectory(dir=state) as directory:
        work = Path(directory)
        try:
            for port, data in cascades.items():
                path = work / f"cascade-{port}.toml"
                path.write_text(data, encoding="utf-8")
                start(port, "saturn-cascade", client_binary, "--config", str(path))
            path = work / "xray.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            start(int(ROUTER_ADDRESS.rsplit(":", 1)[1]), "saturn-xray", xray, "run", "-c", str(path))
            deadline = time.monotonic() + 50
            for port, process in processes.items():
                wait_listener(port, process, max(0, deadline - time.monotonic()))
            if address := os.environ.get("NOTIFY_SOCKET"):
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
                    notify.sendto(b"READY=1", "\0" + address[1:] if address.startswith("@") else address)
            while all(process.poll() is None for process in processes.values()):
                time.sleep(0.5)
            raise RuntimeError("An Xray or Saturn Client process exited.")
        finally:
            for process in processes.values():
                if process.poll() is None:
                    process.terminate()
            deadline = time.monotonic() + 3
            for process in processes.values():
                try:
                    process.wait(timeout=max(0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

if __name__ == "__main__":
    run_router(Path(sys.argv[1]).resolve(), *sys.argv[2:])

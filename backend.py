"""Saturn files, native export, and systemd integration."""
import hashlib
import json
from http.client import HTTPConnection, HTTPException
from ipaddress import ip_address
import os
import re
import shutil
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import RLock

import tomlkit

import ed25519_util

try:
    import fcntl
except ImportError:
    fcntl = None

from routing import DEFAULT_ROUTING, ROUTER_ADDRESS, compile_routing, xray_env

LOCK = RLock()
ROUTER_FORWARD = {"socks5": {"address": ROUTER_ADDRESS, "extended_auth": False}}
STATE = Path(os.environ.get("SATURN_STATE", ".saturn")).resolve()
CONFIG = Path(os.environ.get("SATURN_CONFIG", "/etc/saturn")).resolve()
ENDPOINT = os.environ.get("SATURN_ENDPOINT", "/opt/saturn/saturn-server")
XRAY = os.environ.get("SATURN_XRAY", "/opt/saturn/xray/xray")
VPN, HOSTS, ROUTING = CONFIG / "vpn.toml", CONFIG / "hosts.toml", STATE / "routing.json"
SERVER_TOML, DEVICES_TOML = CONFIG / "server.toml", CONFIG / "devices.toml"
LAUNCH = STATE / "endpoint.json"
GEO = STATE / "geo"
GEOFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}\.dat")
ENDPOINT_UNIT, ROUTER_UNIT = "saturn-endpoint.service", "saturn-router.service"
SYSTEMCTL = os.environ.get("SATURN_SYSTEMCTL", "/usr/bin/systemctl")

@contextmanager
def configuration_change(blocking=True):
    with LOCK:
        if fcntl is None:
            yield True
        else:
            with (STATE / ".configuration.lock").open("ab") as lock:
                flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    fcntl.flock(lock, flags)
                except BlockingIOError:
                    yield False
                    return
                yield True

def read(path, default=None):
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        if default is None:
            raise
        return default

def atomic(path, data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as file:
        temporary = Path(file.name)
        try:
            if isinstance(data, bytes):
                file.write(data)
            else:
                shutil.copyfileobj(data, file, length=128 * 1024)
            file.close()
            temporary.replace(path)
        finally:
            file.close()
            temporary.unlink(missing_ok=True)

def write_json(path, value):
    atomic(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")

def command(args, **kwargs):
    result = subprocess.run(args, text=True, encoding="utf-8", errors="replace",
                            capture_output=True, timeout=kwargs.pop("timeout", 20), **kwargs)
    if result.returncode:
        message = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(message[-2500:] or f"Command exited with code {result.returncode}.")
    return result.stdout

def service(action, unit):
    command(["/usr/bin/sudo", "-n", SYSTEMCTL, action, unit], timeout=90)

def service_state(unit):
    try:
        return command([SYSTEMCTL, "is-active", unit], timeout=3).strip()
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        return "inactive"

def service_states(units):
    """Query several units in one systemctl call, falling back to separate calls."""
    units = list(dict.fromkeys(units))
    try:
        result = subprocess.run([SYSTEMCTL, "is-active", *units], text=True, encoding="utf-8",
                                errors="replace", capture_output=True, timeout=3, check=False)
        states = result.stdout.splitlines()
        if len(states) == len(units):
            return dict(zip(units, (state.strip() for state in states)))
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {unit: service_state(unit) for unit in units}

def endpoint_metrics_address(vpn=None):
    """Return the configured loopback metrics/admin address, if any."""
    if vpn is None:
        try:
            vpn = tomlkit.parse(read(VPN, ""))
        except Exception:
            return None
    metrics = vpn.get("metrics") if isinstance(vpn, dict) else None
    address = metrics.get("address") if isinstance(metrics, dict) else None
    if not isinstance(address, str) or not address.strip():
        return None
    return address.strip()


def verify_endpoint_config():
    """Let saturn-server validate the generated server.toml before a restart."""
    executable = Path(ENDPOINT)
    if not executable.is_file():
        return
    config = CONFIG / SERVER_TOML.name
    try:
        output = command([str(executable), "check-config", "--config", str(config)], timeout=15)
    except RuntimeError as error:
        raise RuntimeError(f"Saturn rejected the generated configuration: {error}") from error
    if "ok:" not in output:
        raise RuntimeError("Saturn did not confirm the generated configuration.")


def endpoint_health(vpn=None, timeout=5.0):
    """Query the endpoint admin API /health. Returns None when metrics are not configured."""
    address = endpoint_metrics_address(vpn)
    if not address:
        return None
    host, separator, port = address.rpartition(":")
    if not separator or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise RuntimeError(f"The endpoint metrics address {address!r} is invalid.")
    host = host.strip("[]")
    host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
    try:
        ip_address(host)
    except ValueError as error:
        raise RuntimeError(f"The endpoint metrics address {address!r} is invalid.") from error
    deadline = time.monotonic() + timeout
    problem = "no response"
    while True:
        connection = HTTPConnection(host, int(port), timeout=0.5)
        try:
            connection.request("GET", "/health", headers={"Connection": "close"})
            with connection.getresponse() as response:
                payload = response.read(65537)
            if response.status == 200 and len(payload) <= 65536:
                try:
                    data = json.loads(payload)
                except ValueError:
                    data = None
                if isinstance(data, dict) and data.get("status") == "ok":
                    return data
                problem = "unexpected health response"
            else:
                problem = f"HTTP {response.status}"
        except (OSError, HTTPException, ValueError) as error:
            problem = str(error) or error.__class__.__name__
        finally:
            connection.close()
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Saturn Endpoint health check failed at {address}: {problem}.")
        time.sleep(0.25)


def active_endpoint(vpn=None):
    args = [SYSTEMCTL, "show", "-p", "MainPID", "-p", "ActiveState", ENDPOINT_UNIT]
    initial = set(command(args, timeout=3).splitlines())
    if "ActiveState=active" in initial and any(re.fullmatch(r"MainPID=[1-9][0-9]*", item) for item in initial):
        time.sleep(2)
        if initial == set(command(args, timeout=3).splitlines()):
            target = vpn
            if target is None:
                try:
                    target = tomlkit.parse(read(VPN, ""))
                except (OSError, ValueError):
                    target = {}
            if target and endpoint_metrics_address(target):
                return endpoint_health(target)
            return None
    raise RuntimeError("Saturn Endpoint exited during startup. Check journalctl -u saturn-endpoint.service.")

def managed_path(value, fallback):
    if not isinstance(value if value is not None else fallback, str):
        raise ValueError("The configuration path must be a string.")
    path = (CONFIG / (value or fallback)).resolve()
    if not path.is_relative_to(CONFIG) or path in (CONFIG, VPN, HOSTS):
        raise ValueError("Client credentials and connection filter files must be inside the Saturn configuration directory.")
    return path

def related(vpn):
    credentials = managed_path(vpn.get("credentials_file"), "credentials.toml")
    rules = managed_path(vpn.get("rules_file"), "rules.toml")
    if credentials == rules:
        raise ValueError("Client credentials and connection filters must use separate files.")
    return credentials, rules

def clients(document):
    entries = document.get("client", [])
    if not isinstance(entries, list):
        raise ValueError("Use a separate [[client]] table for each client.")
    names = set()
    for entry in entries:
        if (not isinstance(entry, dict) or not all(isinstance(entry.get(key), str) and entry[key]
                                                  for key in ("username", "password"))):
            raise ValueError("Each client must have a username and password.")
        if entry["username"] in names:
            raise ValueError("Client usernames must be unique.")
        names.add(entry["username"])
    return entries

def loopback(vpn):
    try:
        host, port = vpn.get("listen_address", "").rsplit(":", 1)
        return port.isascii() and port.isdecimal() and ip_address(host.strip("[]")).is_loopback
    except (AttributeError, ValueError):
        return False

def configured_clients(vpn, raw=None):
    if not vpn.get("credentials_file"):
        return []
    return clients(tomlkit.parse(read(related(vpn)[0], "") if raw is None else raw))

def check_clients(vpn, raw=None):
    if not configured_clients(vpn, raw) and not loopback(vpn):
        raise ValueError("An endpoint listening outside loopback requires credentials_file and at least one client.")

def load_routing():
    return json.loads(read(ROUTING, json.dumps(DEFAULT_ROUTING)))

def launch_options():
    return json.loads(read(LAUNCH, "{}"))

def _validated_logfile(value):
    log_dir = (STATE / "logs").resolve()
    raw = value.strip()
    if any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise ValueError("Invalid log file path.")
    candidate = Path(raw)
    resolved = candidate.resolve() if candidate.is_absolute() else (log_dir / candidate).resolve()
    if not resolved.is_relative_to(log_dir) or resolved == log_dir:
        raise ValueError("Log file must reside inside the panel logs directory (/var/lib/saturn/logs).")
    check = log_dir
    for part in resolved.relative_to(log_dir).parts:
        check = check / part
        if check.is_symlink():
            raise ValueError("Log file path cannot traverse symbolic links.")
    log_dir.mkdir(parents=True, exist_ok=True)
    return str(resolved)

def device_seed_hex(username, password):
    """Derive a deterministic 32-byte Ed25519 seed hex for a panel client record."""
    return hashlib.sha256(f"saturn-device:{username}:{password}".encode("utf-8")).hexdigest()


def _main_host(hosts_doc):
    hosts = hosts_doc.get("main_hosts", []) if isinstance(hosts_doc, dict) else []
    for entry in hosts:
        if isinstance(entry, dict) and isinstance(entry.get("hostname"), str) and entry["hostname"].strip():
            return entry
    return {}


def _positive_int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def sync_saturn_configs(vpn=None):
    """Generate native saturn-server v1.0 server.toml and devices.toml from panel state."""
    if vpn is None:
        vpn = tomlkit.parse(read(VPN, ""))
    hosts_doc = tomlkit.parse(read(HOSTS, "")) if HOSTS.is_file() else {}
    host = _main_host(hosts_doc)
    clients_list = configured_clients(vpn)

    CONFIG.mkdir(parents=True, exist_ok=True)
    devices_path = CONFIG / DEVICES_TOML.name
    server_path = CONFIG / SERVER_TOML.name

    default_h2 = vpn.get("default_max_http2_conns_per_client")
    default_h3 = vpn.get("default_max_http3_conns_per_client")
    devices_doc = tomlkit.document()
    devices_aot = tomlkit.aot()
    for entry in clients_list:
        seed = device_seed_hex(entry["username"], entry["password"])
        dev = tomlkit.table()
        dev["name"] = entry["username"]
        dev["public_key"] = ed25519_util.derive_public_key(seed)
        dev["enabled"] = True
        h2 = entry.get("max_http2_conns", default_h2)
        h3 = entry.get("max_http3_conns", default_h3)
        limits = [limit for limit in (_positive_int(h2), _positive_int(h3)) if limit is not None]
        if limits:
            dev["max_sessions"] = min(max(limits), 2**32 - 1)
        devices_aot.append(dev)
    devices_doc["devices"] = devices_aot
    atomic(devices_path, tomlkit.dumps(devices_doc))

    listen = str(vpn.get("listen_address") or "0.0.0.0:443")
    server_doc = tomlkit.document()
    server_doc["listen_udp"] = listen
    server_doc["listen_tcp"] = listen
    stealth = vpn.get("stealth")
    server_doc["stealth"] = stealth if isinstance(stealth, bool) else True
    protocols = vpn.get("listen_protocols")
    if isinstance(protocols, dict) and protocols:
        if "http2" in protocols and "http1" in protocols:
            server_doc["alpn_tcp"] = ["h2", "http/1.1"]
        elif "http2" in protocols:
            server_doc["alpn_tcp"] = ["h2"]
        elif "http1" in protocols:
            server_doc["alpn_tcp"] = ["http/1.1"]
        server_doc["alpn_quic"] = ["h3", "saturn/1"] if "quic" in protocols else ["saturn/1"]
    server_doc["devices_file"] = devices_path.name

    tls = tomlkit.table()
    tls["sni"] = str(host.get("hostname") or "localhost").strip()
    tls["server_key_file"] = "server.key"
    cert_path = host.get("cert_chain_path")
    key_path = host.get("private_key_path")
    if isinstance(cert_path, str) and cert_path.strip() and isinstance(key_path, str) and key_path.strip():
        tls["cert_path"] = cert_path.strip()
        tls["key_path"] = key_path.strip()
    server_doc["tls"] = tls

    reverse_proxy = vpn.get("reverse_proxy")
    if isinstance(reverse_proxy, dict):
        upstream = reverse_proxy.get("server_address")
        if isinstance(upstream, str) and upstream.strip():
            decoy_tbl = tomlkit.table()
            decoy_tbl["mode"] = "proxy"
            decoy_tbl["upstream"] = upstream.strip()
            server_doc["decoy"] = decoy_tbl

    egress = tomlkit.table()
    egress["allow_private"] = bool(vpn.get("allow_private_network_connections", False))
    forward = vpn.get("forward_protocol")
    if isinstance(forward, dict):
        socks = forward.get("socks5")
        if isinstance(socks, dict) and isinstance(socks.get("address"), str) and socks["address"].strip():
            egress["socks5_upstream"] = socks["address"].strip()
    connect_timeout = _positive_int(vpn.get("connection_establishment_timeout_secs"))
    if connect_timeout is not None:
        egress["connect_timeout_ms"] = connect_timeout * 1000
    idle_candidates = [
        value for value in (
            _positive_int(vpn.get("udp_connections_timeout_secs")),
            _positive_int(vpn.get("tcp_connections_timeout_secs")),
        ) if value is not None
    ]
    if idle_candidates:
        egress["idle_timeout_secs"] = min(idle_candidates)
    server_doc["egress"] = egress

    metrics = vpn.get("metrics")
    if isinstance(metrics, dict) and isinstance(metrics.get("address"), str) and metrics["address"].strip():
        metrics_tbl = tomlkit.table()
        metrics_tbl["listen"] = metrics["address"].strip()
        server_doc["metrics"] = metrics_tbl

    atomic(server_path, tomlkit.dumps(server_doc))
    return server_path, devices_path


def endpoint_command(options):
    command_line = [ENDPOINT, "--config", str(CONFIG / "server.toml")]
    log_level = options.get("loglvl", "info")
    if log_level not in ("info", "debug", "trace"):
        raise ValueError("Select a valid log level.")
    command_line.append(f"--loglvl={log_level}")
    if jobs := options.get("jobs"):
        if not re.fullmatch(r"[1-9][0-9]{0,3}", jobs):
            raise ValueError("Enter a thread count from 1 to 9999.")
        command_line.append(f"--jobs={jobs}")
    if logfile := options.get("logfile"):
        command_line.append(f"--logfile={_validated_logfile(logfile)}")
    # Legacy "sentry_dsn" values in endpoint.json are ignored: saturn-server v1.0 rejects the flag.
    return command_line

def validate_xray(config):
    with tempfile.TemporaryDirectory(dir=STATE) as directory:
        path = Path(directory) / "xray.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        command([XRAY, "run", "-test", "-c", str(path)], env=xray_env(GEO))

def change_files(changes, apply, recover):
    with ExitStack() as stack:
        originals = {}
        for path in changes:
            if path.exists():
                checkpoint = stack.enter_context(tempfile.SpooledTemporaryFile(max_size=128 * 1024, dir=STATE))
                with path.open("rb") as original:
                    shutil.copyfileobj(original, checkpoint, length=128 * 1024)
                checkpoint.seek(0)
                originals[path] = checkpoint
        written = []
        applying = False
        try:
            for path, content in changes.items():
                if isinstance(content, Path):
                    with content.open("rb") as source:
                        atomic(path, source)
                else:
                    atomic(path, content)
                written.append(path)
            applying = True
            apply()
        except Exception as error:
            failures = []
            for path in reversed(written):
                try:
                    if path not in originals:
                        path.unlink(missing_ok=True)
                    else:
                        atomic(path, originals[path])
                except OSError as failed_restore:
                    failures.append(str(failed_restore))
            if applying and not failures:
                try:
                    recover()
                except Exception as failed_restart:
                    failures.append(str(failed_restart))
            if failures:
                raise RuntimeError(f"{error}\nRecovery failed: {'; '.join(failures)}") from error
            raise

def apply_endpoint(changes, vpn):
    credentials, rules = related(vpn)
    check_clients(vpn, changes.get(credentials))
    if vpn.get("rules_file") and not (rules in changes or rules.is_file()):
        raise ValueError("The specified connection filter file does not exist.")
    if load_routing()["enabled"]:
        forward = vpn.get("forward_protocol", {})
        if forward != ROUTER_FORWARD:
            raise ValueError("The panel manages the SOCKS5 outbound while routing is enabled.")
    was_active = service_state(ENDPOINT_UNIT) == "active"

    def restart():
        sync_saturn_configs()
        verify_endpoint_config()
        service("restart", ENDPOINT_UNIT)
        active_endpoint()

    change_files(changes, restart, restart if was_active else lambda: service("stop", ENDPOINT_UNIT))

def apply_routing(spec):
    config, _ = compile_routing(spec)
    spec = {key: value for key, value in spec.items() if key != "_native_forward"}
    if spec["enabled"]:
        validate_xray(config)
    old = load_routing()
    if not old["enabled"] and not spec["enabled"]:
        write_json(ROUTING, spec)
        return
    vpn = tomlkit.parse(read(VPN))
    check_clients(vpn)
    if old["enabled"]:
        spec["_native_forward"] = old.get("_native_forward")
    elif spec["enabled"]:
        forward = vpn.get("forward_protocol")
        spec["_native_forward"] = forward.unwrap() if forward is not None else None
    previous_vpn = tomlkit.dumps(vpn)
    if spec["enabled"]:
        if vpn.get("forward_protocol") != ROUTER_FORWARD:
            vpn["forward_protocol"] = ROUTER_FORWARD
    elif old["enabled"]:
        original = spec.pop("_native_forward", None)
        if original is None:
            vpn.pop("forward_protocol", None)
        else:
            vpn["forward_protocol"] = original
    changes = {ROUTING: json.dumps(spec, ensure_ascii=False, indent=2) + "\n"}
    if tomlkit.dumps(vpn) != previous_vpn:
        changes[VPN] = tomlkit.dumps(vpn)
    endpoint_active = service_state(ENDPOINT_UNIT) == "active"
    router_active = service_state(ROUTER_UNIT) == "active"
    touched = []
    steps = [
        (spec["enabled"] and (endpoint_active or router_active), "restart", ROUTER_UNIT),
        (VPN in changes and endpoint_active, "restart", ENDPOINT_UNIT),
        (not spec["enabled"] and router_active, "stop", ROUTER_UNIT),
    ]

    def apply():
        for needed, action, unit in steps:
            if needed:
                touched.append(unit)
                if unit == ENDPOINT_UNIT and action == "restart":
                    sync_saturn_configs()
                    verify_endpoint_config()
                service(action, unit)
                if unit == ENDPOINT_UNIT:
                    active_endpoint()

    def recover():
        if ROUTER_UNIT in touched and router_active:
            service("restart", ROUTER_UNIT)
        if ENDPOINT_UNIT in touched:
            sync_saturn_configs()
            verify_endpoint_config()
            service("restart", ENDPOINT_UNIT)
            active_endpoint()
        if not router_active and touched:
            service("stop", ROUTER_UNIT)

    change_files(changes, apply, recover)

def replace_geofile(filename, data):
    spec = load_routing()
    config = compile_routing(spec)[0] if spec["enabled"] else None
    router_active = config is not None and service_state(ROUTER_UNIT) == "active"
    restarting = False

    def apply():
        nonlocal restarting
        if config is not None:
            validate_xray(config)
        if router_active:
            restarting = True
            service("restart", ROUTER_UNIT)

    def recover():
        if restarting:
            service("restart", ROUTER_UNIT)

    change_files({GEO / filename: data}, apply, recover)

def export_client(name, form):
    fmt = form.get("format", "deeplink")
    if fmt not in ("deeplink", "toml"):
        raise ValueError("Unknown export format.")
    if VPN.is_file() and HOSTS.is_file():
        vpn = tomlkit.parse(read(VPN))
        entry = next((c for c in configured_clients(vpn) if c["username"] == name), None)
        if entry is None:
            raise ValueError("Client not found.")
        hosts_doc = tomlkit.parse(read(HOSTS, ""))
        host = _main_host(hosts_doc)
        sni = (form.get("custom-sni") or "").strip() or str(host.get("hostname") or "localhost").strip()
        addresses = [v for v in (form.get("address") or "").split() if v]
        if not addresses:
            listen = str(vpn.get("listen_address") or "127.0.0.1:443").strip()
            addresses = [listen]
        dns = [v for v in (form.get("dns-upstream") or "").split() if v]
        pin_sha256 = None
        cert_chain = host.get("cert_chain_path")
        if isinstance(cert_chain, str) and cert_chain.strip():
            cert_file = Path(cert_chain.strip())
            if not cert_file.is_absolute():
                cert_file = CONFIG / cert_file
            if cert_file.is_file():
                try:
                    pin_sha256 = ed25519_util.pem_leaf_sha256(cert_file.read_text(encoding="utf-8"))
                except ValueError:
                    pin_sha256 = None
        seed = device_seed_hex(entry["username"], entry["password"])
        export_name = (form.get("name") or "").strip() or name
        if fmt == "deeplink":
            return ed25519_util.build_saturn_uri(
                addresses=addresses,
                sni=sni,
                pin_sha256=pin_sha256,
                device_key=seed,
                transport="auto",
                stealth=True,
                padding=True,
                name=export_name,
                dns=dns or None,
            )
        doc = tomlkit.document()
        server_tbl = tomlkit.table()
        server_tbl["addresses"] = addresses
        server_tbl["sni"] = sni
        if pin_sha256:
            server_tbl["pin_sha256"] = pin_sha256
        server_tbl["device_key"] = seed
        server_tbl["transport"] = "auto"
        server_tbl["stealth"] = True
        server_tbl["padding"] = True
        doc["server"] = server_tbl
        if dns:
            listener_tbl = tomlkit.table()
            tun_tbl = tomlkit.table()
            tun_tbl["dns"] = dns
            listener_tbl["tun"] = tun_tbl
            doc["listener"] = listener_tbl
        return tomlkit.dumps(doc).strip()
    args = [ENDPOINT, str(VPN), str(HOSTS), f"--client_config={name}", f"--format={fmt}"]
    for field in ("address", "dns-upstream"):
        args.extend(f"--{field}={value}" for value in form.get(field, "").split() if value)
    for field in ("name", "custom-sni", "client-random-prefix",
                  "client-random-auth-key", "subscription-url"):
        if value := form.get(field, "").strip():
            args.append(f"--{field}={value}")
    if form.get("subscription-only") and fmt == "deeplink":
        args.append("--subscription-only")
    with tempfile.TemporaryDirectory(dir=STATE) as directory:
        # The endpoint otherwise emits warnings on the same stream as the export.
        args.append(f"--logfile={Path(directory) / 'export.log'}")
        output = command(args, cwd=CONFIG)
    if fmt == "deeplink":
        link = re.search(r"(?m)^saturn://(?:v1)?\?\S+", output)
        if not link:
            raise ValueError("Saturn did not return a saturn:// link.")
        return link.group()
    # A successful native TOML export must itself be parseable.
    tomlkit.parse(output)
    return output.strip()


def host_pin(host):
    """SHA-256 fingerprint of the main TLS leaf certificate, or None."""
    cert_chain = host.get("cert_chain_path") if isinstance(host, dict) else None
    if isinstance(cert_chain, str) and cert_chain.strip():
        cert_file = Path(cert_chain.strip())
        if not cert_file.is_absolute():
            cert_file = CONFIG / cert_file
        if cert_file.is_file():
            try:
                return ed25519_util.pem_leaf_sha256(cert_file.read_text(encoding="utf-8"))
            except (OSError, ValueError, UnicodeError):
                return None
    return None


def public_address(vpn, hosts_doc, configured=""):
    """Public host:port advertised to clients (configured export address first)."""
    address = configured.strip() if isinstance(configured, str) else ""
    if address:
        host, separator, port = address.rpartition(":")
        if not separator or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
            raise ValueError("The public export address in Settings must be host:port.")
        if host.lower() in ("0.0.0.0", "::", "[::]", ""):
            raise ValueError("Set a public export address in Settings instead of a wildcard address.")
        return f"{host}:{int(port)}"
    host = _main_host(hosts_doc)
    hostname = str(host.get("hostname") or "").strip()
    listen = str(vpn.get("listen_address") or "").strip()
    port = listen.rsplit(":", 1)[-1] if ":" in listen else ""
    if not hostname or not port.isascii() or not port.isdecimal():
        raise ValueError("Set the public export address in Settings.")
    return f"{hostname}:{int(port)}"


def subscription_config(name, configured_address=""):
    """Collect the current client's subscription document inputs from disk."""
    vpn = tomlkit.parse(read(VPN))
    entry = next((item for item in configured_clients(vpn) if item["username"] == name), None)
    if entry is None:
        raise ValueError("Client not found.")
    hosts_doc = tomlkit.parse(read(HOSTS, ""))
    host = _main_host(hosts_doc)
    return {
        "name": name,
        "addresses": [public_address(vpn, hosts_doc, configured_address)],
        "sni": str(host.get("hostname") or "localhost").strip(),
        "pin_sha256": host_pin(host),
        "device_key": device_seed_hex(entry["username"], entry["password"]),
        "has_ipv6": bool(vpn.get("ipv6_available", True)),
    }

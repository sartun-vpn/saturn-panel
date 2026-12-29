"""Installer, endpoint validation, one-click node and compatibility checks."""
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tomlkit

import app as panel
import backend as b
import subscriptions
import updates

PANEL_DIR = Path(__file__).resolve().parents[1]


def certificate_output(args):
    """Fake openssl req: write a PEM certificate and key into the requested paths."""
    der = b"generated-certificate"
    pem = ("-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der).decode("ascii")
           + "\n-----END CERTIFICATE-----\n").encode("ascii")
    for option, payload in (("-out", pem), ("-keyout", pem)):
        if option in args:
            Path(args[args.index(option) + 1]).write_bytes(payload)
    return ""


class InstallTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.config_dir = self.directory / "etc"
        self.state = self.directory / "state"
        self.config_dir.mkdir()
        self.state.mkdir()
        for key, path in {
            "CONFIG": self.config_dir,
            "STATE": self.state,
            "VPN": self.config_dir / "vpn.toml",
            "HOSTS": self.config_dir / "hosts.toml",
            "SERVER_TOML": self.config_dir / "server.toml",
            "DEVICES_TOML": self.config_dir / "devices.toml",
            "ROUTING": self.state / "routing.json",
            "GEO": self.state / "geo",
            "LAUNCH": self.state / "endpoint.json",
        }.items():
            patcher = patch.object(b, key, path)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.service = self.start_patch(patch.object(b, "service"))
        self.status = self.start_patch(patch.object(b, "service_state", return_value="inactive"))
        self.real_active_endpoint = b.active_endpoint
        self.active = self.start_patch(patch.object(b, "active_endpoint"))
        self.settings_path = self.state / "panel.json"
        b.write_json(self.settings_path, {"path": "/saturn", "secret": "secret", "username": "admin",
                                          "address": "", "password_hash": "hash", "secure_cookie": False})
        self.start_patch(patch.object(panel, "SETTINGS", self.settings_path))
        self.start_patch(patch.dict(panel.app.config, SECRET_KEY="secret"))
        self.start_patch(patch.object(panel, "_settings_cache", None))

    def start_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def test_endpoint_command_ignores_sentry_dsn_and_removed_form_field(self):
        with patch.object(b, "STATE", self.directory):
            command = b.endpoint_command({"loglvl": "debug", "jobs": "2", "sentry_dsn": "https://key@sentry.example/1",
                                          "logfile": "endpoint.log"})
        self.assertFalse(any("sentry" in part for part in command), command)
        self.assertIn("--config", command)
        self.assertIn("--loglvl=debug", command)
        self.assertIn("--jobs=2", command)
        self.assertTrue(any(part.startswith("--logfile=") for part in command), command)
        template = (PANEL_DIR / "templates" / "endpoint.html").read_text(encoding="utf-8")
        self.assertNotIn("sentry_dsn", template)
        self.assertNotIn("Sentry DSN", template)

    def test_save_launch_drops_legacy_sentry_dsn(self):
        with panel.app.test_request_context("/launch", method="POST", data={
                "loglvl": "info", "jobs": "4", "logfile": "", "sentry_dsn": "https://key@sentry.example/1"}):
            with patch.object(panel.snapshots, "create") as snapshot, \
                    patch.object(b, "apply_endpoint") as apply:
                response = panel.save_launch()
        self.assertEqual(response.status_code, 302)
        snapshot.assert_called_once()
        changes, _ = apply.call_args.args
        options = json.loads(changes[b.LAUNCH])
        self.assertEqual(set(options), {"loglvl", "jobs", "logfile"})
        self.assertNotIn("sentry", json.dumps(options))

    def test_verify_endpoint_config_runs_check_config(self):
        binary = self.directory / "saturn-server"
        binary.write_bytes(b"binary")
        with patch.object(b, "ENDPOINT", str(binary)), \
                patch.object(b, "command", return_value="ok: 2 device(s), stealth=true") as command:
            b.verify_endpoint_config()
        command.assert_called_once_with([str(binary), "check-config", "--config", str(self.config_dir / "server.toml")],
                                        timeout=15)
        with patch.object(b, "ENDPOINT", str(binary)), \
                patch.object(b, "command", side_effect=RuntimeError("invalid listen_udp")) as command:
            with self.assertRaisesRegex(RuntimeError, "rejected the generated configuration"):
                b.verify_endpoint_config()
        with patch.object(b, "ENDPOINT", str(self.directory / "missing")), \
                patch.object(b, "command") as command:
            b.verify_endpoint_config()
        command.assert_not_called()

    def test_endpoint_health_queries_admin_api_and_fails_clearly(self):
        vpn = {"metrics": {"address": "[::1]:1987"}}
        with patch.object(b, "HTTPConnection") as connection:
            response = connection.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"status":"ok","version":"1.0.0"}'
            self.assertEqual(b.endpoint_health(vpn, timeout=0.5), {"status": "ok", "version": "1.0.0"})
        connection.assert_called_once_with("::1", 1987, timeout=0.5)
        connection.return_value.request.assert_called_once_with("GET", "/health", headers={"Connection": "close"})
        with patch.object(b, "HTTPConnection") as connection:
            response = connection.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"status":"ok"}'
            self.assertIsNotNone(b.endpoint_health({"metrics": {"address": "0.0.0.0:1987"}}, timeout=0.5))
        connection.assert_called_once_with("127.0.0.1", 1987, timeout=0.5)
        with patch.object(b, "HTTPConnection") as connection:
            response = connection.return_value.getresponse.return_value.__enter__.return_value
            response.status = 500
            response.read.return_value = b"broken"
            with patch.object(b.time, "monotonic", side_effect=[0.0, 10.0]), patch.object(b.time, "sleep"):
                with self.assertRaisesRegex(RuntimeError, "health check failed at 127.0.0.1:1987"):
                    b.endpoint_health({"metrics": {"address": "127.0.0.1:1987"}}, timeout=0.1)
        with patch.object(b, "HTTPConnection") as connection:
            self.assertIsNone(b.endpoint_health({"listen_address": "0.0.0.0:443"}))
            with self.assertRaisesRegex(RuntimeError, "metrics address"):
                b.endpoint_health({"metrics": {"address": "not-an-ip:1987"}})
        connection.assert_not_called()

    def test_active_endpoint_checks_health_only_when_metrics_configured(self):
        running = "ActiveState=active\nMainPID=123\n"
        vpn = {"metrics": {"address": "127.0.0.1:1987"}}
        with patch.object(b.time, "sleep"), patch.object(b, "command", return_value=running), \
                patch.object(b, "endpoint_health", return_value={"status": "ok"}) as health:
            self.assertEqual(self.real_active_endpoint(vpn), {"status": "ok"})
        health.assert_called_once_with(vpn)
        with patch.object(b.time, "sleep"), patch.object(b, "command", return_value=running), \
                patch.object(b, "endpoint_health") as health:
            self.assertIsNone(self.real_active_endpoint({}))
            self.assertIsNone(self.real_active_endpoint())
        health.assert_not_called()
        with patch.object(b.time, "sleep"), patch.object(b, "command", return_value=running), \
                patch.object(b, "endpoint_health", side_effect=RuntimeError("Saturn Endpoint health check failed")):
            with self.assertRaisesRegex(RuntimeError, "health check failed"):
                self.real_active_endpoint(vpn)

    def write_endpoint(self, listen="127.0.0.1:4433"):
        b.VPN.write_text(f'listen_address = "{listen}"\ncredentials_file = "credentials.toml"\n', encoding="utf-8")
        b.HOSTS.write_text('[[main_hosts]]\nhostname = "vpn.example.com"\n', encoding="utf-8")
        (self.config_dir / "credentials.toml").write_text(
            '[[client]]\nusername = "alice"\npassword = "secret-password"\n', encoding="utf-8")

    def test_apply_endpoint_validates_config_and_restarts_only_when_valid(self):
        self.write_endpoint("127.0.0.1:4433")
        original = b.read(b.VPN)
        new_text = original.replace("4433", "17443")
        vpn = tomlkit.parse(new_text)
        attempts = {"count": 0}

        def verify():
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise RuntimeError("invalid config")

        with patch.object(b, "verify_endpoint_config", side_effect=verify) as verify_mock:
            with self.assertRaisesRegex(RuntimeError, "invalid config"):
                b.apply_endpoint({b.VPN: new_text}, vpn)
            self.assertEqual(b.read(b.VPN), original)
            self.service.assert_called_once_with("stop", b.ENDPOINT_UNIT)
            self.active.assert_not_called()
            self.service.reset_mock()
            b.apply_endpoint({b.VPN: new_text}, vpn)
            self.assertEqual(b.read(b.VPN), new_text)
            self.service.assert_called_once_with("restart", b.ENDPOINT_UNIT)
            self.active.assert_called_once()
            self.assertEqual(verify_mock.call_count, 2)
        server = tomlkit.parse(b.read(self.config_dir / "server.toml"))
        devices = tomlkit.parse(b.read(self.config_dir / "devices.toml"))
        self.assertEqual(server["listen_udp"], "127.0.0.1:17443")
        self.assertEqual(devices["devices"][0]["name"], "alice")

    def test_bootstrap_node_domain_creates_owner_node_and_invite(self):
        with patch.object(panel, "PUBLIC_HTTPS", True), \
                patch.object(b, "command", side_effect=certificate_output):
            fields = panel.bootstrap_node("panel.example.com", bind="0.0.0.0", port=8443, username="owner",
                                          public_address="panel.example.com:8443",
                                          public_url="https://panel.example.com/")
        vpn = tomlkit.parse(b.read(b.VPN))
        hosts = tomlkit.parse(b.read(b.HOSTS))
        self.assertEqual(vpn["listen_address"], "0.0.0.0:8443")
        self.assertEqual(set(vpn["listen_protocols"]), {"http1", "http2", "quic"})
        self.assertRegex(vpn["metrics"]["address"], r"^127\.0\.0\.1:\d+$")
        self.assertIs(vpn["metrics"]["per_client_metrics"], True)
        self.assertEqual(hosts["main_hosts"][0]["hostname"], "panel.example.com")
        self.assertEqual(hosts["main_hosts"][0]["cert_chain_path"], "endpoint-cert.pem")
        clients = b.configured_clients(vpn)
        self.assertEqual([client["username"] for client in clients], ["owner"])
        self.assertGreaterEqual(len(clients[0]["password"]), 24)
        settings = json.loads(self.settings_path.read_text(encoding="utf-8"))
        self.assertEqual(settings["address"], "panel.example.com:8443")
        self.assertEqual(fields["client"], "owner")
        self.assertEqual(fields["vpn"], "panel.example.com:8443")
        self.assertRegex(fields["share_url"], r"^https://panel\.example\.com/s/sst_[A-Za-z0-9_-]{43}$")
        token = fields["share_url"].rsplit("/", 1)[1]
        self.assertEqual(subscriptions.resolve(token)["username"], "owner")
        self.assertTrue(fields["deep_link"].startswith("saturn://v1?sub=https%3A%2F%2Fpanel.example.com%2Fs%2Fsst_"))
        self.assertTrue(fields["deep_link"].endswith("#owner"))
        self.assertTrue(fields["direct_link"].startswith("saturn://v1?addr=panel.example.com%3A8443"))
        self.service.assert_called_once_with("restart", b.ENDPOINT_UNIT)
        self.active.assert_called_once()
        server = tomlkit.parse(b.read(self.config_dir / "server.toml"))
        self.assertEqual(server["metrics"]["listen"], vpn["metrics"]["address"])
        self.assertEqual(server["tls"]["sni"], "panel.example.com")
        stored = (self.state / "subscriptions.json").read_text(encoding="utf-8")
        self.assertNotIn(token, stored)
        self.assertIn(hashlib.sha256(token.encode()).hexdigest(), stored)

    def test_bootstrap_node_ip_mode_prints_direct_link_without_invite(self):
        with patch.object(panel, "PUBLIC_HTTPS", False), \
                patch.object(b, "command", side_effect=certificate_output):
            fields = panel.bootstrap_node("vpn.local", bind="0.0.0.0", port=443, username="owner",
                                          public_address="203.0.113.5:443", public_url="")
        self.assertNotIn("share_url", fields)
        self.assertNotIn("deep_link", fields)
        self.assertEqual(fields["vpn"], "203.0.113.5:443")
        self.assertTrue(fields["direct_link"].startswith("saturn://v1?addr=203.0.113.5%3A443&sni=vpn.local"))
        self.assertIsNone(subscriptions.peek("owner"))
        self.assertEqual(tomlkit.parse(b.read(b.VPN))["listen_address"], "0.0.0.0:443")

    def test_bootstrap_node_rejects_insecure_urls_and_existing_configuration(self):
        fields = {"hostname": "panel.example.com", "port": "8443", "username": "owner",
                  "public_address": "panel.example.com:8443"}
        for url in ("http://panel.example.com", "http://localhost", "https://0.0.0.0", "https://[::]",
                    "https://panel.example.com/saturn", "not-a-url"):
            with self.assertRaisesRegex(ValueError, "public URL"):
                with patch.object(panel, "PUBLIC_HTTPS", True):
                    panel.bootstrap_node(public_url=url, **fields)
        with patch.object(panel, "PUBLIC_HTTPS", True):
            with self.assertRaisesRegex(ValueError, "reserved"):
                panel.bootstrap_node(hostname="panel.example.com", port=443, username="owner",
                                     public_address="panel.example.com:443")
        b.VPN.write_text("", encoding="utf-8")
        with patch.object(panel, "PUBLIC_HTTPS", True):
            with self.assertRaisesRegex(ValueError, "already exists"):
                panel.bootstrap_node(public_url="https://panel.example.com", **fields)
        self.service.assert_not_called()

    def test_bootstrap_node_accepts_local_https_origin_for_proxy_smoke(self):
        with patch.object(panel, "PUBLIC_HTTPS", True), \
                patch.object(b, "command", side_effect=certificate_output):
            fields = panel.bootstrap_node("localhost", bind="127.0.0.1", port=8443, username="owner",
                                          public_address="127.0.0.1:8443", public_url="https://localhost")
        self.assertRegex(fields["share_url"], r"^https://localhost/s/sst_[A-Za-z0-9_-]{43}$")
        self.assertTrue(fields["deep_link"].startswith("saturn://v1?sub=https%3A%2F%2Flocalhost%2Fs%2Fsst_"))
        self.assertTrue(fields["deep_link"].endswith("#owner"))
        self.assertTrue(fields["direct_link"].startswith("saturn://v1?addr=127.0.0.1%3A8443&sni=localhost"))
        hosts = tomlkit.parse(b.read(b.HOSTS))
        self.assertEqual(hosts["main_hosts"][0]["hostname"], "localhost")
        settings = json.loads(self.settings_path.read_text(encoding="utf-8"))
        self.assertEqual(settings["address"], "127.0.0.1:8443")
        vpn = tomlkit.parse(b.read(b.VPN))
        self.assertEqual(vpn["listen_address"], "127.0.0.1:8443")

    def test_cli_bootstrap_node_prints_machine_readable_fields(self):
        fields = {"client": "owner", "vpn": "panel.example.com:8443",
                  "share_url": "https://panel.example.com/s/sst_" + "a" * 43,
                  "deep_link": "saturn://v1?sub=x#owner", "direct_link": "saturn://v1?addr=panel.example.com%3A8443"}
        output = io.StringIO()
        argv = ["app.py", "--bootstrap-node", "--hostname", "panel.example.com", "--bind", "0.0.0.0",
                "--port", "8443", "--username", "owner", "--public-address", "panel.example.com:8443",
                "--public-url", "https://panel.example.com"]
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(output), \
                patch.object(panel, "bootstrap_node", return_value=fields) as bootstrap:
            panel.main()
        bootstrap.assert_called_once_with("panel.example.com", bind="0.0.0.0", port="8443", username="owner",
                                          public_address="panel.example.com:8443",
                                          public_url="https://panel.example.com", metrics_address="")
        self.assertEqual(output.getvalue().splitlines(), [
            "client=owner", "vpn=panel.example.com:8443", f"share_url={fields['share_url']}",
            f"deep_link={fields['deep_link']}", f"direct_link={fields['direct_link']}"])
        error = io.StringIO()
        with patch.object(sys, "argv", argv), contextlib.redirect_stderr(error), \
                patch.object(panel, "bootstrap_node", side_effect=ValueError("Setup cannot overwrite")):
            with self.assertRaises(SystemExit) as raised:
                panel.main()
        self.assertEqual(raised.exception.code, 1)
        self.assertIn("Node setup failed: Setup cannot overwrite", error.getvalue())

    def test_installer_targets_saturn_releases_and_real_archive_names(self):
        script = (PANEL_DIR / "install.sh").read_text(encoding="utf-8")
        self.assertNotIn("sar" + "tun-vpn", script)
        self.assertIn("https://github.com/saturn-vpn/saturn-panel", script)
        self.assertIn("https://github.com/saturn-vpn/saturn", script)
        self.assertIn('saturn_asset="saturn-linux-$architecture-$endpoint_tag.tar.gz"', script)
        self.assertIn("SHA256SUMS.txt", script)
        self.assertIn("release_checksum()", script)
        self.assertIn("saturn-server", script)
        self.assertIn("saturn-client", script)
        self.assertNotIn("endpoint_sha", script)
        self.assertNotIn("client_sha", script)
        self.assertNotIn("trusttunnel", script.lower())
        self.assertIn("--bootstrap-node", script)
        self.assertIn("--no-auto-node", script)
        self.assertIn("--public-url", script)
        self.assertIn("share_url=", script)
        self.assertIn("Stable one-click invite links need HTTPS", script)
        self.assertIn("not publish $saturn_asset", script)
        self.assertIn("{auth,backend,backups,certificates,ed25519_util,routing}.py", script)
        self.assertIn("finish_fresh_install()", script)
        self.assertIn("check_public_domain()", script)
        self.assertEqual(len(re.findall(r"(?m)^main\(\)\s*\{", script)), 1)
        self.assertIsNone(re.search(r"\blocal\b[^#\n]*\bcreated_(?:user|state|config|default|caddy)\b", script))
        self.assertIn("Run with sudo (sudo saturn info)", script)
        self.assertIn("on your external HTTPS proxy", script)
        self.assertEqual(updates.REPOSITORY, "https://github.com/saturn-vpn/saturn-panel")
        self.assertEqual(updates.LATEST, "https://api.github.com/repos/saturn-vpn/saturn-panel/releases/latest")

    def test_systemd_units_and_diagnostics_paths(self):
        endpoint_unit = (PANEL_DIR / "systemd" / "saturn-endpoint.service").read_text(encoding="utf-8")
        router_unit = (PANEL_DIR / "systemd" / "saturn-router.service").read_text(encoding="utf-8")
        self.assertIn("ProtectSystem=full", endpoint_unit)
        self.assertIn("ReadWritePaths=/etc/saturn", endpoint_unit)
        self.assertIn("/opt/saturn/saturn-client", router_unit)
        self.assertNotIn("saturn_client", router_unit)
        diagnostics = (PANEL_DIR / "diagnostics.py").read_text(encoding="utf-8")
        self.assertIn('"saturn-client"', diagnostics)
        self.assertNotIn("saturn_client", diagnostics)
        self.assertIn("endpoint_health", diagnostics)

    def test_smoke_scripts_and_readme_describe_new_flow(self):
        smoke = (PANEL_DIR / "scripts" / "smoke-install.sh").read_text(encoding="utf-8")
        self.assertIn("install_panel --no-auto-node", smoke)
        bootstrap = (PANEL_DIR / "scripts" / "smoke-bootstrap.sh").read_text(encoding="utf-8")
        self.assertIn("First client:       owner", bootstrap)
        self.assertIn("Direct link: saturn://v1?", bootstrap)
        self.assertIn('sudo cat /root/saturn-signin.txt >"$work/signin.txt"', bootstrap)
        self.assertIn('python3 - "$work/install.log" "$work/signin.txt" <<\'PY\'', bootstrap)
        self.assertIn('re.search(r"^saturn /saturn \\| admin \\| (\\S+)$", Path(sys.argv[2]).read_text(), re.M)[1]',
                      bootstrap)
        self.assertIn("grep -Eq '^ Password: +[^ ]+$' \"$work/install.log\"", bootstrap)
        self.assertIn('assert " Password:" in log and "First client:       owner" in log', bootstrap)
        self.assertNotIn("tomllib", bootstrap)
        https_smoke = (PANEL_DIR / "scripts" / "smoke-https.sh").read_text(encoding="utf-8")
        self.assertIn("--bootstrap-node", https_smoke)
        self.assertIn("--public-url https://localhost", https_smoke)
        self.assertIn("https://localhost/s/sst_", https_smoke)
        self.assertIn('"Accept": "text/html', https_smoke)
        self.assertIn('"Accept": "application/json"', https_smoke)
        self.assertIn("/clients/revoke-link", https_smoke)
        self.assertIn("journalctl -u saturn.service", https_smoke)
        self.assertIn("subscriptions.json", https_smoke)
        self.assertIn("backend.endpoint_metrics_address()", https_smoke)
        self.assertNotIn("tomllib", https_smoke)
        readme = (PANEL_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("saturn-vpn/saturn-panel", readme)
        self.assertIn("https://HOST/s/<token>", readme)
        self.assertIn("--no-auto-node", readme)
        self.assertIn("Revoke invite link", readme)
        self.assertNotIn("Endpoint v1.3.1", readme)
        self.assertNotIn("Saturn Client v1.3.0", readme)
        self.assertNotIn("github.com/" + "sar" + "tun-vpn/saturn-panel/releases/latest/download", readme)

    def test_shell_scripts_pass_syntax_check(self):
        candidates = [Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git" / "bin" / "bash.exe",
                      Path("C:/Program Files/Git/bin/bash.exe"), Path("C:/Program Files/Git/usr/bin/bash.exe")]
        bash = next((str(path) for path in candidates if path.is_file()), None)
        if bash is None and os.name != "nt":
            bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash is unavailable")
        for name in ("install.sh", "scripts/smoke-bootstrap.sh", "scripts/smoke-install.sh", "scripts/smoke-https.sh",
                     "scripts/package.sh"):
            result = subprocess.run([bash, "-n", str(PANEL_DIR / name)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, f"{name}: {result.stderr}")


if __name__ == "__main__":
    unittest.main()

"""Regression tests for security, IPv6, CSP, HSTS, and export fixes."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import backend
import app as panel_app


class PanelFixesTest(unittest.TestCase):
    def test_logfile_validation_blocks_state_overwrite_and_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp).resolve()
            with patch.object(backend, "STATE", state):
                cmd = backend.endpoint_command({"loglvl": "info", "logfile": "endpoint.log"})
                expected = str((state / "logs" / "endpoint.log").resolve())
                self.assertIn(f"--logfile={expected}", cmd)

                for bad in (
                    str(state / "panel.json"),
                    "../panel.json",
                    "../../etc/passwd",
                    "sub/../../panel.json",
                    str(state / "logs"),
                ):
                    with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                        backend.endpoint_command({"loglvl": "info", "logfile": bad})

    def test_csp_allows_data_images_and_hsts_set_when_https(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings_path = Path(tmp) / "panel.json"
            settings_path.write_text(
                '{"path":"/saturn","secret":"test-secret","password_hash":"x","username":"admin","secure_cookie":false,"ip_allowlist":[]}',
                encoding="utf-8",
            )
            client = panel_app.app.test_client()
            with patch.dict(panel_app.app.config, SECRET_KEY="test-secret"), \
                    patch.object(panel_app, "SETTINGS", settings_path), \
                    patch.object(panel_app, "_settings_cache", None), \
                    patch.object(panel_app, "PUBLIC_HTTPS", True):
                resp = client.get("/saturn/login")
                self.assertEqual(resp.status_code, 200)
                csp = resp.headers.get("Content-Security-Policy", "")
                self.assertIn("img-src 'self' data:", csp)
                self.assertIn("Strict-Transport-Security", resp.headers)

    def test_quick_setup_brackets_ipv6_addresses(self):
        with panel_app.app.test_request_context("/saturn/endpoint", base_url="http://[2001:db8::1]:8080"):
            with patch.object(panel_app, "PUBLIC_HTTPS", False):
                setup = panel_app.quick_setup()
                self.assertIsNotNone(setup)
                self.assertEqual(setup["address"], "[2001:db8::1]:443")
                self.assertEqual(setup["target"], "[2001:db8::1]:443")

    def test_export_client_accepts_saturn_v1_links_and_rejects_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(backend, "STATE", Path(tmp)):
                for scheme in ("saturn://v1?addr=1.2.3.4:443&sni=example.com", "saturn://?def=789"):
                    with patch.object(backend, "command", return_value=f"{scheme}\nhttps://qr.example\n"):
                        result = backend.export_client("alice", {"format": "deeplink"})
                        self.assertEqual(result, scheme)
                legacy = "t" + "t://?abc=123"
                with patch.object(backend, "command", return_value=f"{legacy}\n"):
                    with self.assertRaises(ValueError):
                        backend.export_client("alice", {"format": "deeplink"})

    def test_ed25519_util_matches_rfc8032_and_builds_saturn_uri(self):
        import ed25519_util
        seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        expected_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        self.assertEqual(ed25519_util.derive_public_key(seed), expected_pub)
        priv, pub = ed25519_util.generate_keypair()
        self.assertEqual(len(priv), 64)
        self.assertEqual(ed25519_util.derive_public_key(priv), pub)
        uri = ed25519_util.build_saturn_uri(["1.2.3.4:443"], "cdn.example.com", "a" * 64, priv, name="EU Node")
        self.assertTrue(uri.startswith("saturn://v1?"))
        self.assertIn("#EU%20Node", uri)

    def test_sync_saturn_configs_export_and_name_metrics(self):
        import json
        import subprocess
        import tomlkit
        from client_manager import client_statistics

        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "cfg"
            state_dir = Path(tmp) / "state"
            cfg_dir.mkdir()
            state_dir.mkdir()
            vpn_path = cfg_dir / "vpn.toml"
            hosts_path = cfg_dir / "hosts.toml"
            creds_path = cfg_dir / "clients.toml"
            server_path = cfg_dir / "server.toml"
            devices_path = cfg_dir / "devices.toml"
            vpn_path.write_text(
                'listen_address = "127.0.0.1:4433"\n'
                'credentials_file = "clients.toml"\n'
                'allow_private_network_connections = false\n'
                'connection_establishment_timeout_secs = 15\n'
                'tcp_connections_timeout_secs = 600\n'
                'udp_connections_timeout_secs = 120\n'
                'default_max_http3_conns_per_client = 5\n'
                '[listen_protocols.http2]\n'
                '[listen_protocols.quic]\n'
                '[reverse_proxy]\n'
                'server_address = "127.0.0.1:9000"\n'
                'path_mask = "/"\n'
                '[metrics]\naddress = "127.0.0.1:1987"\n',
                encoding="utf-8",
            )
            hosts_path.write_text(
                '[[main_hosts]]\nhostname = "vpn.example.com"\n',
                encoding="utf-8",
            )
            creds_path.write_text(
                '[[client]]\nusername = "alice"\npassword = "secret-password"\nmax_http2_conns = 7\n'
                '[[client]]\nusername = "bob"\npassword = "secret-password-2"\n',
                encoding="utf-8",
            )
            with patch.object(backend, "CONFIG", cfg_dir), \
                    patch.object(backend, "STATE", state_dir), \
                    patch.object(backend, "VPN", vpn_path), \
                    patch.object(backend, "HOSTS", hosts_path), \
                    patch.object(backend, "SERVER_TOML", server_path), \
                    patch.object(backend, "DEVICES_TOML", devices_path):
                out_server, out_devices = backend.sync_saturn_configs()
                self.assertTrue(out_server.is_file())
                self.assertTrue(out_devices.is_file())
                parsed_server = tomlkit.parse(out_server.read_text(encoding="utf-8"))
                parsed_devices = tomlkit.parse(out_devices.read_text(encoding="utf-8"))
                self.assertEqual(parsed_server["listen_udp"], "127.0.0.1:4433")
                self.assertEqual(parsed_server["alpn_tcp"], ["h2"])
                self.assertEqual(parsed_server["alpn_quic"], ["h3", "saturn/1"])
                self.assertEqual(parsed_server["tls"]["sni"], "vpn.example.com")
                self.assertEqual(parsed_server["egress"]["connect_timeout_ms"], 15000)
                self.assertEqual(parsed_server["egress"]["idle_timeout_secs"], 120)
                self.assertEqual(parsed_server["decoy"]["mode"], "proxy")
                self.assertEqual(parsed_server["decoy"]["upstream"], "127.0.0.1:9000")
                self.assertEqual(parsed_server["metrics"]["listen"], "127.0.0.1:1987")
                self.assertNotIn("auth_token", parsed_server["metrics"])
                self.assertEqual(parsed_devices["devices"][0]["name"], "alice")
                self.assertEqual(parsed_devices["devices"][0]["max_sessions"], 7)
                self.assertEqual(parsed_devices["devices"][1]["name"], "bob")
                self.assertEqual(parsed_devices["devices"][1]["max_sessions"], 5)
                self.assertEqual(len(parsed_devices["devices"][0]["public_key"]), 64)

                cmd = backend.endpoint_command({"loglvl": "info"})
                self.assertIn("--config", cmd)
                self.assertIn(str(server_path), cmd)

                uri = backend.export_client("alice", {"format": "deeplink", "address": "1.2.3.4:4433", "name": "Alice"})
                self.assertTrue(uri.startswith("saturn://v1?"))
                self.assertIn("sni=vpn.example.com", uri)
                self.assertIn("#Alice", uri)

                toml_export = backend.export_client("alice", {"format": "toml", "address": "1.2.3.4:4433"})
                parsed_client = tomlkit.parse(toml_export)
                self.assertEqual(parsed_client["server"]["addresses"], ["1.2.3.4:4433"])
                self.assertEqual(parsed_client["server"]["sni"], "vpn.example.com")
                self.assertEqual(len(parsed_client["server"]["device_key"]), 64)

                server_bin = Path(__file__).resolve().parents[2] / "saturn" / "target" / "release" / "saturn-server.exe"
                if server_bin.is_file():
                    proc = subprocess.run(
                        [str(server_bin), "check-config", "--config", str(server_path)],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
                    self.assertIn("ok: 2 device(s)", proc.stdout)

        # client_statistics must accept saturn-server's "name" field without requiring http1/per_client_metrics.
        vpn = {"metrics": {"address": "127.0.0.1:1987"}}
        with patch("client_manager.HTTPConnection") as connect:
            response = connect.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = json.dumps([
                {"name": "alice", "sessions": 2, "inbound": 512, "outbound": 256, "ip": "127.0.0.1"}
            ]).encode()
            stats = client_statistics(vpn)
            self.assertEqual(stats, {"alice": {"sessions": 2, "inbound": 512, "outbound": 256, "ip": "127.0.0.1"}})

    def test_run_endpoint_acquires_configuration_lock_before_execv(self):
        import contextlib
        import sys
        events = []

        @contextlib.contextmanager
        def fake_lock(blocking=True):
            self.assertIs(blocking, False)
            events.append("enter")
            try:
                yield True
            finally:
                events.append("exit")

        def fake_execv(exe, cmd):
            events.append(("execv", exe, cmd))
            raise SystemExit(0)

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp)
            with patch.object(sys, "argv", ["app.py", "--run-endpoint"]), \
                    patch.object(backend, "CONFIG", cfg), \
                    patch.object(backend, "configuration_change", fake_lock), \
                    patch.object(panel_app, "read_vpn", return_value={"listen_address": "127.0.0.1:443"}), \
                    patch.object(backend, "check_clients"), \
                    patch.object(backend, "sync_saturn_configs") as sync_mock, \
                    patch.object(backend, "verify_endpoint_config") as verify_mock, \
                    patch.object(backend, "endpoint_command", return_value=["saturn-server", "--config", "server.toml"]), \
                    patch.object(os, "chdir"), \
                    patch.object(os, "execv", side_effect=fake_execv):
                with self.assertRaises(SystemExit):
                    panel_app.main()
        sync_mock.assert_called_once()
        verify_mock.assert_called_once()
        self.assertEqual(events[0:2], ["enter", "exit"])
        self.assertEqual(events[2][0], "execv")

    def test_run_endpoint_skips_sync_when_configuration_lock_held(self):
        import contextlib
        import sys
        events = []

        @contextlib.contextmanager
        def busy_lock(blocking=True):
            self.assertIs(blocking, False)
            events.append("busy")
            yield False

        def fake_execv(exe, cmd):
            events.append(("execv", exe, cmd))
            raise SystemExit(0)

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp)
            (cfg / backend.SERVER_TOML.name).write_text("listen_udp = '127.0.0.1:443'\n", encoding="utf-8")
            with patch.object(sys, "argv", ["app.py", "--run-endpoint"]), \
                    patch.object(backend, "CONFIG", cfg), \
                    patch.object(backend, "configuration_change", busy_lock), \
                    patch.object(backend, "sync_saturn_configs") as sync_mock, \
                    patch.object(backend, "verify_endpoint_config") as verify_mock, \
                    patch.object(backend, "endpoint_command", return_value=["saturn-server", "--config", "server.toml"]), \
                    patch.object(os, "chdir"), \
                    patch.object(os, "execv", side_effect=fake_execv):
                with self.assertRaises(SystemExit):
                    panel_app.main()
        sync_mock.assert_not_called()
        verify_mock.assert_not_called()
        self.assertEqual(events[0], "busy")
        self.assertEqual(events[1][0], "execv")

    def test_save_settings_rejects_invalid_and_wildcard_public_addresses(self):
        import re
        from werkzeug.security import generate_password_hash
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            settings_path = state / "panel.json"
            config = {"path": "/saturn", "secret": "test-secret", "username": "admin", "address": "",
                      "secure_cookie": False, "ip_allowlist": [],
                      "password_hash": generate_password_hash("correct-password", method="pbkdf2:sha256:1000")}
            backend.write_json(settings_path, config)
            with patch.object(backend, "STATE", state), \
                    patch.object(panel_app, "SETTINGS", settings_path), \
                    patch.object(panel_app, "_settings_cache", None), \
                    patch.dict(panel_app.app.config, SECRET_KEY="test-secret"):
                client = panel_app.app.test_client()
                login_page = client.get("/saturn/login")
                csrf = re.search(rb'name="csrf" value="([^"]+)"', login_page.data)[1].decode()
                client.post("/saturn/login", data={"csrf": csrf, "username": "admin", "password": "correct-password"})
                page = client.get("/saturn/settings")
                csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data)[1].decode()
                for bad in ("0.0.0.0:443", "[::]:443", "not-a-host", "vpn.example.com", "2001:db8::1:443"):
                    resp = client.post("/saturn/settings", data={
                        "csrf": csrf, "path": "/saturn", "username": "admin",
                        "address": bad, "current_password": "correct-password",
                    }, follow_redirects=True)
                    self.assertIn(b"error", resp.data, bad)
                    self.assertEqual(panel_app.settings()["address"], "")
                ok = client.post("/saturn/settings", data={
                    "csrf": csrf, "path": "/saturn", "username": "admin",
                    "address": "vpn.example.com:8443", "current_password": "correct-password",
                }, follow_redirects=True)
                self.assertEqual(ok.status_code, 200)
                self.assertEqual(panel_app.settings()["address"], "vpn.example.com:8443")

    def test_sqlite_errors_in_login_and_dashboard_do_not_crash(self):
        import re
        import sqlite3
        from werkzeug.security import generate_password_hash
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            settings_path = state / "panel.json"
            config = {"path": "/saturn", "secret": "test-secret", "username": "admin", "address": "",
                      "secure_cookie": False, "ip_allowlist": [],
                      "password_hash": generate_password_hash("correct-password", method="pbkdf2:sha256:1000")}
            backend.write_json(settings_path, config)
            with patch.object(backend, "STATE", state), \
                    patch.object(panel_app, "SETTINGS", settings_path), \
                    patch.object(panel_app, "_settings_cache", None), \
                    patch.dict(panel_app.app.config, SECRET_KEY="test-secret"):
                client = panel_app.app.test_client()
                login_page = client.get("/saturn/login")
                csrf = re.search(rb'name="csrf" value="([^"]+)"', login_page.data)[1].decode()
                with patch.object(panel_app.auth, "reserve_attempt", side_effect=sqlite3.OperationalError("locked")):
                    resp = client.post("/saturn/login", data={"csrf": csrf, "username": "admin", "password": "correct-password"})
                    self.assertEqual(resp.status_code, 503)
                client.post("/saturn/login", data={"csrf": csrf, "username": "admin", "password": "correct-password"})
                with patch.object(panel_app, "history", side_effect=sqlite3.DatabaseError("corrupt")), \
                        patch.object(backend, "VPN", state / "vpn.toml"), \
                        patch.object(backend, "HOSTS", state / "hosts.toml"):
                    dash = client.get("/saturn/")
                    self.assertEqual(dash.status_code, 200)

    def test_certificates_path_enforces_allowed_roots_and_orphan_pem_cleanup(self):
        import certificates as tls
        import shutil
        from io import BytesIO
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            cfg = root / "etc"
            state = root / "state"
            outside = root / "outside.pem"
            cfg.mkdir()
            state.mkdir()
            outside.write_text("secret", encoding="utf-8")
            with patch.object(backend, "CONFIG", cfg), patch.object(backend, "STATE", state):
                with self.assertRaisesRegex(ValueError, "must reside inside"):
                    tls.path(str(outside))
                with self.assertRaisesRegex(ValueError, "must reside inside"):
                    tls.path("../outside.pem")
                inside = cfg / "cert.pem"
                inside.write_text("pem", encoding="utf-8")
                self.assertEqual(tls.path("cert.pem"), inside)
                acme_cert = state / "acme" / "config" / "cert.pem"
                acme_cert.parent.mkdir(parents=True)
                acme_cert.write_text("pem", encoding="utf-8")
                self.assertEqual(tls.path(str(acme_cert)), acme_cert)
                if shutil.which("openssl"):
                    vpn = cfg / "vpn.toml"
                    hosts = cfg / "hosts.toml"
                    vpn.write_text('listen_address = "127.0.0.1:443"\n', encoding="utf-8")
                    old_cert = cfg / ("tls-" + "a" * 24 + "-chain.pem")
                    old_key = cfg / ("tls-" + "a" * 24 + "-key.pem")
                    old_cert.write_text("old", encoding="utf-8")
                    old_key.write_text("old", encoding="utf-8")
                    hosts.write_text(
                        f'[[main_hosts]]\nhostname = "a.example"\ncert_chain_path = "{old_cert.name}"\nprivate_key_path = "{old_key.name}"\n',
                        encoding="utf-8",
                    )
                    new_cert, new_key = root / "new-cert.pem", root / "new-key.pem"
                    backend.command(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3",
                                     "-subj", "/CN=b.example", "-addext", "subjectAltName=DNS:b.example",
                                     "-out", str(new_cert), "-keyout", str(new_key)])
                    with patch.object(backend, "VPN", vpn), patch.object(backend, "HOSTS", hosts), \
                            patch.object(backend, "service"), patch.object(backend, "service_state", return_value="inactive"), \
                            patch.object(backend, "active_endpoint"), \
                            patch.dict(panel_app.app.config, SECRET_KEY="secret"):
                        data = {
                            "revision": panel_app.revision(backend.read(hosts)),
                            "operation": "edit", "source": "main_hosts", "group": "main_hosts",
                            "index": "0", "hostname": "b.example",
                            "certificate": (BytesIO(new_cert.read_bytes()), "cert.pem"),
                            "private_key": (BytesIO(new_key.read_bytes()), "key.pem"),
                        }
                        with panel_app.app.test_request_context("/tls", method="POST", data=data):
                            self.assertEqual(panel_app.update_tls_host().status_code, 302)
                    self.assertFalse(old_cert.exists())
                    self.assertFalse(old_key.exists())

    def test_post_auth_rate_limit_and_waitress_loopback_proxy_and_js_minify(self):
        import re
        from werkzeug.security import generate_password_hash
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import minify

        # Minify JS preserves regex literals containing // and /* while stripping comments.
        sample_js = 'const re = /https?:\\/\\/[^/]+\\/*/gi; // trailing\nconst x = 10 / 2; /* block */\n'
        minified = minify.minify_js(sample_js)
        self.assertIn("/https?:\\/\\/[^/]+\\/*/gi", minified)
        self.assertNotIn("trailing", minified)
        self.assertNotIn("block", minified)

        # Waitress loopback_proxy_app trusts 127.0.0.1 and ::1, clears untrusted.
        captured = {}
        def inner(environ, start_response):
            captured["remote"] = environ.get("REMOTE_ADDR")
            captured["scheme"] = environ.get("wsgi.url_scheme")
            captured["xff"] = environ.get("HTTP_X_FORWARDED_FOR")
            start_response("200 OK", [])
            return [b"ok"]

        wrapped = panel_app.loopback_proxy_app(inner)
        for peer, expect_remote, expect_scheme, expect_xff in (
            ("127.0.0.1", "203.0.113.9", "https", "203.0.113.9"),
            ("::1", "203.0.113.9", "https", "203.0.113.9"),
            ("198.51.100.5", "198.51.100.5", "http", None),
        ):
            captured.clear()
            env = {"REMOTE_ADDR": peer, "wsgi.url_scheme": "http",
                   "HTTP_X_FORWARDED_FOR": "203.0.113.9", "HTTP_X_FORWARDED_PROTO": "https"}
            wrapped(env, lambda status, hdrs: None)
            self.assertEqual((captured["remote"], captured["scheme"], captured["xff"]),
                             (expect_remote, expect_scheme, expect_xff), peer)

        # Post-auth current_password rate limiting returns 429 after LIMIT failures.
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            settings_path = state / "panel.json"
            config = {"path": "/saturn", "secret": "test-secret", "username": "admin", "address": "",
                      "secure_cookie": False, "ip_allowlist": [],
                      "password_hash": generate_password_hash("correct-password", method="pbkdf2:sha256:1000")}
            backend.write_json(settings_path, config)
            with patch.object(backend, "STATE", state), \
                    patch.object(panel_app, "SETTINGS", settings_path), \
                    patch.object(panel_app, "_settings_cache", None), \
                    patch.dict(panel_app.app.config, SECRET_KEY="test-secret"):
                client = panel_app.app.test_client()
                login_page = client.get("/saturn/login")
                csrf = re.search(rb'name="csrf" value="([^"]+)"', login_page.data)[1].decode()
                client.post("/saturn/login", data={"csrf": csrf, "username": "admin", "password": "correct-password"})
                csrf = re.search(rb'name="csrf" value="([^"]+)"', client.get("/saturn/settings").data)[1].decode()
                for _ in range(panel_app.auth.LIMIT):
                    resp = client.post("/saturn/sessions/revoke", data={"csrf": csrf, "current_password": "wrong"})
                    self.assertEqual(resp.status_code, 302)
                limited = client.post("/saturn/sessions/revoke", data={"csrf": csrf, "current_password": "wrong"})
                self.assertEqual(limited.status_code, 429)

    def test_clients_template_omits_unsupported_legacy_export_fields(self):
        tpl = (Path(__file__).resolve().parents[1] / "templates" / "clients.html").read_text(encoding="utf-8")
        for legacy in ("subscription-url", "client-random-prefix", "client-random-auth-key", "subscription-only"):
            self.assertNotIn(legacy, tpl)
        endpoint_tpl = (Path(__file__).resolve().parents[1] / "templates" / "endpoint.html").read_text(encoding="utf-8")
        self.assertIn('name="public_address"', endpoint_tpl)

    def test_main_disables_outer_waitress_proxy_clearing_when_public_https(self):
        import sys
        seen = []

        def fake_inner(env, start_response):
            seen.append({
                "scheme": env.get("wsgi.url_scheme"),
                "remote": env.get("REMOTE_ADDR"),
                "xff": env.get("HTTP_X_FORWARDED_FOR"),
                "xfp": env.get("HTTP_X_FORWARDED_PROTO"),
            })
            start_response("200 OK", [])
            return [b"ok"]

        with patch.object(sys, "argv", ["app.py"]), \
                patch.object(panel_app, "PUBLIC_HTTPS", True), \
                patch.object(panel_app, "settings", return_value={"secret": "test-secret"}), \
                patch.object(panel_app, "install_log_redaction"), \
                patch.object(panel_app, "panel_bind", return_value=("127.0.0.1", 8080)), \
                patch.object(panel_app, "app", fake_inner), \
                patch.object(panel_app, "serve") as serve_mock:
            fake_inner.secret_key = None
            fake_inner.logger = panel_app.logging.getLogger("test-waitress-proxy")
            fake_inner.config = {"MAX_CONTENT_LENGTH": 1024}
            panel_app.main()
            self.assertIs(serve_mock.call_args.kwargs.get("clear_untrusted_proxy_headers"), False)
            served_app = serve_mock.call_args.args[0]
            for remote in ("127.0.0.1", "::1", "203.0.113.9"):
                env = {
                    "REMOTE_ADDR": remote,
                    "HTTP_HOST": "localhost",
                    "wsgi.url_scheme": "http",
                    "HTTP_X_FORWARDED_PROTO": "https",
                    "HTTP_X_FORWARDED_FOR": "198.51.100.7",
                }
                list(served_app(env, lambda status, headers: None))
            self.assertEqual(seen[0]["scheme"], "https")
            self.assertEqual(seen[0]["remote"], "198.51.100.7")
            self.assertEqual(seen[1]["scheme"], "https")
            self.assertEqual(seen[1]["remote"], "198.51.100.7")
            self.assertEqual(seen[2]["scheme"], "http")
            self.assertEqual(seen[2]["remote"], "203.0.113.9")
            self.assertIsNone(seen[2]["xff"])
            self.assertIsNone(seen[2]["xfp"])

        with patch.object(sys, "argv", ["app.py"]), \
                patch.object(panel_app, "PUBLIC_HTTPS", False), \
                patch.object(panel_app, "settings", return_value={"secret": "test-secret"}), \
                patch.object(panel_app, "install_log_redaction"), \
                patch.object(panel_app, "panel_bind", return_value=("0.0.0.0", 8080)), \
                patch.object(panel_app, "serve") as serve_mock:
            panel_app.main()
            self.assertIs(serve_mock.call_args.kwargs.get("clear_untrusted_proxy_headers"), True)


if __name__ == "__main__":
    unittest.main()

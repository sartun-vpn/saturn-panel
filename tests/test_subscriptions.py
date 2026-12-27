"""Invite/subscription links: store, public endpoint, redaction and lifecycle."""
import base64
import hashlib
import json
import logging
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tomlkit
from werkzeug.security import generate_password_hash

import app as panel
import backend as b
import subscriptions


def certificate_pem(label):
    der = ("certificate-" + label).encode("ascii")
    pem = ("-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der).decode("ascii")
           + "\n-----END CERTIFICATE-----\n")
    return pem, hashlib.sha256(der).hexdigest()


class SubscriptionTest(unittest.TestCase):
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
        self.active = self.start_patch(patch.object(b, "active_endpoint"))
        self.settings_path = self.state / "panel.json"
        self.panel_config = {"path": "/saturn", "username": "admin", "address": "", "secret": "test-secret",
                             "secure_cookie": False,
                             "password_hash": generate_password_hash("correct-password", method="pbkdf2:sha256:1000")}
        self.start_patch(patch.object(panel, "SETTINGS", self.settings_path))
        self.start_patch(patch.dict(panel.app.config, SECRET_KEY="test-secret"))
        self.start_patch(patch.object(panel, "_settings_cache", None))
        self.write_config()

    def start_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def write_config(self, *, hostname="vpn.example.com", port=443, address="", password="secret-password",
                     cert_label="one", ipv6=True, clients=None):
        self.panel_config["address"] = address
        b.write_json(self.settings_path, self.panel_config)
        self.write_state(hostname=hostname, port=port, password=password, cert_label=cert_label, ipv6=ipv6,
                         clients=clients)

    def write_state(self, *, hostname="vpn.example.com", port=443, password="secret-password",
                    cert_label="one", ipv6=True, clients=None):
        pem, pin = certificate_pem(cert_label)
        (self.config_dir / "endpoint-cert.pem").write_text(pem, encoding="utf-8")
        (self.config_dir / "endpoint-key.pem").write_text("key", encoding="utf-8")
        self.pin = pin
        b.VPN.write_text(
            f'listen_address = "0.0.0.0:{port}"\ncredentials_file = "credentials.toml"\n'
            f'allow_private_network_connections = false\nipv6_available = {"true" if ipv6 else "false"}\n'
            '[listen_protocols.http1]\n[listen_protocols.http2]\n[metrics]\n'
            'address = "127.0.0.1:1987"\nper_client_metrics = true\n', encoding="utf-8")
        b.HOSTS.write_text(tomlkit.dumps({"main_hosts": [
            {"hostname": hostname, "cert_chain_path": "endpoint-cert.pem", "private_key_path": "endpoint-key.pem"}]}),
            encoding="utf-8")
        entries = clients if clients is not None else [{"username": "alice", "password": password}]
        (self.config_dir / "credentials.toml").write_text(tomlkit.dumps({"client": entries}), encoding="utf-8")

    def disable(self, name="alice"):
        (self.config_dir / "credentials.toml").write_text("", encoding="utf-8")
        b.write_json(self.state / "clients.json", {"credentials.toml": {name: {
            "disabled": '[[client]]\nusername = "alice"\npassword = "secret-password"\n'}}})

    def enable(self, name="alice"):
        (self.config_dir / "credentials.toml").write_text(tomlkit.dumps({"client": [
            {"username": name, "password": "secret-password"}]}), encoding="utf-8")
        b.write_json(self.state / "clients.json", {"credentials.toml": {name: {}}})

    def session_client(self, base_url="https://panel.example.com"):
        client = panel.app.test_client()
        page = client.get("/saturn/login", base_url=base_url)
        token = re.search(rb'name="csrf" value="([^"]+)"', page.data)[1].decode()
        response = client.post("/saturn/login", base_url=base_url, data={
            "csrf": token, "username": "admin", "password": "correct-password"})
        self.assertEqual(response.status_code, 302)
        return client

    def csrf(self, client, base_url="https://panel.example.com"):
        page = client.get("/saturn/clients", base_url=base_url)
        return re.search(rb'name="csrf" value="([^"]+)"', page.data)[1].decode()

    def fetch(self, token, accept=None, method="GET", base_url="https://panel.example.com", **headers):
        client = panel.app.test_client()
        if accept is not None:
            headers["Accept"] = accept
        return getattr(client, method.lower())(f"/s/{token}", base_url=base_url, headers=headers)

    def test_token_format_and_store_keeps_only_digest(self):
        token = subscriptions.issue("alice")
        self.assertRegex(token, r"^sst_[A-Za-z0-9_-]{43}$")
        self.assertEqual(subscriptions.issue("alice"), token)
        stored = subscriptions.storage_path().read_text(encoding="utf-8")
        self.assertNotIn(token, stored)
        self.assertIn(hashlib.sha256(token.encode("ascii")).hexdigest(), stored)
        self.assertIn("secret", json.loads(stored))
        self.assertEqual(subscriptions.peek("alice"), token)
        self.assertEqual(subscriptions.resolve(token)["username"], "alice")
        self.assertIsNone(subscriptions.resolve("sst_" + "A" * 43))
        self.assertIsNone(subscriptions.resolve(token + "x"))
        self.assertIsNone(subscriptions.resolve("sst_short"))
        if os.name == "posix":
            self.assertEqual(os.stat(subscriptions.storage_path()).st_mode & 0o777, 0o600)

    def test_revoke_invalidates_forever_and_next_issue_is_new(self):
        first = subscriptions.issue("alice")
        self.assertTrue(subscriptions.revoke("alice"))
        self.assertIsNone(subscriptions.resolve(first))
        self.assertIsNone(subscriptions.peek("alice"))
        self.assertFalse(subscriptions.revoke("alice"))
        second = subscriptions.issue("alice")
        self.assertNotEqual(first, second)
        self.assertIsNone(subscriptions.resolve(first))
        self.assertEqual(subscriptions.resolve(second)["username"], "alice")
        self.assertTrue(subscriptions.revoke("alice"))
        third = subscriptions.issue("alice")
        self.assertNotIn(third, (first, second))
        self.assertIsNone(subscriptions.resolve(second))

    def test_rename_keeps_token_and_remove_or_sync_drops_records(self):
        token = subscriptions.issue("alice")
        subscriptions.rename("alice", "bob")
        self.assertEqual(subscriptions.resolve(token)["username"], "bob")
        self.assertEqual(subscriptions.issue("bob"), token)
        self.assertEqual(subscriptions.sync(["bob", "carol"]), [])
        self.assertEqual(subscriptions.resolve(token)["username"], "bob")
        self.assertEqual(subscriptions.sync(["carol"]), ["bob"])
        self.assertIsNone(subscriptions.resolve(token))

    def test_json_subscription_matches_client_document_schema(self):
        token = subscriptions.issue("alice")
        for accept in (None, "*/*", "application/json", "text/html,application/json"):
            response = self.fetch(token, accept=accept)
            self.assertEqual(response.status_code, 200, accept)
            self.assertTrue(response.headers["Content-Type"].startswith("application/json"), accept)
            self.assertIn("charset=utf-8", response.headers["Content-Type"])
            payload = json.loads(response.data)
            self.assertEqual(set(payload), {"version", "name", "addresses", "sni", "pin_sha256", "device_key",
                                            "transport", "stealth", "padding", "has_ipv6", "dns"})
            self.assertEqual(payload["version"], 1)
            self.assertEqual(payload["name"], "alice")
            self.assertEqual(payload["addresses"], ["vpn.example.com:443"])
            self.assertEqual(payload["sni"], "vpn.example.com")
            self.assertEqual(payload["pin_sha256"], self.pin)
            self.assertEqual(payload["device_key"], b.device_seed_hex("alice", "secret-password"))
            self.assertEqual(payload["transport"], "auto")
            self.assertIs(payload["stealth"], True)
            self.assertIs(payload["padding"], True)
            self.assertIs(payload["has_ipv6"], True)
            self.assertEqual(payload["dns"], ["1.1.1.1", "1.0.0.1"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(response.headers["X-Robots-Tag"], "noindex, nofollow")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["Vary"], "Accept")
        self.assertNotIn(b"<html", response.data.lower())

    def test_browser_gets_invite_page_with_deep_link_qr_and_csp(self):
        token = subscriptions.issue("alice")
        response = self.fetch(token, accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.headers["Content-Type"].startswith("text/html"))
        page = response.get_data(as_text=True)
        share_url = f"https://panel.example.com/s/{token}"
        deep_link = "saturn://v1?sub=https%3A%2F%2Fpanel.example.com%2Fs%2F" + token + "#alice"
        self.assertIn("Invitation for alice", page)
        self.assertIn(share_url, page)
        self.assertIn(f'href="{deep_link}"', page)
        self.assertIn("Open in Saturn", page)
        self.assertIn("<svg", page)
        self.assertIn("github.com/sartun-vpn/saturn-client-windows/releases", page)
        self.assertIn("github.com/sartun-vpn/saturn-client-android/releases", page)
        self.assertNotIn('href="http://', page)
        self.assertNotIn('src="http://', page)
        csp = response.headers["Content-Security-Policy"]
        self.assertIn("default-src 'none'", csp)
        self.assertNotIn("http", csp.replace("'none'", ""))
        nonce = re.search(r'<script nonce="([^"]+)"', page)[1]
        self.assertIn(f"script-src 'nonce-{nonce}'", csp)
        self.assertIn(f"style-src 'nonce-{nonce}'", csp)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Robots-Tag"], "noindex, nofollow")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["Vary"], "Accept")

    def test_head_and_unknown_token_responses(self):
        token = subscriptions.issue("alice")
        head = self.fetch(token, method="HEAD")
        self.assertEqual(head.status_code, 200)
        self.assertEqual(head.data, b"")
        self.assertTrue(head.headers["Content-Type"].startswith("application/json"))
        self.assertEqual(head.headers["Cache-Control"], "no-store")
        missing = "sst_" + "B" * 43
        for accept in ("application/json", "text/html"):
            response = self.fetch(missing, accept=accept)
            self.assertEqual(response.status_code, 404)
            self.assertEqual(response.data, b"Not found\n")
            self.assertEqual(response.headers["Cache-Control"], "no-store")
        head_missing = self.fetch(missing, method="HEAD")
        self.assertEqual(head_missing.status_code, 404)
        self.assertEqual(head_missing.data, b"")

    def test_disabled_client_is_403_deleted_is_404_and_revoked_is_404(self):
        token = subscriptions.issue("alice")
        self.disable()
        response = self.fetch(token, accept="application/json")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.enable()
        self.assertEqual(self.fetch(token, accept="application/json").status_code, 200)
        self.assertTrue(subscriptions.revoke("alice"))
        self.assertEqual(self.fetch(token, accept="application/json").status_code, 404)
        # A deleted client loses the record as well.
        other = subscriptions.issue("alice")
        (self.config_dir / "credentials.toml").write_text("", encoding="utf-8")
        b.write_json(self.state / "clients.json", {})
        self.assertEqual(self.fetch(other, accept="application/json").status_code, 404)
        self.assertEqual(subscriptions.sync([]), ["alice"])
        self.assertIsNone(subscriptions.resolve(other))

    def test_profile_changes_keep_token_and_refresh_document(self):
        token = subscriptions.issue("alice")
        first = json.loads(self.fetch(token, accept="application/json").data)
        self.write_config(hostname="new.example.com", port=8443, address="203.0.113.9:9000",
                          password="rotated-password", cert_label="two", ipv6=False)
        self.assertEqual(subscriptions.peek("alice"), token)
        response = self.fetch(token, accept="application/json")
        self.assertEqual(response.status_code, 200)
        second = json.loads(response.data)
        self.assertEqual(second["addresses"], ["203.0.113.9:9000"])
        self.assertEqual(second["sni"], "new.example.com")
        self.assertEqual(second["pin_sha256"], self.pin)
        self.assertNotEqual(second["pin_sha256"], first["pin_sha256"])
        self.assertEqual(second["device_key"], b.device_seed_hex("alice", "rotated-password"))
        self.assertNotEqual(second["device_key"], first["device_key"])
        self.assertIs(second["has_ipv6"], False)

    def test_unavailable_configuration_returns_503_without_details(self):
        token = subscriptions.issue("alice")
        self.panel_config["address"] = "0.0.0.0:443"
        b.write_json(self.settings_path, self.panel_config)
        response = self.fetch(token, accept="application/json")
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(b"sst_", response.data)

    def test_public_origin_rules(self):
        # An HTTPS origin is always required; a real HTTPS origin on localhost or loopback is valid too
        # (Caddy with tls internal, SSH tunnel), while plain HTTP is never accepted.
        for scheme, host, expected in (
            ("https", "panel.example.com", "https://panel.example.com"),
            ("https", "panel.example.com:8443", "https://panel.example.com:8443"),
            ("https", "[2001:db8::1]:443", "https://[2001:db8::1]:443"),
            ("https", "localhost", "https://localhost"),
            ("https", "localhost:8443", "https://localhost:8443"),
            ("https", "127.0.0.1", "https://127.0.0.1"),
            ("https", "127.0.0.1:8443", "https://127.0.0.1:8443"),
            ("https", "[::1]:443", "https://[::1]:443"),
        ):
            self.assertEqual(subscriptions.https_origin(scheme, host), expected, (scheme, host))
        for scheme, host in (("http", "panel.example.com"), ("http", "localhost"), ("http", "127.0.0.1:8080"),
                             ("https", "0.0.0.0"), ("https", "[::]"), ("https", "evil host"),
                             ("https", "panel.example.com/x"), ("https", "")):
            self.assertIsNone(subscriptions.https_origin(scheme, host), (scheme, host))
        self.assertEqual(subscriptions.deep_link("https://panel.example.com/s/sst_x", "Alice Smith"),
                         "saturn://v1?sub=https%3A%2F%2Fpanel.example.com%2Fs%2Fsst_x#Alice%20Smith")

    def test_export_issues_share_link_and_reuses_it(self):
        client = self.session_client()
        csrf = self.csrf(client)
        data = {"csrf": csrf, "username": "alice", "address": "", "format": "deeplink"}
        first = client.post("/saturn/export", data=data, base_url="https://panel.example.com")
        self.assertEqual(first.status_code, 200)
        page = first.get_data(as_text=True)
        token = subscriptions.peek("alice")
        self.assertIsNotNone(token)
        share_url = f"https://panel.example.com/s/{token}"
        deep_link = "saturn://v1?sub=https%3A%2F%2Fpanel.example.com%2Fs%2F" + token + "#alice"
        self.assertIn(share_url, page)
        self.assertIn(deep_link, page)
        self.assertIn("Open in Saturn", page)
        self.assertIn("Revoke link", page)
        self.assertIn('id="invite-value"', page)
        self.assertIn('id="export-value"', page)
        self.assertIn("saturn://v1?", page)
        self.assertIn('class="connection-qr"', page)
        second = client.post("/saturn/export", data=data, base_url="https://panel.example.com")
        self.assertEqual(subscriptions.peek("alice"), token)
        self.assertIn(share_url, second.get_data(as_text=True))
        # New address is reflected in the same link without a new token.
        data["address"] = "198.51.100.7:8443"
        client.post("/saturn/export", data=data, base_url="https://panel.example.com")
        self.assertEqual(subscriptions.peek("alice"), token)

    def test_export_over_http_warns_and_keeps_direct_link(self):
        for base_url in ("http://localhost", "http://127.0.0.1:8080"):
            client = self.session_client(base_url)
            csrf = self.csrf(client, base_url)
            data = {"csrf": csrf, "username": "alice", "address": "", "format": "deeplink"}
            response = client.post("/saturn/export", data=data, base_url=base_url)
            self.assertEqual(response.status_code, 200)
            page = response.get_data(as_text=True)
            self.assertIn("HTTPS required for one-click links", page, base_url)
            self.assertIn("saturn://v1?addr=", page)
            self.assertIn('id="export-value"', page)
            self.assertNotIn("/s/sst_", page)
            self.assertIsNone(subscriptions.peek("alice"))
        client = self.session_client()
        toml_page = client.post("/saturn/export", data={"csrf": self.csrf(client), "username": "alice",
                                                         "address": "", "format": "toml"},
                                base_url="https://panel.example.com").get_data(as_text=True)
        self.assertIn('id="export-value"', toml_page)
        self.assertIn("[server]", toml_page)
        self.assertNotIn("Revoke link", toml_page)

    def test_export_over_local_https_issues_localhost_share_link(self):
        for base_url in ("https://localhost", "https://127.0.0.1:8443"):
            client = self.session_client(base_url)
            csrf = self.csrf(client, base_url)
            response = client.post("/saturn/export", data={"csrf": csrf, "username": "alice", "address": "",
                                                           "format": "deeplink"}, base_url=base_url)
            self.assertEqual(response.status_code, 200)
            page = response.get_data(as_text=True)
            token = subscriptions.peek("alice")
            self.assertRegex(token, r"^sst_[A-Za-z0-9_-]{43}$")
            self.assertIn(f"{base_url}/s/{token}", page)
            self.assertIn('id="invite-value"', page)
            self.assertIn("Open in Saturn", page)
            self.assertIn("Revoke link", page)
            self.assertNotIn("HTTPS required for one-click links", page)

    def test_local_https_invite_page_uses_https_localhost_origin_without_private_key(self):
        token = subscriptions.issue("alice")
        response = self.fetch(token, accept="text/html", base_url="https://localhost")
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        share_url = f"https://localhost/s/{token}"
        self.assertIn(share_url, page)
        self.assertIn("saturn://v1?sub=https%3A%2F%2Flocalhost%2Fs%2F" + token + "#alice", page)
        self.assertIn("Open in Saturn", page)
        self.assertIn("<svg", page)
        self.assertIn('id="copy-link"', page)
        self.assertNotIn("key=", page)
        self.assertNotIn(b.device_seed_hex("alice", "secret-password"), page)
        self.assertNotIn("HTTPS required for one-click links", page)

    def test_revoke_route_requires_login_and_csrf_and_audits_without_token(self):
        token = subscriptions.issue("alice")
        client = panel.app.test_client()
        anonymous = client.post("/saturn/clients/revoke-link", data={"username": "alice", "csrf": "csrf-token"},
                                base_url="https://panel.example.com")
        self.assertEqual(anonymous.status_code, 302)
        self.assertIn("/saturn/login", anonymous.headers["Location"])
        self.assertIsNotNone(subscriptions.resolve(token))
        auth = self.session_client()
        csrf = self.csrf(auth)
        rejected = auth.post("/saturn/clients/revoke-link", data={"username": "alice"},
                             base_url="https://panel.example.com")
        self.assertEqual(rejected.status_code, 403)
        self.assertIsNotNone(subscriptions.resolve(token))
        accepted = auth.post("/saturn/clients/revoke-link", data={"username": "alice", "csrf": csrf},
                             base_url="https://panel.example.com")
        self.assertEqual(accepted.status_code, 302)
        self.assertEqual(accepted.headers["Location"], "/saturn/clients")
        self.assertIsNone(subscriptions.resolve(token))
        again = auth.post("/saturn/clients/revoke-link", data={"username": "alice", "csrf": csrf},
                          base_url="https://panel.example.com", follow_redirects=True)
        self.assertEqual(again.status_code, 200)
        self.assertIn(b"No invite link is active", again.data)
        activity = (self.state / "activity.jsonl").read_text(encoding="utf-8")
        self.assertIn("revoke_link", activity)
        self.assertNotIn(token, activity)
        unknown = auth.post("/saturn/clients/revoke-link", data={"username": "nobody", "csrf": csrf},
                            base_url="https://panel.example.com", follow_redirects=True)
        self.assertIn(b"Client not found", unknown.data)

    def test_public_requests_and_admin_actions_never_log_tokens(self):
        token = subscriptions.issue("alice")
        captured = []

        class Capture(logging.Handler):
            def emit(self, record):
                captured.append(record.getMessage())

        handler = Capture()
        loggers = [panel.app.logger, logging.getLogger("werkzeug"), logging.getLogger("waitress")]
        for logger in loggers:
            logger.addHandler(handler)
        try:
            panel.app.logger.warning("GET /s/%s failed", token)
            logging.getLogger("werkzeug").warning("GET /s/%s HTTP/1.1", token)
            logging.getLogger("waitress").warning("saturn://v1?addr=1.2.3.4:443&key=%s", "a" * 64)
            for accept in ("application/json", "text/html"):
                self.assertEqual(self.fetch(token, accept=accept).status_code, 200)
            self.assertEqual(self.fetch(token, method="HEAD").status_code, 200)
            self.assertEqual(self.fetch("sst_" + "C" * 43).status_code, 404)
            auth = self.session_client()
            csrf = self.csrf(auth)
            auth.post("/saturn/export", data={"csrf": csrf, "username": "alice", "address": "",
                                              "format": "deeplink"}, base_url="https://panel.example.com")
            auth.post("/saturn/clients/revoke-link", data={"csrf": csrf, "username": "alice"},
                      base_url="https://panel.example.com")
        finally:
            for logger in loggers:
                logger.removeHandler(handler)
        joined = "\n".join(captured)
        self.assertNotIn(token, joined)
        self.assertIn("sst_[redacted]", joined)
        self.assertNotIn("a" * 64, joined)
        self.assertIn("saturn://[redacted]", joined)
        activity = (self.state / "activity.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(token, activity)
        self.assertNotIn(b"key=", (self.state / "activity.jsonl").read_bytes())
        for line in (self.state / "activity.jsonl").read_text(encoding="utf-8").splitlines():
            self.assertNotIn("sst_", line)

    def test_client_rename_and_delete_keep_subscription_records_in_sync(self):
        self.write_state(clients=[{"username": "alice", "password": "secret-password"},
                                  {"username": "bob", "password": "other-password"}])
        token = subscriptions.issue("alice")
        client = self.session_client()
        csrf = self.csrf(client)
        client.post("/saturn/clients", data={"csrf": csrf, "operation": "edit", "username": "alice",
                                             "new_username": "carol", "group": "", "device": "", "notes": "",
                                             "max_http2_conns": "", "max_http3_conns": ""},
                    base_url="https://panel.example.com")
        self.assertEqual(subscriptions.resolve(token)["username"], "carol")
        self.assertEqual(self.fetch(token, accept="application/json").status_code, 200)
        page = client.get("/saturn/clients", base_url="https://panel.example.com").get_data(as_text=True)
        self.assertIn("Revoke invite link", page)
        client.post("/saturn/clients", data={"csrf": csrf, "operation": "delete", "username": "carol"},
                    base_url="https://panel.example.com")
        self.assertIsNone(subscriptions.resolve(token))
        self.assertEqual(self.fetch(token, accept="application/json").status_code, 404)
        stored = json.loads(subscriptions.storage_path().read_text(encoding="utf-8"))
        self.assertNotIn("carol", stored["clients"])

    def test_document_validation(self):
        key = "a" * 64
        valid = subscriptions.document("alice", ["vpn.example.com:443"], "vpn.example.com", None, key)
        self.assertEqual(valid["pin_sha256"], None)
        for arguments in (("", ["a:1"], "sni", None, key), ("alice", [], "sni", None, key),
                          ("alice", ["a:1"], "", None, key), ("alice", ["a:1"], "sni", "bad", key),
                          ("alice", ["a:1"], "sni", None, "bad")):
            with self.assertRaises(subscriptions.SubscriptionError):
                subscriptions.document(*arguments)


if __name__ == "__main__":
    unittest.main()

"""Headless browser UI/UX and /s/<token> HTML invite tests (requires Playwright + browser)."""
import base64
import hashlib
import os
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import tomlkit
from waitress.server import create_server
from werkzeug.security import generate_password_hash

import app as panel
import backend as b
import subscriptions

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:  # pragma: no cover - optional dependency in base CI job
    sync_playwright = None
    expect = None


def _launch_browser(playwright):
    try:
        return playwright.chromium.launch()
    except Exception:
        for candidate in (
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")) / "Google" / "Chrome" / "Application" / "chrome.exe",
        ):
            if candidate.is_file():
                return playwright.chromium.launch(executable_path=str(candidate))
        return playwright.chromium.launch(channel="chrome")


class BrowserUITest(unittest.TestCase):
    def setUp(self):
        if sync_playwright is None:
            self.skipTest("playwright is not installed")
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.config_dir = root / "etc"
        self.state_dir = root / "state"
        self.config_dir.mkdir()
        self.state_dir.mkdir()
        for key, path in {
            "CONFIG": self.config_dir,
            "STATE": self.state_dir,
            "VPN": self.config_dir / "vpn.toml",
            "HOSTS": self.config_dir / "hosts.toml",
            "SERVER_TOML": self.config_dir / "server.toml",
            "DEVICES_TOML": self.config_dir / "devices.toml",
            "ROUTING": self.state_dir / "routing.json",
            "GEO": self.state_dir / "geo",
            "LAUNCH": self.state_dir / "endpoint.json",
        }.items():
            patcher = patch.object(b, key, path)
            patcher.start()
            self.addCleanup(patcher.stop)
        b.GEO.mkdir()
        for patcher in (
            patch.object(b, "service"),
            patch.object(b, "service_state", return_value="active"),
            patch.object(b, "active_endpoint", return_value="saturn-server"),
            patch.object(panel, "SETTINGS", self.state_dir / "panel.json"),
            patch.dict(panel.app.config, SECRET_KEY="browser-test-secret"),
            patch.object(panel, "_settings_cache", None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

        der = b"browser-test-certificate"
        (self.config_dir / "endpoint-cert.pem").write_text(
            "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der).decode("ascii") + "\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        (self.config_dir / "endpoint-key.pem").write_text("key", encoding="utf-8")
        self.pin = hashlib.sha256(der).hexdigest()
        b.VPN.write_text(
            'listen_address = "0.0.0.0:8443"\n'
            'credentials_file = "credentials.toml"\n'
            'allow_private_network_connections = false\n'
            'ipv6_available = true\n'
            '[listen_protocols.http1]\n[listen_protocols.http2]\n',
            encoding="utf-8",
        )
        b.HOSTS.write_text(
            tomlkit.dumps({"main_hosts": [{
                "hostname": "vpn.example.com",
                "cert_chain_path": "endpoint-cert.pem",
                "private_key_path": "endpoint-key.pem",
            }]}),
            encoding="utf-8",
        )
        (self.config_dir / "credentials.toml").write_text(
            tomlkit.dumps({"client": [{"username": "alice", "password": "secret-password"}]}),
            encoding="utf-8",
        )
        b.write_json(self.state_dir / "panel.json", {
            "path": "/saturn",
            "username": "admin",
            "address": "vpn.example.com:8443",
            "secret": "browser-test-secret",
            "secure_cookie": False,
            "password_hash": generate_password_hash("correct-password", method="pbkdf2:sha256:1000"),
        })

        self.server = create_server(
            panel.loopback_proxy_app(panel.app),
            host="127.0.0.1",
            port=0,
            threads=4,
            clear_untrusted_proxy_headers=False,
        )
        self.port = self.server.effective_port
        self.base_url = f"http://127.0.0.1:{self.port}/saturn"
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.server.close()
        self.thread.join(timeout=3)

    def test_desktop_mobile_and_https_invite_flow(self):
        with sync_playwright() as playwright:
            try:
                browser = _launch_browser(playwright)
            except Exception as exc:
                self.skipTest(f"No Chromium/Chrome browser available: {exc}")

            console_errors = []
            http_errors = []

            def watch(page):
                page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                page.on("pageerror", lambda err: console_errors.append(str(err)))
                page.on("response", lambda resp: http_errors.append(f"{resp.status} {resp.url}") if resp.status >= 400 else None)

            def check_fit(page, label):
                self.assertTrue(
                    page.evaluate("document.documentElement.scrollWidth <= innerWidth"),
                    f"Horizontal overflow on {label}",
                )

            admin_ctx = None
            mobile_ctx = None
            try:
                # Admin session via loopback proxy with X-Forwarded-Proto: https.
                admin_ctx = browser.new_context(
                    viewport={"width": 1440, "height": 900},
                    extra_http_headers={"X-Forwarded-Proto": "https"},
                    permissions=["clipboard-read", "clipboard-write"],
                )
                desktop = admin_ctx.new_page()
                watch(desktop)
                desktop.goto(self.base_url + "/login")
                expect(desktop).to_have_title("Sign in · saturn")
                check_fit(desktop, "login desktop")

                desktop.get_by_label("Username").fill("admin")
                desktop.get_by_label("Password", exact=True).fill("correct-password")
                desktop.get_by_role("button", name="Sign in").click()
                expect(desktop.get_by_role("heading", name="Dashboard")).to_be_visible()

                for route, title_prefix, heading_pattern in (
                    ("/", "Dashboard", "Dashboard"),
                    ("/clients", "Clients", re.compile(r"^Clients\b")),
                    ("/endpoint", "Saturn", "Saturn"),
                    ("/tls", "TLS & Certificates", "TLS & Certificates"),
                    ("/routing", "Routing", "Routing"),
                    ("/logs", "Logs", "Logs"),
                    ("/diagnostics", "Diagnostics", "Diagnostics"),
                    ("/backups", "Backups", "Backups"),
                    ("/updates", "Updates", "Updates"),
                    ("/settings", "Settings", "Settings"),
                ):
                    desktop.goto(self.base_url + route)
                    expect(desktop).to_have_title(f"{title_prefix} · saturn")
                    expect(desktop.get_by_role("heading", name=heading_pattern, exact=True)).to_be_visible()
                    check_fit(desktop, f"desktop {route}")

                # Exercise theme toggle persistence.
                desktop.locator(".theme-toggle").click()
                expect(desktop.locator("html")).to_have_attribute("data-theme", "light")
                desktop.locator(".theme-toggle").click()
                expect(desktop.locator("html")).to_have_attribute("data-theme", "dark")

                # Export client over X-Forwarded-Proto: https -> produces /s/<token> invite link.
                desktop.goto(self.base_url + "/clients")
                desktop.get_by_role("button", name="Export", exact=True).first.click()
                expect(desktop).to_have_title("Connection export · saturn")
                share_url = desktop.locator("#invite-value").input_value()
                self.assertRegex(share_url, rf"^https://127\.0\.0\.1:{self.port}/s/sst_[A-Za-z0-9_-]{{43}}$")
                expect(desktop.locator("#invite-deep-link")).to_have_value(re.compile(r"^saturn://v1\?sub="))
                expect(desktop.locator(".connection-qr svg")).to_be_visible()
                check_fit(desktop, "export desktop")

                # Mobile admin checks (390x844).
                mobile_ctx = browser.new_context(
                    viewport={"width": 390, "height": 844},
                    is_mobile=True,
                    has_touch=True,
                    extra_http_headers={"X-Forwarded-Proto": "https"},
                )
                mobile = mobile_ctx.new_page()
                watch(mobile)
                mobile.goto(self.base_url + "/login")
                mobile.get_by_label("Username").fill("admin")
                mobile.get_by_label("Password", exact=True).fill("correct-password")
                mobile.get_by_role("button", name="Sign in").click()
                for route in ("/", "/clients", "/endpoint", "/routing", "/settings"):
                    mobile.goto(self.base_url + route)
                    check_fit(mobile, f"mobile {route}")

                # Public /s/<token> HTML invite page in a fresh unauthenticated context with X-Forwarded-Proto: https.
                token = share_url.rsplit("/s/", 1)[1]
                local_invite = f"http://127.0.0.1:{self.port}{subscriptions.PATH_PREFIX}{token}"
                for name, ctx_kwargs in (
                    ("desktop", {"viewport": {"width": 1440, "height": 900}}),
                    ("mobile", {"viewport": {"width": 390, "height": 844}, "is_mobile": True, "has_touch": True}),
                ):
                    invite_ctx = browser.new_context(
                        extra_http_headers={"X-Forwarded-Proto": "https"},
                        permissions=["clipboard-read", "clipboard-write"],
                        **ctx_kwargs,
                    )
                    try:
                        invite_page = invite_ctx.new_page()
                        watch(invite_page)
                        invite_page.goto(local_invite)
                        expect(invite_page).to_have_title("Saturn VPN invite")
                        expect(invite_page.get_by_role("heading", name="Invitation for alice")).to_be_visible()
                        expect(invite_page.get_by_role("link", name="Open in Saturn")).to_have_attribute(
                            "href", re.compile(r"^saturn://v1\?sub=https%3A%2F%2F.*#alice$")
                        )
                        expect(invite_page.locator(".qr-figure svg")).to_be_visible()
                        for platform in ("Windows", "macOS", "Android", "iOS"):
                            expect(invite_page.get_by_role("link", name=platform, exact=True)).to_be_visible()
                        expect(invite_page.locator("#share-link")).to_have_value(share_url)
                        invite_page.locator("#copy-link").click()
                        expect(invite_page.locator("#copy-link")).to_have_text("Copied")
                        check_fit(invite_page, f"invite {name}")
                    finally:
                        invite_ctx.close()

                self.assertEqual(console_errors, [])
                self.assertEqual(http_errors, [])
            finally:
                if mobile_ctx is not None:
                    mobile_ctx.close()
                if admin_ctx is not None:
                    admin_ctx.close()
                browser.close()


if __name__ == "__main__":
    unittest.main()

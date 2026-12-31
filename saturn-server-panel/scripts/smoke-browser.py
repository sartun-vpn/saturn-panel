"""Smoke-test a disposable, running Saturn panel with Playwright."""

import argparse
import os
import socket
import sys
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright


def launch_browser(playwright, channel):
    if channel:
        return playwright.chromium.launch(channel=channel)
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("credentials", help="Private output from saturn init, or - for stdin")
    parser.add_argument("screenshots", type=Path)
    parser.add_argument("--channel", default=None)
    args = parser.parse_args()
    credential_text = sys.stdin.read() if args.credentials == "-" else Path(args.credentials).read_text(encoding="utf-8-sig")
    credentials = dict(line.split(": ", 1) for line in credential_text.splitlines() if ": " in line)
    args.screenshots.mkdir(parents=True, exist_ok=True)

    console_errors = []
    http_errors = []

    def watch(page):
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: console_errors.append(str(err)))
        page.on("response", lambda resp: http_errors.append(f"{resp.status} {resp.url}") if resp.status >= 400 else None)

    def check_fit(page, label):
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), f"Horizontal overflow on {label}"

    def sign_in(page):
        page.goto(args.url)
        expect(page).to_have_title("Sign in · Saturn Server Panel")
        expect(page.get_by_role("heading", name="Saturn Server Panel")).to_be_visible()
        page.get_by_label("Username").fill(credentials["Username"])
        page.get_by_label("Password").fill(credentials["Password"])
        page.get_by_role("button", name="Sign in").click()
        expect(page).to_have_title("Overview · Saturn Server Panel")
        expect(page.get_by_role("heading", name="Overview")).to_be_visible()

    with sync_playwright() as playwright:
        browser = launch_browser(playwright, args.channel)
        context = browser.new_context(viewport={"width": 1440, "height": 900}, permissions=["clipboard-read", "clipboard-write"])
        desktop = context.new_page()
        watch(desktop)
        desktop.goto(args.url)
        check_fit(desktop, "login desktop")
        desktop.screenshot(path=args.screenshots / "login.png")
        sign_in(desktop)
        expect(desktop.get_by_role("heading", name="Server", exact=True)).to_be_visible()
        expect(desktop.get_by_text("Free space on state volume")).to_be_visible()
        desktop.get_by_text("Recent host samples").click()
        expect(desktop.get_by_text("CPU unavailable", exact=False)).to_be_visible()
        check_fit(desktop, "overview desktop")
        desktop.screenshot(path=args.screenshots / "overview.png")
        desktop.get_by_role("link", name="Inbounds", exact=True).click()
        expect(desktop).to_have_title("Inbounds · Saturn Server Panel")
        desktop.get_by_text("Add Inbound", exact=True).click()
        desktop.get_by_label("Name", exact=True).fill("Integration lab")
        desktop.get_by_label("Listen IP").fill("127.0.0.1")
        desktop.get_by_label("Public address").fill("127.0.0.1")
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
        desktop.get_by_label("Port", exact=True).fill(str(port))
        desktop.get_by_role("button", name="Create Inbound").click()
        desktop.get_by_label("Client name", exact=True).fill("Laptop")
        desktop.get_by_role("button", name="Add client").click()
        expect(desktop.get_by_text("1 client · Running", exact=False)).to_be_visible()
        desktop.get_by_text("Client settings", exact=True).click()
        desktop.get_by_label("Tags, separated by commas", exact=True).fill("Office")
        desktop.get_by_role("button", name="Save client details").click()
        expect(desktop.locator(".client-tag")).to_have_text("Office")
        desktop.get_by_label("Filter clients").fill("Travel")
        expect(desktop.get_by_text("No matching clients.")).to_be_visible()
        desktop.get_by_label("Filter clients").fill("office")
        expect(desktop.locator(".client-tag")).to_be_visible()
        desktop.get_by_role("button", name="Refresh statistics").click()
        expect(desktop.get_by_role("status")).to_have_text("Statistics updated.")
        expect(desktop.get_by_text("0 sessions", exact=False)).to_be_visible()
        desktop.get_by_role("button", name="Copy link").click()
        expect(desktop.get_by_role("status")).to_have_text("Connection link copied.")
        assert desktop.evaluate("navigator.clipboard.readText()").startswith("saturn://")
        desktop.evaluate("navigator.clipboard.writeText('')")
        check_fit(desktop, "inbounds desktop")
        desktop.screenshot(path=args.screenshots / "inbounds.png")

        # Configure Public HTTPS URL and exercise the /s/<token> HTML invite page.
        desktop.get_by_role("link", name="Settings", exact=True).click()
        expect(desktop).to_have_title("Settings · Saturn Server Panel")
        desktop.get_by_label("Public HTTPS URL").fill("https://panel.example.com")
        desktop.get_by_role("button", name="Save public URL").click()
        expect(desktop.get_by_label("Public HTTPS URL")).to_have_value("https://panel.example.com")
        desktop.get_by_role("link", name="Inbounds", exact=True).click()
        desktop.get_by_text("Integration lab", exact=False).click()
        desktop.get_by_role("button", name="Share link").click()
        expect(desktop.locator("#share-url")).to_be_visible()
        share_url = desktop.locator("#share-url").input_value()
        assert share_url.startswith("https://panel.example.com/s/sst_"), f"Unexpected share URL: {share_url}"
        desktop.locator('button[data-copy-target="share-url"]').click()
        expect(desktop.get_by_role("status")).to_have_text("Share link copied.")
        assert desktop.evaluate("navigator.clipboard.readText()") == share_url
        desktop.evaluate("navigator.clipboard.writeText('')")

        local_invite_url = args.url.rstrip("/") + urlparse(share_url).path
        invite_ctx = browser.new_context(viewport={"width": 1440, "height": 900}, permissions=["clipboard-read", "clipboard-write"])
        invite_page = invite_ctx.new_page()
        watch(invite_page)
        invite_page.goto(local_invite_url)
        expect(invite_page).to_have_title("Saturn VPN invitation")
        expect(invite_page.get_by_role("heading", name="Saturn VPN")).to_be_visible()
        expect(invite_page.get_by_text("Laptop")).to_be_visible()
        expect(invite_page.get_by_role("link", name="Open in Saturn")).to_have_attribute("href", r"saturn://v1?sub=" + share_url.replace(":", "%3A").replace("/", "%2F") + "#Laptop")
        for platform in ("Windows", "macOS", "Android", "iOS"):
            expect(invite_page.get_by_role("link", name=platform, exact=True)).to_be_visible()
        expect(invite_page.locator("#share-url")).to_have_value(share_url)
        invite_page.locator('button[data-copy-target="share-url"]').click()
        expect(invite_page.get_by_role("status")).to_have_text("Share link copied.")
        check_fit(invite_page, "invite desktop")
        invite_page.screenshot(path=args.screenshots / "invite.png")
        invite_page.set_viewport_size({"width": 390, "height": 844})
        check_fit(invite_page, "invite mobile")
        invite_page.screenshot(path=args.screenshots / "invite-mobile.png")
        invite_ctx.close()

        desktop.get_by_text("Integration lab", exact=False).click()
        desktop.get_by_text("Add multiple clients", exact=True).click()
        desktop.get_by_label("Client names, one per line").fill("Alpha\nBeta")
        desktop.get_by_role("button", name="Add clients", exact=True).click()
        for name in ("Alpha", "Beta"):
            desktop.get_by_label("Select " + name).check()
        desktop.once("dialog", lambda dialog: dialog.accept())
        desktop.get_by_role("button", name="Disable selected").click()
        for name in ("Alpha", "Beta"):
            row = desktop.locator("[data-client]").filter(has=desktop.get_by_label("Select " + name))
            expect(row).to_contain_text("Disabled")
            desktop.get_by_label("Select " + name).check()
        desktop.once("dialog", lambda dialog: dialog.accept())
        desktop.get_by_role("button", name="Delete selected").click()
        expect(desktop.get_by_label("Select Alpha")).to_have_count(0)
        expect(desktop.get_by_label("Select Beta")).to_have_count(0)
        expect(desktop.get_by_label("Select Laptop")).to_be_visible()
        desktop.get_by_role("link", name="Settings", exact=True).click()
        for theme_name in ("graphite", "midnight", "moss", "light"):
            desktop.get_by_label("Theme").select_option(theme_name)
            expect(desktop.locator("html")).to_have_attribute("data-theme", theme_name)
        desktop.reload()
        expect(desktop.locator("html")).to_have_attribute("data-theme", "light")
        check_fit(desktop, "settings desktop")
        desktop.screenshot(path=args.screenshots / "settings-light.png")

        mobile = browser.new_page(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
        watch(mobile)
        sign_in(mobile)
        check_fit(mobile, "overview mobile")
        mobile.get_by_role("link", name="Inbounds", exact=True).click()
        mobile.get_by_text("Integration lab", exact=False).click()
        expect(mobile.get_by_label("Select Laptop")).to_be_visible()
        check_fit(mobile, "inbounds mobile")
        mobile.screenshot(path=args.screenshots / "inbounds-mobile.png")
        desktop.get_by_role("link", name="Overview").click()
        desktop.get_by_role("link", name="Backups", exact=True).click()
        expect(desktop).to_have_title("Backups · Saturn Server Panel")
        desktop.get_by_label("Automatic backups").select_option("168")
        desktop.get_by_role("button", name="Save schedule").click()
        expect(desktop.get_by_label("Automatic backups")).to_have_value("168")
        expect(desktop.get_by_text("Next backup", exact=False)).to_be_visible()
        desktop.get_by_role("button", name="Create backup").click()
        desktop.get_by_role("button", name="Verify").click()
        expect(desktop.get_by_role("status")).to_have_text("Backup integrity check passed.")
        with desktop.expect_download() as saved:
            desktop.get_by_role("link", name="Download", exact=True).click()
        desktop.get_by_label("Confirm deletion").check()
        desktop.get_by_role("button", name="Delete", exact=True).click()
        expect(desktop.get_by_text("No saved backups.")).to_be_visible()
        desktop.get_by_label("Archive to import").set_input_files(saved.value.path())
        desktop.get_by_role("button", name="Import backup").click()
        expect(desktop.get_by_role("link", name="Download", exact=True)).to_be_visible()
        desktop.get_by_label("Restore settings, credentials and VPN state from this archive").check()
        desktop.get_by_role("button", name="Restore", exact=True).click()
        expect(desktop.get_by_role("heading", name="Saturn Server Panel")).to_be_visible()
        sign_in(desktop)
        sign_in(mobile)
        desktop.get_by_role("link", name="Settings", exact=True).click()
        desktop.get_by_label("Current password").fill(credentials["Password"])
        desktop.get_by_label("New password", exact=True).fill("new-browser-test-password")
        desktop.get_by_label("Confirm new password").fill("new-browser-test-password")
        desktop.get_by_role("button", name="Change password and sign out all sessions").click()
        expect(desktop.get_by_role("heading", name="Saturn Server Panel")).to_be_visible()
        mobile.reload()
        expect(mobile.get_by_role("heading", name="Saturn Server Panel")).to_be_visible()
        assert not console_errors, f"Unexpected console errors: {console_errors}"
        assert not http_errors, f"Unexpected HTTP errors: {http_errors}"
        browser.close()


if __name__ == "__main__":
    main()

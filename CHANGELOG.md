# Changelog

Versions are named by publication date: YY.MM.DD.

## 26.12.29

- Ship Saturn Endpoint and Client `v1.0.1` (hardened FFI lifecycle, TCP mux, QUIC, TUN, server security, and CLI fixes).
- Fix a configuration-lock deadlock during `saturn-endpoint.service` startup/restart: `--run-endpoint` now acquires `.configuration.lock` non-blockingly and skips re-sync when the caller already holds the lock, while `apply_routing()`, `backups.restore_staged()`, and dashboard restarts call `sync_saturn_configs()` and `verify_endpoint_config()` explicitly before restarting the endpoint.
- Harden Python panel: sync `alpn_tcp`/`alpn_quic`, `max_sessions`, `decoy`, `connect_timeout_ms`, and `idle_timeout_secs` in `sync_saturn_configs()`; validate public export addresses; enable SQLite `WAL` and `busy_timeout`; enforce `certificates.path()` bounds; prevent MFA disable rate-limit bypass; harden `install.sh` fresh-install cleanup and `saturn info`; fix `minify.py`; add Caddy diagnostics in `smoke-https.sh`.
- Harden Go `saturn-server-panel`: default `allow_private` to `false` in `prepareEndpoint()`, rotate only `-auto.backup` snapshots, eliminate login TOCTOU, parse multipart uploads outside `p.mu`, validate `PublicURL`/`ShareSecret`/`Share`, and upgrade the systemd unit during reinstall.

## 26.12.28

- Use the canonical `saturn-vpn` GitHub organization and `https://saturn-vpn.github.io/` documentation URLs in installers, update checks, invite pages, tests, and package metadata.

## 26.12.27

- Run on native Saturn v1.0: the panel generates and validates `server.toml`/`devices.toml`, checks `saturn-server check-config` and loopback `/health`, and ships Saturn Endpoint and Client v1.0.0 with Xray 26.11.9. Routing Saturn cascades now emit native Saturn Client v1.0 configs (`[server]` with `sni`, `device_key`, `pin_sha256`, and `[listener.socks]`), and the editor accepts v1 exports.
- One-command install starts the panel, creates the first node and the `owner` client, and prints the connection details: in HTTPS `--domain` mode it mints a stable invite link, while HTTP mode prints a direct `saturn://v1` link. `/root/saturn-signin.txt` stores the full result with `0600` permissions.
- Add stable revocable invite/subscription links `https://<host>/s/<token>`: browsers get an invitation page with an `Open in Saturn` deep link, QR code and copy button; Saturn clients and `curl` receive the JSON SubscriptionDocument v1. Tokens are stored only as SHA-256 digests, never logged or audited, survive address/port/certificate/password changes, return `403` for disabled clients, `404` after delete/revoke and a new token on the next export.
- Include `/var/lib/saturn/subscriptions.json` in client backup archives and validate it on restore, so restoring a backup keeps existing stable invite links working.
- Include `ed25519_util.py` in the pre-update snapshot helper so updating an existing installation creates its configuration backup and completes instead of failing with `ModuleNotFoundError`.
- Rework Go `saturn-server-panel` for one-command fresh installs and verified updates: public HTTPS URL setting, Share link actions and API, client-management tokens, invitation page, subscription JSON, rollback on failed startup, safe uninstall cleanup and updated smoke/install scripts.

## 26.12.24

- Security: restrict `--logfile` startup option to `/var/lib/saturn/logs`, add HSTS headers in HTTPS mode, fix `/root/saturn-signin.txt` creation umask, remove unneeded `saturn.service` sudoers entries, and bound post-auth `current_password` checks.
- Fixes: allow CSS `data:` images in CSP (restoring custom checkboxes and select arrows), bracket IPv6 addresses in quick-setup/custom setup, create pre-config backups for raw TOML and startup options, fix `acme.py` hostname normalization and per-host error isolation, fix `saturn info`/`saturn recover`/HTTPS install exit codes, and fix `smoke-install.sh` octal arithmetic on days 01–09.
- Compatibility: accept both `saturn://`, `saturn://`, and `saturn://` export deep links in both the Python panel and Go `saturn-server-panel`.
- Go `saturn-server-panel`: inject release version via `-ldflags`, release `p.mu` during PBKDF2 login verification, handle blocked SOCKS connections concurrently, prune scheduled backups to 7 copies, clear session cookie on TOTP changes, fix `aria-current`, upgrade binary on reinstall, add SVG favicon, and run Go tests/ship `saturn-server-panel-install.sh` in releases.
- Branding & docs: add hero banner, badges, SVG favicon, and fix stale service/documentation references.

## 26.12.22

- Add the standalone zero-dependency Go `saturn-server-panel` implementation with Linux `amd64` and `arm64` release archives.
- Add CI workflow for `saturn-server-panel` and attach server-panel Linux archives to GitHub releases.
- Clean up repository ignore rules for caches, editor state, and local specs.

## 26.11.26

First MVP release of the saturn web panel for a single Saturn Endpoint.

- Browser-first setup: managed HTTPS with Caddy, initial administrator credentials, and one-click node creation on the panel hostname.
- Install with one command and no domain: the panel binds to the server IP and prints its HTTP URL; one-click node creation also works when the panel is opened by IP.
- Dashboard with service states, node readiness, host resources, traffic and load history, certificate expiry warnings, and recent administrative activity.
- Client management with `saturn://` links, QR codes, TOML exports, per-client connection limits, and live counters from loopback Endpoint metrics.
- Saturn endpoint settings, TLS hosts, connection filters, advanced TOML editing, and startup options with reviewed diffs and automatic recovery.
- Xray routing editor with outbounds, ordered rules, geodata uploads, and Saturn cascades.
- Backups with verification, import, restore, and schedules; TOTP authenticator and IP allowlist; service logs and diagnostics.
- In-panel updates from official GitHub releases with a configuration snapshot and rollback on failure; updates wait for services to settle and `saturn recover` restores a saved copy.
- Minimal borderless interface in the agentsys-client style with dark and light themes.
- Release archive ships minified sources without documentation files; installed services skip bytecode caches.

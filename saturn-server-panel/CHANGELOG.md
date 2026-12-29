# Changelog

## 26.12.29

- Default Saturn Endpoint `SATURN_ENDPOINT_TAG` to `v1.0.1` (hardened server security, TCP mux, QUIC, TUN, and CLI fixes).
- Harden Go server panel: default `allow_private = false` in `prepareEndpoint()`, rotate only `-auto.backup` files, fix login lock TOCTOU, move `ParseMultipartForm` outside `p.mu`, validate `PublicURL`/`ShareSecret`/`Share`, and upgrade the systemd unit in `scripts/install.sh`.

## 26.12.28

- Point the Go module, installer defaults, and documentation links at the canonical `saturn-vpn` organization and `https://saturn-vpn.github.io/`.

## 26.12.27

- Rework `scripts/install.sh` for one-command fresh installs without a local archive: download `saturn-linux-<arch>.tar.xz` and `.sha256` from `saturn-vpn/saturn-panel` releases (overridable with `SATURN_PANEL_TAG`, `SATURN_PANEL_BASE_URL`/`BASE_URL`), verify SHA-256, extract and execute-check the `saturn` binary; show clear download errors.
- Download Saturn Endpoint `saturn-linux-<upstream>-<tag>.tar.gz` (default tag `v1.0.0`, `SATURN_ENDPOINT_TAG`) with `SHA256SUMS.txt` verification instead of stale TrustTunnel digests, extract `saturn-server` from `saturn-server`, `./saturn-server` or nested archive paths, and list available assets when the architecture checksum is missing.
- Updates now replace changed panel and Endpoint binaries together, verify `--version` before touching the service, wait for `/login` readiness, and restore the previous binaries if the updated service fails to start. Fresh-install failures remove the created unit, symlink, files, state and user/group; the lock file and `/usr/local/bin/saturn` symlink are safe for reinstallation.
- Installer output now includes the loopback URL, SSH tunnel command, sign-in file path, and the next steps (Settings -> Share links -> Public HTTPS URL -> Inbound/client -> Share link); the admin panel stays on loopback and TLS reverse proxy setup for `/s/<token>` remains the server owner's responsibility.
- Add stable share/subscription links per client: `https://<public-panel-origin>/s/sst_<base64url>` with HMAC-derived tokens from a server-side secret and monotonic per-client generations; `state.json` stores only the token SHA-256 digest, generation and secret, never the clear token or URL.
- Add public `GET`/`HEAD /s/<token>` before the admin allowlist and session checks: HTML invitation page (`Open in Saturn` deep link `saturn://v1?sub=...#<name>`, copyable share link, install guidance, embedded `/web/invite.css` and `/web/invite.js`, self-only CSP, no third-party resources) and JSON SubscriptionDocument v1 matching the direct link fields (`addresses`, `sni`, `pin_sha256`, `device_key`, `transport`, `stealth`, `padding`, `has_ipv6`, `dns`).
- Add `Public HTTPS URL` setting under Settings → Share links with `https://`-origin validation (no path/query/fragment/credentials/loopback), CSRF/allowlist protection and audit events; clear UI hint when unset.
- Add **Share link** / **Revoke share link** client actions and API `POST`/`DELETE /api/v1/inbounds/{id}/clients/{login}/share-link` (requires client-management permission, returns `409` for inactive clients or missing public URL, `404` for unknown resources).
- Lifecycle: repeat requests keep the link, password rotation changes `device_key` only, disable/expire returns `403`, revoke invalidates permanently and reissue uses a new generation; delete/move revoke the old link (`404`), copy creates a client without the source link; backups and old `state.json` remain compatible.
- No tokens, URLs or passwords are logged or audited; audit events record Inbound ID and login only. Updated `go.mod`, `scripts/install.sh` and docs links to `github.com/saturn-vpn`.
- Update the browser smoke test for the new share-link actions (exact Settings/Share link/Revoke link selectors).

## 26.12.24

- Inject release version into binaries via `-ldflags="-X main.version=$VERSION"`.
- Release `p.mu` during PBKDF2 password verification on `/login` and evict expired/oldest IP rate-limit entries instead of permanently blocking new IPs at 256.
- Add `Strict-Transport-Security` header under TLS, cache static CSS/JS/SVG assets, clear session cookie on TOTP changes, and fix `aria-current` navigation states.
- Accept both `saturn://v1?`, `saturn://v1?`, and `saturn://?` links in export validation and clipboard helper.
- Handle blocked SOCKS5 connections concurrently with a bounded semaphore.
- Retain latest 7 backups when scheduled backups run.
- Support upgrading the binary cleanly during `scripts/install.sh` reinstall with readiness retries.
- Add SVG favicon and stabilize `TestAuthenticatorEnrollmentAndReplay` across 30-second step boundaries.

## 26.12.22

- Independent Go panel, administrator sign-in, browser views and appearance presets.
- Isolated Saturn Inbounds with native link export, client expiry and live statistics.
- Persistent byte totals across managed Endpoint restarts and panel restarts.
- Linux AMD64 and ARM64 panel archives and checksums.
- Native integration tests for link import, verified TLS, concurrent tunnels, traffic, revocation and expiry.

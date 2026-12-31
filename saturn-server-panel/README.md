<p align="center">
  <img src="https://raw.githubusercontent.com/saturn-vpn/.github/main/assets/banners/saturn-panel.svg" alt="saturn-server-panel Banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/saturn-vpn/saturn-panel/actions/workflows/server-panel.yml"><img src="https://github.com/saturn-vpn/saturn-panel/actions/workflows/server-panel.yml/badge.svg" alt="Saturn Server Panel" /></a>
  <a href="https://github.com/saturn-vpn/saturn-panel/releases/latest"><img src="https://img.shields.io/github/v/release/saturn-vpn/saturn-panel?color=6C9CFF&label=release" alt="Latest Release" /></a>
  <a href="https://saturn-vpn.github.io/panel/go-server-panel"><img src="https://img.shields.io/badge/docs-saturn--vpn.github.io-8B5CF6" alt="Documentation" /></a>
  <img src="https://img.shields.io/badge/go-1.25%2B-00ADD8" alt="Go 1.25+" />
  <a href="../LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-3B82F6" alt="Apache 2.0 License" /></a>
</p>

<p align="center">
  <a href="https://saturn-vpn.github.io/">Home</a> ·
  <a href="https://saturn-vpn.github.io/panel/go-server-panel">Go Server Panel Docs</a> ·
  <a href="API.md">REST API</a> ·
  <a href="../README.md">Python Panel</a> ·
  <a href="https://github.com/saturn-vpn/saturn">SATURN</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-windows">Windows</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-macos">macOS</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-android">Android</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-ios">iOS</a>
</p>

# saturn-server-panel (Go)

Release **26.12.29** — Zero-dependency Go server panel managing multiple isolated **SATURN v1.0** (`saturn-server` `v1.0.1`) instances (QUIC/H3 + TCP/TLS H2 fallback, stealth decoy, Ed25519 device auth, byte quotas, expiry, customer portal `/client`, **share/subscription links `/s/<token>`**, and `/api/v1/*` REST API).

<p align="center">
  <img src="../docs/screenshots/go-panel-overview.png" alt="Saturn Go server panel overview" width="88%" />
</p>

## Installation

### One command (fresh server without a local archive)

Requirements:

- Linux on `x86_64` (`amd64`) or `aarch64` (`arm64`) with a running `systemd`.
- Root access (`sudo`).
- `bash`, `curl`, `tar`, `xz`, `sha256sum`, `ss`, `runuser`, `useradd`/`userdel`/`groupdel`, `getent`, `flock`, `awk`, `grep` (standard on Debian/Ubuntu and similar distributions).
- Outbound HTTPS access to `github.com` to download the panel archive, the Saturn Endpoint archive and their checksums.
- No domain, TLS certificate or reverse proxy is required for the admin panel: it listens on `127.0.0.1` only.

```bash
curl -fsSL -o /tmp/saturn-server-panel-install.sh \
  https://github.com/saturn-vpn/saturn-panel/releases/latest/download/saturn-server-panel-install.sh
sudo bash /tmp/saturn-server-panel-install.sh
```

No arguments are needed. The installer:

1. Downloads `saturn-linux-<arch>.tar.xz` and `saturn-linux-<arch>.tar.xz.sha256` from `https://github.com/saturn-vpn/saturn-panel/releases/latest/download/`, verifies the SHA-256 checksum, extracts the embedded `saturn` binary and checks that it runs.
2. Downloads `SHA256SUMS.txt` and `saturn-linux-<upstream>-<endpoint_tag>.tar.gz` from `https://github.com/saturn-vpn/saturn/releases/download/<endpoint_tag>` (default tag `v1.0.1`, `upstream` is `x86_64` or `aarch64`), verifies the checksum from `SHA256SUMS.txt`, extracts `saturn-server` and checks that it runs. If the release's checksum list has no entry for the current architecture, the installer stops with the list of available assets.
3. Creates the unprivileged `saturn-server-panel` system user, installs `/opt/saturn-server-panel/{saturn,saturn-server}`, the `saturn-server-panel.service` systemd unit, the `/usr/local/bin/saturn` CLI symlink, a free loopback port from `8080` to `8180`, and initializes `/var/lib/saturn-server-panel`.
4. Starts the service and waits until `http://127.0.0.1:<port>/login` responds and the service is active. If a fresh installation fails, it stops and removes the unit, symlink, files, state and system user/group it created. The lock file `/run/saturn-server-panel-install.lock` is reused by later runs and does not block reinstallation.

After installation the script prints the local URL, the SSH tunnel command, the path to the sign-in file and the next setup steps.

### Local panel archive

```bash
sudo bash scripts/install.sh /path/to/dist/saturn-linux-amd64.tar.xz
```

The single argument must be a panel archive named `saturn-linux-<arch>.tar.xz` with an adjacent `saturn-linux-<arch>.tar.xz.sha256` file (this is what `scripts/build-release.sh` produces). The Saturn Endpoint is still downloaded and verified from its GitHub release as described above.

### Where to find the password and manage the service

- Initial administrator login and password: `/etc/saturn-server-panel/sign-in` (root only):

  ```bash
  sudo cat /etc/saturn-server-panel/sign-in
  ```

- The admin panel is bound to loopback only. From your computer open an SSH tunnel and browse `http://127.0.0.1:<port>/`:

  ```bash
  ssh -L 8080:127.0.0.1:8080 USER@SERVER
  ```

- Service control and logs:

  ```bash
  systemctl status saturn-server-panel.service
  journalctl -u saturn-server-panel.service
  saturn version
  ```

- Password reset (prints a new password and also clears TOTP and the admin IP allowlist; stop the service first because it holds the state lock):

  ```bash
  sudo systemctl stop saturn-server-panel.service
  sudo saturn reset-password -state /var/lib/saturn-server-panel
  sudo systemctl start saturn-server-panel.service
  ```
- Port: `/etc/saturn-server-panel/port`; state and backups: `/var/lib/saturn-server-panel`; service account: `saturn-server-panel`.

### Updating

Re-run the same one-command install (or the local archive command) with the new release. The installer downloads and verifies the new panel and Saturn Endpoint binaries before touching the running installation. If either binary changed, it stops the service, replaces the changed files (both are checked, so the Endpoint is not left behind), starts the service and waits for `/login` again. If startup fails it restores the previous binaries and attempts to start them again. Configuration, state and credentials are preserved. If both binaries are already current, the installer only checks that the service is running and ready.

### Environment overrides (forks and tests)

- `SATURN_PANEL_TAG` — panel release tag; when set and no base URL is given, panel assets are fetched from `https://github.com/saturn-vpn/saturn-panel/releases/download/<tag>/`.
- `SATURN_PANEL_BASE_URL` (or alias `BASE_URL`) — base URL containing `saturn-linux-<arch>.tar.xz` and `.sha256`.
- `SATURN_ENDPOINT_TAG` — Saturn Endpoint release tag, default `v1.0.1`.
- `SATURN_ENDPOINT_BASE_URL` — base URL containing `SHA256SUMS.txt`, `saturn-linux-<upstream>-<tag>.tar.gz`; default `https://github.com/saturn-vpn/saturn/releases/download/<tag>`.

### Next steps: public share links

1. Open the panel through the SSH tunnel and go to **Settings -> Share links -> Public HTTPS URL**. Enter the public HTTPS origin that will proxy to the panel (for example `https://panel.example.com`; origin only, no path, query, fragment or credentials). Without a public URL the **Share link** action shows `Set public HTTPS URL in Settings`; direct `saturn://` links still work.
2. Create an Inbound and a client, then press **Share link** and copy the link (`https://panel.example.com/s/sst_...`).
3. The admin panel itself stays on `127.0.0.1` and this installer does not configure TLS or a reverse proxy. To make `https://<public-panel-origin>/s/<token>` reachable by users, configure your own TLS-terminating reverse proxy (for example Caddy or nginx) in front of `http://127.0.0.1:<port>` for the `/s/` path and protect the admin paths separately. The proxy is the server owner's responsibility.

## Quick Verification

```bash
bash -n scripts/install.sh scripts/build-release.sh scripts/test-native.sh
gofmt -l .
go vet ./...
SATURN_TEST_ENDPOINT=/path/to/saturn-server \
SATURN_TEST_CLIENT=/path/to/saturn-client \
SATURN_TEST_TARGET_IP=127.0.0.2 \
go test -v -count=1 ./...
```

Connection links use the canonical `saturn://v1?...#<name>` format.

## Share links and public URL

Each client can have one stable user-facing share/subscription link:

```text
https://<public-panel-origin>/s/sst_<43 base64url characters>
```

Set **Settings -> Share links -> Public HTTPS URL** to the panel origin before issuing share links (for example `https://panel.example.com`). Only an HTTPS origin is accepted: no path, query, fragment, credentials, loopback or `localhost`. Without it the **Share link** action shows `Set public HTTPS URL in Settings`, API issuance returns `409`, and the direct `saturn://` link remains available.

- In each Inbound's client row use **Share link** to display and copy the link, and **Revoke share link** to invalidate it. The link is shown again on repeat requests because it is derived from a server-side subscription secret (`ShareSecret`), the Inbound ID, the client login and a monotonic per-client generation. `state.json` stores only the token's SHA-256 digest (`Share.Digest`), the generation and the server secret - never the clear token or URL. Tokens, links and passwords are never logged or written to the audit trail (audit records `inbound.client_share_issued` / `inbound.client_share_revoked` with Inbound ID and login only).
- **Lifecycle:** repeat requests return the same link. Rotating the client password changes `device_key` in the JSON document but keeps the token. Disabling or expiring the client returns `403`; enabling it restores access. Revoking removes the active record permanently; the next issue creates a new generation and a different token. Deleting the client/Inbound removes access (`404`); moving a client to another Inbound clears its share link and records a revocation; copying creates a fresh client without the source share link. Restoring a backup preserves the public URL, secret and per-client share records. Older `state.json` files without these fields load unchanged.
- **Public behavior:** `GET`/`HEAD /s/<token>` is handled before the admin IP allowlist and session checks, like `/client`. Unknown, malformed, revoked or deleted tokens return `404`; disabled, expired, over-quota clients and disabled Inbounds return `403`; a stopped Endpoint returns `409`; `HEAD` never returns a body. All share responses send `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow` and `X-Content-Type-Options: nosniff`.
  - With an `Accept` header containing `text/html` and not `application/json`, the panel serves a self-contained invitation page (client name, host, **Open in Saturn** deep link `saturn://v1?sub=<encoded share URL>#<name>`, copyable share link and client installation guidance). It uses only the embedded `/web/invite.css` and `/web/invite.js` assets with the panel's self-only CSP; there are no third-party resources or inline scripts/styles. No QR code is generated (the panel stays dependency-free; the Python panel generates QR codes for direct links).
  - Otherwise the panel serves the subscription document consumed by Saturn clients (`saturn-client-shared/src/Saturn.Core/Subscriptions/SubscriptionClient.cs`): `{"version":1,"name":"...","addresses":["public:port"],"sni":"...","pin_sha256":"<leaf cert SHA-256>","device_key":"<Ed25519 device seed>","transport":"auto","stealth":true,"padding":true,"has_ipv6":true,"dns":null}`. The fields match the direct `saturn://v1?...#name` link, so clients can refresh a subscription without changing the URL.
- **Admin API:** `POST /api/v1/inbounds/{id}/clients/{login}/share-link` issues or repeats the link and returns `{"url":"https://.../s/sst_..."}`; `DELETE` on the same path revokes it (`204`). Both require a token with client-management permission. See [API.md](API.md).

The Python `saturn-panel` remains the entry point for its own managed HTTPS/Caddy installation; this Go panel is an independent loopback-administered service (`saturn serve -listen 127.0.0.1:...`). Put a TLS-terminating reverse proxy in front if the public share origin must accept browser traffic from the internet.

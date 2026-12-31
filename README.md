<p align="center">
  <img src="https://raw.githubusercontent.com/saturn-vpn/.github/main/assets/banners/saturn-panel.svg" alt="saturn-panel Banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/saturn-vpn/saturn-panel/actions/workflows/ci.yml"><img src="https://github.com/saturn-vpn/saturn-panel/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/saturn-vpn/saturn-panel/actions/workflows/server-panel.yml"><img src="https://github.com/saturn-vpn/saturn-panel/actions/workflows/server-panel.yml/badge.svg" alt="Saturn Server Panel" /></a>
  <a href="https://github.com/saturn-vpn/saturn-panel/releases/latest"><img src="https://img.shields.io/github/v/release/saturn-vpn/saturn-panel?color=6C9CFF&label=release" alt="Latest Release" /></a>
  <a href="https://saturn-vpn.github.io/panel/"><img src="https://img.shields.io/badge/docs-saturn--vpn.github.io-8B5CF6" alt="Documentation" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-3B82F6" alt="Apache 2.0 License" /></a>
</p>

<p align="center">
  <a href="https://saturn-vpn.github.io/">Home</a> ·
  <a href="https://saturn-vpn.github.io/panel/">Panel Docs</a> ·
  <a href="https://saturn-vpn.github.io/panel/go-server-panel">Go Server Panel</a> ·
  <a href="https://saturn-vpn.github.io/panel/api-reference">REST API</a> ·
  <a href="https://github.com/saturn-vpn/saturn">SATURN</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-windows">Windows</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-macos">macOS</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-android">Android</a> ·
  <a href="https://github.com/saturn-vpn/saturn-client-ios">iOS</a>
</p>

# saturn-panel

Release **26.12.29** — A self-hosted web administration panel for **Saturn** VPN endpoints, plus the standalone zero-dependency Go **`saturn-server-panel`** multi-inbound panel inside [`saturn-server-panel/`](saturn-server-panel/README.md). Manage clients, issue stable revocable invite/subscription links (`https://HOST/s/<token>`, `saturn://` deep links and QR codes), configure TLS hosts and server settings from the browser, route traffic through Xray and upstream cascades, and monitor service health.

## Screenshots

<table>
  <tr>
    <td align="center" width="50%"><img src="docs/screenshots/panel-dashboard.png" alt="Saturn control panel dashboard" /><br/><sub><strong>Dashboard</strong></sub></td>
    <td align="center" width="50%"><img src="docs/screenshots/panel-clients.png" alt="Client export with share link and QR code" /><br/><sub><strong>Client export &amp; QR</strong></sub></td>
  </tr>
</table>

<p align="center">
  <img src="docs/screenshots/panel-invite.png" alt="Public HTTPS one-click invite page" width="380" />
</p>

## Two panels at a glance

| Panel | Stack | Best for |
| --- | --- | --- |
| **Python `saturn-panel`** (primary) | Python 3.9+, Waitress, Caddy, Xray | Single-server one-command install with managed HTTPS, first node, `owner` client, QR codes, TOTP, backups, and rollback updates |
| **[Go `saturn-server-panel`](saturn-server-panel/README.md)** | Zero-dependency Go stdlib | Compact loopback-administered multi-inbound server with isolated endpoints, quotas, client portal, and REST API |

## Quick start (one command)

Requires systemd and Python 3.9 or later on Debian or Ubuntu, on x86-64 (ARM64 only where the Saturn release publishes a `linux-aarch64` archive).

1. Run one command on the server. On a fresh install it also creates the first node and the first client `owner`, starts Saturn Endpoint (v1.0.1) and verifies its `check-config` and loopback `/health`:

   ```bash
   curl -fsSL -o /tmp/saturn-bootstrap.sh https://github.com/saturn-vpn/saturn-panel/releases/latest/download/bootstrap.sh
   sudo bash /tmp/saturn-bootstrap.sh
   ```

2. Copy the printed link: the panel URL and sign-in credentials are saved to `/root/saturn-signin.txt` (`0600`). For a stable invite link use managed HTTPS:

   ```bash
   sudo bash /tmp/saturn-bootstrap.sh --domain panel.example.com
   ```

   Point the domain's DNS records at the server first and allow inbound TCP 80 and 443 for Caddy. The installer prints the invite link `https://panel.example.com/s/<token>` and the `Open in Saturn` deep link, saves both to `/root/saturn-signin.txt`, and opens the VPN node on TCP/UDP port **8443** (Caddy owns 443).
3. Open the link on the client device (or scan its QR code in the panel), then connect.

Installation artifacts: the panel, `saturn-server` v1.0.1, `saturn-client` v1.0.1 (both verified against the `SHA256SUMS.txt` of the Saturn release) and Xray v26.11.9 (pinned checksum). Credentials never appear in the journal; the installer prints them once and saves them to the root-only file.

### Without a domain (HTTP, direct link)

With no flags the panel runs on `http://SERVER-IP:8080/saturn/`, and the first node listens on TCP/UDP **443** with a self-signed certificate, `owner` as the first client, and the public IP recorded for exports. Because the panel has no HTTPS origin, no one-click invite link is minted: the installer prints a direct `saturn://v1?...` link and recommends installing with `--domain` for a stable, revocable invite link. Open the listed TCP/UDP ports in the cloud/host firewall (TCP 8080 for the panel, and 443 for the VPN node).

If the URL does not open, allow TCP 8080 in the cloud/host firewall. Without opening a port, install with `--local` and tunnel it:

```bash
ssh -L 8080:127.0.0.1:8080 USER@SERVER
```

Pass `--no-auto-node` to skip automatic node creation and configure Saturn in the browser instead. `--local` and `--external-proxy` also skip node creation. From a working tree, use `sudo bash install.sh --source "$PWD"` with the same flags.

### Access modes

- Default (no flags): plain HTTP on the server IP at port 8080, auto-created node on 443. Pass `--port 8088` to change the panel port.
- `--domain HOST`: managed HTTPS with Caddy; auto-created node on 8443; invite link is enabled.
- `--local`: SSH-only access on `127.0.0.1:8080`; use `ssh -L 8080:127.0.0.1:8080 USER@SERVER`. No automatic node.
- `--external-proxy`: keep an existing HTTPS proxy; forward the whole host (including `/s/`) to `127.0.0.1:8080`. No automatic node.
- `--no-auto-node`: fresh install only; skip node creation.

The installer refuses a port below 1024 or one already in use, and it writes the chosen port and bind address to `/etc/default/saturn`.

For a fresh installation with managed Caddy HTTPS, the custom setup form and **TLS & Certificates** also offer Let's Encrypt. Point a VPN hostname at this server and open TCP port 80 for HTTP-01. Use a separate VPN hostname when the certificate must be publicly trusted; the one-click path uses the panel hostname with a self-signed endpoint certificate. Certbot stores VPN certificates privately under `/var/lib/saturn/acme`, and `saturn-acme.timer` runs renewal checks and reloads an active endpoint after a validated certificate change.

See the [capability map](docs/capabilities.md) for the deployment layers and initial endpoint fields.

The panel and VPN endpoint use separate TLS configurations. With managed HTTPS, use VPN port 8443 by default because Caddy uses port 443. Pass `--external-proxy` on a fresh install if you already operate an HTTPS proxy. Forward the entire panel path to `127.0.0.1:8080` and set `X-Forwarded-For` and `X-Forwarded-Proto` from trusted request data. For an SSH-only installation, pass `--local` and open [127.0.0.1:8080/saturn/](http://127.0.0.1:8080/saturn/) through this tunnel.

```bash
ssh -L 8080:127.0.0.1:8080 USER@SERVER
```

Under **Settings**, change the panel path, username, password, or public VPN address used for exports. When running behind an HTTPS proxy, forward the full panel path and enable HTTPS-only cookies. To change the HTTP bind address or port, set `SATURN_BIND` and `SATURN_PORT` in `/etc/default/saturn` and restart `saturn.service`.

The following command generates a new administrator password and prints the current panel path. Add `--path /saturn` to reset the path as well.

```bash
sudo -u saturn env SATURN_STATE=/var/lib/saturn \
  /opt/saturn/venv/bin/python /opt/saturn/app.py --reset-login
```

In **Settings**, set up a TOTP authenticator, choose an optional IP allowlist, or open **Administrative activity** to review sign-ins and changes. Enable the authenticator by scanning the QR code and entering its six-digit code. Changing the authenticator signs out other sessions. A nonempty allowlist must include your current address. Use IP addresses or CIDR ranges and keep access to the server console if your address changes. With an external reverse proxy, configure it to supply the verified client IP as described above.

If you lose the authenticator or the allowlist blocks your address, use the password reset command from the server console. Add `--clear-totp`, `--clear-allowlist`, or both to clear the affected settings. Backups containing panel settings also contain the authenticator secret.

The installer verifies the release archive's SHA-256 checksum before installing it.

## Updates

Open **Updates** to check the latest stable GitHub release, read its notes, compare bundled component versions, and install a compatible release. The panel asks for the current administrator password before queuing the update. A systemd service continues the install while the panel restarts. Follow the result under **Update log**. The release bundle pins the Endpoint, Client, and Xray versions tested together.

```bash
saturn version
sudo saturn update
sudo saturn update --version 26.12.29
```

The installer selects the latest stable GitHub release by default. It preserves `/etc/saturn`, `/var/lib/saturn`, systemd drop-in files, and `/etc/default/saturn`. It restarts active services, which can briefly interrupt VPN connections. If the panel fails to start after an update, the installer restores the previous application files and restarts the services; a slow VPN unit only gets a warning instead of rolling back the panel. Older releases cannot be installed over a newer one.

If an update still fails and prints a recovery directory, restore that copy:

```bash
sudo saturn recover /var/tmp/saturn-recovery.<id>
sudo saturn info
journalctl -u saturn -n 50 --no-pager
```

`saturn recover` without a directory uses the newest `/var/tmp/saturn-recovery.*` copy. The update log now dumps the failing unit's status and journal lines before restoring.

## Backups

Use **Backups** to select configuration components, create a ZIP archive, verify its SHA-256 checksums, and download a copy. saturn stores archives under `/var/lib/saturn/backups` with private permissions. Archives include passwords and private keys. Keep off-server copies in protected storage. Endpoint backups include and restore Certbot configuration when available. Geodata backups include supported custom `.dat` files as well as `geoip.dat` and `geosite.dat`. Retain a separate backup of other certificate files stored outside `/etc/saturn`.

Import a trusted saturn archive in **Backups**, then select **Restore** and confirm with your current administrator password. Browser imports must fit within the panel's 64 MiB request limit. Restoring replaces the matching managed files. Active services may restart, and saturn restores the previous files if they fail to start. A full Endpoint snapshot can also start a stopped Endpoint. Restoring panel settings signs out existing sessions and switches to the archived panel path and login credentials.

Backups of **Client credentials and profiles** also include active invite-link records, so restoring the backup preserves existing invite links for the restored clients. Under **Automatic backups**, choose a daily or weekly schedule and the components to include. saturn keeps the seven newest automatic copies. The installer also creates a configuration snapshot before updating an existing installation. These copies appear in **Backup history**, where you can delete unneeded archives after confirming your administrator password.

## Releases

Versions are named by publication date: `YY.MM.DD`. Work takes place on the `dev` branch. GitHub Actions runs on pushes to `dev` and `main`, and on pull requests. CI checks Python, JavaScript, and Bash, then tests installation, updates, and rollback on Linux. To prepare a release, set `VERSION` and add a [CHANGELOG.md](CHANGELOG.md) entry for the publication date on `dev`. After the changes pass review and CI, merge `dev` into `main` and push the matching date tag on the day of publishing.

```bash
git tag -a 26.12.29 -m "saturn 26.12.29"
git push origin 26.12.29
```

The **Release** workflow verifies that the tag matches the publication date, reruns the checks, and publishes the archive, SHA-256 checksum, bootstrap script, and compatibility metadata. Run `bash scripts/package.sh` to build the archive locally; it ships minified sources without documentation files. Published artifacts are available from [GitHub Releases](https://github.com/saturn-vpn/saturn-panel/releases).

## Dashboard

The dashboard shows the state of the panel, Saturn Endpoint, Xray routing, and Caddy when it is managed by saturn. A readiness checklist links the remaining setup steps, and endpoint or Xray can be restarted without SSH. It also shows host CPU, memory, disk space, uptime, client totals, real host traffic, load and traffic history for 1 hour, 24 hours, 7 days, or 30 days, certificate expiry warnings, and recent administrative activity. Connected client accounts appear only when the Endpoint exposes metrics; the panel does not invent session or per-client traffic values.

Panel settings are cached by file version, service states are queried in one systemctl call, certificate inspection is reused until the file changes, and static assets are cacheable. Caddy compresses managed HTTPS responses. The Waitress service handles eight concurrent requests by default.

Recent activity is stored privately in `/var/lib/saturn/activity.jsonl` and is also written to the panel journal. It records sign-ins, rejected attempts, configuration changes, backup and update operations, and other administrative actions without storing passwords or form contents.

## Saturn and clients

The endpoint page is split into General, Protocols, Network, and Services & advanced tabs. Each change is validated, previewed as a TOML diff, backed up, written atomically, and applied with an endpoint restart only after the preview is accepted.

In each client card, set HTTP/1.1 and HTTP/2 or HTTP/3 connection limits (mapped to `max_sessions` in `devices.toml`). Blank limits inherit the Endpoint defaults. To display native session counts, traffic counters, and observed IPs in client cards, configure the loopback metrics listener in **Endpoint settings**. Traffic counters reset when the Endpoint restarts.

Use **Saturn → Services & advanced** to configure protocol buffers and limits, native forwarding, ICMP, Prometheus metrics, or HTTPS subscriptions. Open **Connection filters** from the same tab to add, reorder, and preview native inbound rules. The advanced TOML editor and startup options are on the same page. saturn saves a configuration backup before applying either form and restores the previous files if the Endpoint fails to restart. The dashboard restarts the endpoint or Xray on request and checks whether the node is ready.

- **Clients and invite links.** Create, edit, enable, disable, or delete clients individually, and apply enable, disable, or delete to selected clients in one operation. Filter by status or search usernames, groups, devices, and notes. **Export** issues one stable HTTPS link per client, `https://HOST/s/<token>` (token prefix `sst_`, stored only as a SHA-256 digest): browsers get an invitation page with an `Open in Saturn` deep link (`saturn://v1?sub=...#name`), a QR code and a copy button; Saturn clients and `curl` get the subscription JSON. Changing the server address, port, certificate or client password keeps the token; the same link returns the updated profile. **Revoke invite link** invalidates the token permanently and the next export creates a new one. Disabling a client returns HTTP 403 while its link is kept, deleting it returns 404. A direct `saturn://` link and TOML export remain available as a compatibility fallback. With an `http://` panel (no `--domain`), the panel shows "HTTPS required for one-click links" and only offers the direct link. Tokens are never written to the audit trail or logs. The panel keeps disabled credentials and client profiles under `/var/lib/saturn`, so include that directory in protected backups.
- **TLS & Certificates.** Add, edit, and remove TLS hosts for VPN traffic, health checks, speed tests, and reverse proxies. Select existing files readable by `saturn` or upload a PEM certificate chain and private key. The panel checks the hostname, validity period, and key before applying changes, and displays expiry warnings and recent changes. For certificates renewed outside saturn, reload the endpoint after updating the files.
- **Configuration.** The editor opens `vpn.toml`, `hosts.toml`, the client credentials file, and the connection filter file. The panel keeps those files and derives Saturn v1.0 `server.toml`/`devices.toml` from them. Keep the credentials and filter files inside `/etc/saturn`. Use **Startup options** to set the log level, log file, and thread count. Before every restart the panel validates the generated configuration with `saturn-server check-config` and, when the metrics listener is configured, polls `GET /health`.
- Applying server configuration restarts services and may interrupt connections. If startup fails, the panel restores the previous files and attempts to restart the service. Back up both `/etc/saturn` and `/var/lib/saturn`.

To switch to an existing credentials or filter file, change only its path in `vpn.toml`. After saving, the editor opens the selected file. You can save routing settings with routing disabled before configuring the endpoint.

The installer stops if it finds an unmanaged `saturn.service`. To migrate an existing installation, back it up, move the configuration and certificates into `/etc/saturn`, verify the paths and permissions for `saturn`, then retire the old service before installing. Reinstalling preserves the endpoint configuration, admin account, routing settings, and uploaded geodata files.

[Saturn README](https://github.com/saturn-vpn/saturn/blob/v1.0.1/README.md) | [Saturn protocol specification](https://github.com/saturn-vpn/saturn/blob/v1.0.1/docs/SPEC.md)

## Routing and cascades

1. Add an outbound. The built-in `direct` (Freedom) and `block` (Blackhole) outbounds are available immediately. The editor supports HTTP, SOCKS5, VLESS, VMess, Trojan, Shadowsocks, and Saturn. For VLESS, VMess, Trojan, and Shadowsocks, it also exposes TCP, WebSocket, gRPC, and XHTTP transport options and TLS or REALITY fields. Choose a combination supported by the remote server and validate it with Xray. Use JSON for configurations outside the form.
2. For a Saturn cascade, enter the remote addresses, TLS SNI, and device key (with an optional certificate pin SHA-256). You can also paste the `[server]` TOML export or a full Saturn Client v1.0 TOML configuration. saturn-client starts a separate local SOCKS5 listener for each cascade.
3. Add rules in evaluation order. The first match selects the outbound. Set a default outbound for the remaining traffic. All specified fields in a rule must match.
4. Enable routing. Saturn sends traffic to Xray through a local SOCKS5 listener. Disabling routing restores the previous `forward_protocol`.

| Field | Examples |
| --- | --- |
| Domains | `domain:example.org`, `full:app.example.org`, `regexp:^.*\.example\.org$`, `geosite:category-ads-all`, `ext:custom-site.dat:group` |
| IP | `203.0.113.0/24`, `geoip:private`, `ext:custom-ip.dat:group` |
| Ports | `80,443,1000-2000` |

Upload additional Xray `.dat` databases under **Geodata files**. An optional SHA-256 value verifies uploads before replacement. Use **Verify SHA-256** to calculate a stored file's checksum or compare it with an expected value. Xray provides the default `geosite.dat` and `geoip.dat` files. Use **Validate in Xray** to inspect a draft without applying it. The JSON editor supports advanced rule fields and nested outbound settings.

Xray receives the destination address, port, and hostname when available. Rules apply to all clients through the shared SOCKS5 inbound. Use IP rules for connections without an available hostname. UDP support depends on the outbound. HTTP proxies handle TCP.

[Xray routing rules and geodata](https://xtls.github.io/en/config/routing.html) | [Xray outbounds](https://xtls.github.io/en/config/outbound.html) | [Saturn Client CLI](https://github.com/saturn-vpn/saturn/blob/v1.0.1/README.md)

## Design references

| Reference | How saturn uses it |
| --- | --- |
| [agentsys-client](https://github.com/smoothie-ws/agentsys-client) | The interface style: borderless controls, derived tones, rounded highlights, dark and light themes. |
| [wg-easy](https://github.com/wg-easy/wg-easy) | The client list is the landing page, and exports are available from each client's actions. |
| [3x-ui](https://github.com/MHSanaei/3x-ui/blob/main/docs/content/docs/en/operations/outbounds-routing.mdx) | Named outbounds, ordered rules, geodata, and advanced editing. |
| [Saturn v1.0 node](https://github.com/saturn-vpn/saturn/blob/v1.0.1/README.md) | saturn preserves the panel TOML files, generates `server.toml`/`devices.toml` for `saturn-server`, and sends traffic through one SOCKS5 outbound to a separate router. |

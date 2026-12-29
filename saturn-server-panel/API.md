# Administrative API

Create a named token in **Settings → API tokens** and copy it when issued. Tokens default to read-only. Select the client-management permission explicitly to create and edit clients, export their links, and issue or revoke share links. Send the token in the `Authorization: Bearer` header over HTTPS or through an SSH tunnel to the loopback listener. Revoke a token to stop access immediately.

## Inbounds

```sh
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" http://127.0.0.1:8080/api/v1/inbounds
```

```json
[{"id":"0123456789abcdef01234567","name":"Main","listen_address":"0.0.0.0:8443","public_address":"vpn.example.com:8443","enabled":true,"running":true,"client_count":1}]
```

## Clients

Substitute the Inbound ID returned by the first request.

```sh
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients
```

```json
[{"name":"Laptop","login":"vpn-0123456789abcdef","tags":["Office"],"enabled":true,"expires_at":null,"quota_bytes":0,"max_http2_connections":0,"quota_reached":false}]
```

The API returns `401` for invalid or revoked tokens, `403` for missing permissions and `404` for missing resources. Error responses use `{"error":"message"}`. Collection responses omit VPN passwords and connection links. Zero represents unlimited for quotas and connection caps.

## Create a client

```sh
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" -H 'Content-Type: application/json' \
  --data '{"name":"Laptop"}' http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients
```

Success returns HTTP `201` and the client metadata, including its login. When the Inbound is active, creation may restart its Endpoint.

## Export a connection link

```sh
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" \
  http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients/vpn-0123456789abcdef/link
```

Success returns `{"link":"saturn://v1?…"}`. Treat this response as a credential. A client without active access returns HTTP `409`.

## Share link and subscription

Share links require a public HTTPS origin configured in **Settings → Share links** (`Public HTTPS URL`, for example `https://panel.example.com`). Only the origin is accepted: `https://` with no path, query, fragment or credentials. When it is not set, issuing a share link returns HTTP `409` and the panel shows **Set public HTTPS URL in Settings**. The direct `/link` export remains available.

The canonical share URL is `https://<public-panel-origin>/s/sst_<43 base64url characters>`. The panel stores only the SHA-256 digest of the token, the server-side subscription secret and the client's generation counter; repeat requests return the same link, and the token is never written to logs or audit events.

### Issue or repeat a share link

```sh
curl -fsS -X POST -H "Authorization: Bearer $SATURN_TOKEN" \
  http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients/vpn-0123456789abcdef/share-link
```

Requires client-management permission. Success returns HTTP `200` with `{"url":"https://panel.example.com/s/sst_..."}` and the link stays the same on repeat requests. Returns `401` without a valid token, `403` for a read-only token, `404` for an unknown Inbound or client, and `409` when no public URL is configured or the client is disabled, expired, over quota, has no running Endpoint or its Inbound is disabled. Treat the returned URL as a credential. The link itself is not logged.

### Revoke a share link

```sh
curl -fsS -X DELETE -H "Authorization: Bearer $SATURN_TOKEN" \
  http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients/vpn-0123456789abcdef/share-link
```

Requires client-management permission. Returns HTTP `204` on success (also when the client has no active share link) and `404` for an unknown Inbound or client. A revoked token stops working permanently; the next issue returns a different token. Rotating the client password keeps the same share link but changes `device_key` in the JSON document. Deleting the client or its Inbound, or moving the client to another Inbound, revokes the old link (`404`); copying a client creates an independent client without the source share link.

### Public share URL behavior

`GET` or `HEAD` on `/s/<token>` is public: it does not require an admin session or cookie and is handled before the admin IP allowlist, like `/client`. Responses send `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`, and `X-Content-Type-Options: nosniff`.

- When the `Accept` header contains `text/html` and does not contain `application/json`, the response is `200 text/html; charset=utf-8` with an invitation page: client name, server host, an **Open in Saturn** button targeting `saturn://v1?sub=<url-encoded share URL>#<name>`, the share link for copying, and installation guidance. The page loads only `/web/invite.css` and `/web/invite.js` (no third-party resources or inline scripts/styles). No QR code is generated.
- Otherwise the response is `200 application/json; charset=utf-8` with the Saturn subscription document:

```json
{"version":1,"name":"Laptop","addresses":["vpn.example.com:8443"],"sni":"vpn.example.com","pin_sha256":"<64 lowercase hex>","device_key":"<64 lowercase hex>","transport":"auto","stealth":true,"padding":true,"has_ipv6":true,"dns":null}
```

  The fields match the direct `saturn://v1` link: `addresses` is the public address, `sni` the TLS name, `pin_sha256` the leaf certificate SHA-256, and `device_key` the Ed25519 device seed. `device_key` changes after password rotation while the token stays valid.
- `HEAD` returns the same status and headers without a body.
- Statuses: unknown, malformed, revoked or deleted tokens return `404`; disabled or expired clients, disabled Inbounds and clients over quota return `403`; a missing running Endpoint or an unconfigured/cleared Public HTTPS URL returns `409`. The `Content-Type` is `text/plain` for error responses.

## Edit a client

```sh
curl -fsS -X PATCH -H "Authorization: Bearer $SATURN_TOKEN" -H 'Content-Type: application/json' \
  --data '{"enabled":false,"tags":["Office"]}' \
  http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients/vpn-0123456789abcdef
```

Supported fields are `name`, `tags`, `enabled`, `expires_at`, `quota_bytes`, and `max_http2_connections`. Use an RFC 3339 timestamp for expiry or an empty string to clear it. Use an empty array to clear tags. Omitted or null fields are left unchanged. Success returns HTTP `200` and the updated metadata. Changes to access or limits may restart the Inbound.

## Read or reset traffic totals

```sh
client=http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients/vpn-0123456789abcdef
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" "$client/usage"
curl -fsS -X POST -H "Authorization: Bearer $SATURN_TOKEN" "$client/usage/reset"
```

A read returns `{"username":"vpn-0123456789abcdef","sessions":null,"rate":null,"inbound":17,"outbound":5}`.
Traffic is measured in bytes. A null session count indicates live sessions are unavailable. If there is no live or saved sample, the API returns HTTP `503`. Reset requires client-management permission and returns HTTP `204`.
When two recent native samples are available, `rate` contains `inbound_bytes_per_second` and `outbound_bytes_per_second`.

## Read host metrics

```sh
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" http://127.0.0.1:8080/api/v1/host
```

The response contains `current` and `history` with CPU percentage, RAM and state-volume sizes in bytes, server uptime in seconds and aggregate byte rates across non-loopback interfaces in the host network namespace. Interface layers can count the same packet more than once. The history holds up to 1,440 minute samples and resets when the panel restarts. Missing readings are null.

# cf-dns-gateway

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

A Cloudflare Worker that is the **only** holder of your Cloudflare DNS zone tokens. Home servers
call it instead of Cloudflare and can make only a narrow, per-server set of DNS changes.

## Why

Cloudflare API tokens can only be scoped to whole zones: a server that gets a token to renew
certificates or publish a CNAME can also rewrite every other record in the zone. Here the servers
hold no Cloudflare token at all, only a per-server key for this gateway. The gateway checks every
request against a policy and audits every write attempt (optionally to Telegram).

## APIs

### A. ACME DNS-01 (lego `httpreq`, e.g. Traefik)

`POST /acme/present` and `POST /acme/cleanup`, body `{"fqdn": "_acme-challenge.i.example.org.", "value": "<TXT value>"}`.
Auth: HTTP Basic, username = server name, password = that server's key.

- `present`: only for names in the zone's `acmeNames`. Creates a TXT (ttl 60, comment `managed-by:<server> acme`); an identical TXT is left alone (200).
- `cleanup`: deletes only TXT records with that name and that exact value (Cloudflare's surrounding quotes are ignored). Nothing to delete is still 200.

### B. Subset of the Cloudflare API v4

Base URL `https://<host>/client/v4`, header `Authorization: Bearer <server key>`.
Routes under `/zones/{zone_id}/dns_records`: `GET` (list), `POST`, `PUT /{id}`, `PATCH /{id}`, `DELETE /{id}`.

- `GET` forwards only the filters `name`, `name.exact`, `name[exact]`, `type`, `comment.exact`, `comment[exact]` (anything else, e.g. `content.contains`, is dropped). It always asks Cloudflare for `page=1&per_page=5000`, filters `result` to readable names, and paginates locally: `result_info` is `{page, per_page (default 100), count, total_count, total_pages}` of the filtered list.
- Writes are forwarded with the zone token after the policy check. Only `CNAME` records, `proxied` must be false.
- Responses keep Cloudflare's envelope. Rejections: `401` bad/missing auth, `403` policy, `404` unknown zone or route, `409` name owned by another server.

`GET /` returns `{"name":"cf-dns-gateway","source":"..."}` (AGPL section 13 source offer).

## Policy

| | owned zone | legacy zone |
|---|---|---|
| create | name matches `recordPattern`, not in `reserved`, content = `targets[server]`; comment forced to `managed-by:<server>`; any other record on that name with a different comment gives 409; own CNAME on that name is updated instead of duplicated | name matches pattern, not reserved, not the apex, content = `targets[server]`; client comment kept |
| update | existing is a CNAME with own comment; merged result must satisfy the create rules | existing is a CNAME matching the pattern whose content is any configured target; new content = own target |
| delete | existing is a CNAME with own comment and content = own target | forbidden (403) |
| read | names matching `recordPattern` (any owner) | names matching `recordPattern` |

Everything else is 403. Names are compared lowercased without the trailing dot. TXT only via API A.

Additional rules:

- Renaming is forbidden in both modes (PUT/PATCH whose name differs from the existing record's is 403); delete and create instead.
- Any non-ASCII character in `name`, `content` (or an ACME `fqdn`/`value`) is 403, because lowercasing can fold it into ASCII (U+212A becomes `k`). The content forwarded upstream is canonical (trimmed, lowercased, one trailing dot removed). Only `type`, `name`, `content`, `ttl`, `proxied` and (owned: forced / legacy: client) `comment` are ever sent upstream.
- Reading, updating or deleting a record id outside `recordPattern` gives a 404 identical to Cloudflare's "Record does not exist." (no id oracle).
- `recordPattern` must start with `^` and end with `$` (it is wrapped as `^(?:...)$` and compiled once per config); otherwise the config is invalid (500).
- Server names must not collide after mapping to `KEY_<SERVER>`; a collision is a config error.

## Security notes

- Audit lines escape control characters (`\n`, `\r`, `\t`, `\uXXXX`) in every client-controlled field and truncate each to 200 characters (`…`); the whole message is at most 1000 characters, so a client cannot forge extra audit lines.
- ALLOW is logged only if Cloudflare really succeeded; otherwise the line is `ERROR` with the upstream status.
- Failed authentication (401) is audited as `DENY auth` with the Basic username if sent, else `unknown`, at most once per 60 s per isolate to avoid Telegram spam.
- A non-OK Telegram response logs `{"telegram_error":true,"status":N}` (never the token); it never fails the request.

## Configuration

`CONFIG` (secret, JSON): see [`config.example.json`](config.example.json); keep your real one in the
gitignored `config.local.json`. It is validated at request time; an invalid config gives a 500 with a message and no secrets.

Secrets: `CF_API_TOKEN` (zone token), `KEY_<SERVER>` per server (server name uppercased, non-alphanumerics become `_`, e.g. `KEY_MACMINI`, `KEY_RPI4`), optional `TELEGRAM_BOT_TOKEN`.
Keys are compared in constant time.

Audit: every write attempt (allowed or denied) is logged as a JSON line in the Worker logs (`wrangler tail`). If
`TELEGRAM_BOT_TOKEN` and `telegram` are set, Telegram gets only DENY/ERROR outcomes (and authentication failures), unless
`telegram.notifyAllowed` is `true` (default `false`), which also sends ALLOW. Messages look like `<prefix> [<server>] <ALLOW|DENY> <method> <type> <name> → <content> (<reason>)`. A Telegram failure never fails the request.

## Deploy

1. Create a Cloudflare API token with `Zone:DNS:Edit` and `Zone:Zone:Read` on the zones in `CONFIG`.
2. `cp wrangler.example.toml wrangler.toml` and set your route (custom domain).
3. Secrets:
   ```sh
   wrangler secret put CF_API_TOKEN
   wrangler secret put KEY_MACMINI      # use e.g. `openssl rand -hex 32`
   wrangler secret put KEY_RPI4
   wrangler secret put TELEGRAM_BOT_TOKEN   # optional
   wrangler secret put CONFIG < config.local.json
   ```
4. `npm ci && npm run deploy`.

## Client setup

Traefik (ACME DNS-01 through lego `httpreq`):

```
--certificatesresolvers.<resolver>.acme.dnschallenge.provider=httpreq
HTTPREQ_ENDPOINT=https://dns-gw.example.org/acme
HTTPREQ_USERNAME=macmini
HTTPREQ_PASSWORD=<server key>
```

cloudflare-companion (Python Cloudflare SDK):

```
CLOUDFLARE_BASE_URL=https://dns-gw.example.org/client/v4
CF_TOKEN=<server key>
```

## Clients whose network blocks Cloudflare edge IPs

Some ISPs block ranges of Cloudflare edge IPs (for example during court-ordered sports-streaming blocks). A Worker's custom
domain and its `workers.dev` URL are served from the zone's assigned IPs, so pinning another Cloudflare IP does not help
(error 1034 or a TLS handshake failure). What works: run Cloudflare WARP in local proxy mode next to the clients and set
`HTTPS_PROXY=http://<warp-host>:<port>` on Traefik and cloudflare-companion (lego and the Python SDK both honour it; keep
your own hostnames in `NO_PROXY`). TLS to the gateway stays end-to-end through the CONNECT tunnel, so the hybrid
X25519MLKEM768 key exchange is still negotiated.

## Key rotation and revocation

Rotate: `wrangler secret put KEY_<SERVER>` with a new value, then update that server. Revoke a server:
`wrangler secret delete KEY_<SERVER>` (its requests get 401) and remove it from `CONFIG`.
Rotate `CF_API_TOKEN` in Cloudflare and `wrangler secret put CF_API_TOKEN`; no server is touched.

## Post-quantum TLS

The Worker is served from Cloudflare's edge, which negotiates the hybrid X25519MLKEM768 key exchange with TLS 1.3 clients that offer it.
Check: `openssl s_client -connect dns-gw.example.org:443 -servername dns-gw.example.org -groups X25519MLKEM768 -tls1_3`.

## Development

```sh
npm ci
npm run typecheck
npm test
```

Tests run inside the Workers runtime (`@cloudflare/vitest-plugin`, configured by `wrangler.test.toml`) with Cloudflare and Telegram mocked.

## License

AGPL-3.0-or-later, see [LICENSE](LICENSE). Copyright (C) andreub.

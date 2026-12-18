# lilyco-2fa-rapid · 2fa.lilyco42.top on Lilyco Rapid serverless

Identity service for https://2fa.lilyco42.top, migrated onto the Lilyco Rapid
serverless skeleton (Cloudflare Worker + D1):

- TOTP two-step login with one-time recovery codes, WebAuthn passkeys
- OAuth 2.0 / OIDC provider (authorization code + PKCE, EdDSA ID tokens)
- Unified lilyco42.top account login through moji's issuer
- Personal information vault, encrypted at rest
- UI: React 19 + Vite with lilyco-ui (Clarity styling)

## Layout

| Path | What |
| --- | --- |
| `worker/index.ts` | Worker: storage layer (D1) + all handlers |
| `worker/migrations/` | D1 schema (`identities`, `secrets`) |
| `core/resources/entries.rs` | Rapid resource definition (entry shape validation) |
| `web/src/` | React frontend (reuses the lilyco-2fa UI) |
| `Rapid.toml` | Rapid limits: body size, text bytes, page size |

Storage moved from Workers KV to D1:
`identities(username, data, created_at)` holds the encrypted user records,
`secrets(key, value, expires_at)` holds everything that used to be a
short-lived KV key (password hashes, OAuth clients, codes, tokens,
replay markers, rate-limit counters, WebAuthn challenges).

## Migrating data from the KV deployment

```sh
export NS=<old kv namespace id>
npx wrangler kv key list --namespace-id $NS --remote | jq -r '.[].name' > keys.txt
while read -r k; do npx wrangler kv key get --namespace-id $NS --remote "$k"; done < keys.txt
# convert each key/value into INSERT statements for identities / secrets, then:
npx wrangler d1 execute lilyco-2fa --remote --file import.sql
```

Verify by comparing key sets and record hashes between source and target.

## Build and deploy

```sh
cd web && npm install && npx vite build
cd ../worker && npm install
npx tsc --noEmit
npx esbuild index.ts --bundle --format=esm --platform=neutral \
  --main-fields=module,main --conditions=workerd,worker,browser --outfile=dist/index.js
npx wrangler d1 migrations apply lilyco-2fa --remote
npx wrangler deploy
SESSION_SECRET must be set once: npx wrangler secret put SESSION_SECRET
```

## Fixes on top of Rapid

The Rapid serverless skeleton provides the project shape and resource
validation. Two things were fixed when migrating:

1. `worker/runtime.mjs` returns a 404 for `/` (it only rewrites to
   `/index.html` inside the ASSETS branch); this worker maps `/` to
   `/index.html` directly.
2. The skeleton has no authentication; this worker adds sessions, TOTP,
   passkeys, OAuth/OIDC and the D1-backed storage layer.

A drift check (`~/.buildtmp/drift.mjs` during development) replays the same
flow against the old KV worker and this D1 worker; all 11 steps returned
identical status codes.

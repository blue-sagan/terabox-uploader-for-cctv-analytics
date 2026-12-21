# Melyqra Guard — TeraBox evidence archive

A hardened CCTV evidence gateway based on the MIT-licensed [seiya-dev/terabox-node](https://github.com/seiya-dev/terabox-node) project and its `terabox-api` NDUS-cookie integration. **This project does not use TeraBox Open Platform, app registration, OAuth client credentials, or official API tokens.**

The full upstream source snapshot is preserved under `vendor/legacy-upstream-terabox-node/` for attribution and comparison. Runtime uploads use `terabox-api@2.9.5` for cookie-authenticated account, folder, multipart upload and metadata operations. The interactive upstream CLI and destructive sync/delete module are not executed.

## Architecture

- Cloudflare Worker: Google ID-token verification, verified Gmail tenant derivation, D1 idempotency and audit records.
- Cloudflare Container: runs the Node.js TeraBox client because the upstream library uses Node TLS/Undici facilities that should not be assumed to run inside a Workers isolate.
- Owner TeraBox account: one owner-controlled NDUS session cookie supplied as a Cloudflare Worker secret and passed to the private Container only at startup.
- Tenant path: derived server-side as `/evidence/<verified-gmail>`; clients cannot choose a TeraBox account, path, or URL.
- Evidence uploads: hash staged file, precreate, upload missing chunks, finalize, then verify remote size and MD5. Existing mismatched files are never overwritten.
- Customer-facing responses contain only opaque archive references. No NDUS cookie or raw TeraBox download URL is returned.

## Cloudflare setup

The existing D1 database `terabox-evidence-gateway` remains bound as `DB` for idempotency and audit. The Worker and its TeraBox Container are configured but **not deployed**.

Set secrets using Wrangler from the repository root:

```powershell
npx.cmd wrangler secret put GOOGLE_OAUTH_CLIENT_ID
npx.cmd wrangler secret put TERABOX_NDUS
npx.cmd wrangler secret put ARCHIVE_SERVICE_TOKEN
```

- `GOOGLE_OAUTH_CLIENT_ID`: the Google OAuth client ID used by the Guard sign-in flow.
- `TERABOX_NDUS`: the owner-only TeraBox session cookie value (the value only, not the `ndus=` prefix). Treat it as a password. Never paste it into ChatGPT, issues, logs, or Git.
- `ARCHIVE_SERVICE_TOKEN`: a random secret of at least 32 characters used only between the Worker and its private Container. Generate locally with `node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"`.

The owner must provide the NDUS cookie through Cloudflare's secure secret prompt. Customers and Guard staff do not need TeraBox accounts. If the session expires, update the Worker secret with a newly obtained owner session; do not add customer session cookies.

## Local development

Requires Node.js 22.19+.

```powershell
npm install --ignore-scripts
npm test
npm run check
```

To run the Node gateway locally, set `GOOGLE_OAUTH_CLIENT_ID`, `TERABOX_NDUS`, and `PORT` in your local environment and run `npm start`. To test the container entrypoint, set `TERABOX_NDUS`, `ARCHIVE_SERVICE_TOKEN`, and `PORT=8080`, then run `npm run start:container`.

## Safety controls

- No password-login endpoint or TeraBox account creation flow is exposed.
- NDUS cookie is never returned or logged.
- TeraBox requests run only from the private Container; no client-supplied host or remote path is accepted.
- Tenant folder is derived from verified Google identity.
- Uploads are non-destructive; upstream sync/delete commands are excluded.
- Duplicate names with different size or checksum fail closed.
- A successful response requires remote metadata verification.
- D1 idempotency reservations and audit events are retained across Worker isolates.
- Customer downloads must be mediated by Melyqra's authenticated, expiring and revocable delivery gateway; raw TeraBox URLs are not customer links.

## Current limits / production gates

- The gateway demo HTTP cap is 10 MiB. Larger CCTV clips need R2 staging plus streaming/chunk transfer through the container before production.
- The new adapter tests use mocked TeraBox responses; they do not prove a live TeraBox account connection.
- Cloudflare Container availability/limits and the account's Containers entitlement must be confirmed by a manual Wrangler dry run/build before deployment.
- The Guard customer evidence-request, authenticated staff approval, WhatsApp notification and expiring delivery workflow remains a separate integration with the Melyqra Guard app.
- No Worker or Container has been deployed. No PR has been merged.

## Upstream attribution

- Source: https://github.com/seiya-dev/terabox-node
- Runtime library: https://github.com/seiya-npm/terabox-api
- License: MIT. See the preserved upstream license and source copy.

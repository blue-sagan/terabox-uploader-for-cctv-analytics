# Melyqra Guard — TeraBox evidence archive

A hardened CCTV evidence gateway based on the MIT-licensed [seiya-dev/terabox-node](https://github.com/seiya-dev/terabox-node) project and its `terabox-api` NDUS-cookie integration. **This project does not use TeraBox Open Platform, app registration, OAuth client credentials, or official API tokens.**

The full upstream source snapshot is preserved under `vendor/legacy-upstream-terabox-node/` for attribution and comparison. Runtime uploads use `terabox-api@2.9.5` for cookie-authenticated account, folder, multipart upload and metadata operations. The interactive upstream CLI and destructive sync/delete module are not executed.

## Architecture

- Cloudflare Worker: Google ID-token verification, verified Gmail tenant derivation, D1 idempotency and audit records.
- **Oracle Cloud Container Instances:** run the Node.js TeraBox client from the repository Dockerfile. The container exposes only the authenticated archive endpoint and health check.
- Owner TeraBox account: one owner-controlled NDUS session cookie remains a Cloudflare Worker secret. The Worker sends it to the Oracle container over HTTPS only for an authenticated archive request; the container does not persist it.
- Tenant path: derived server-side as `/evidence/<verified-gmail>`; clients cannot choose a TeraBox account, path, or URL.
- Evidence uploads: hash staged file, precreate, upload missing chunks, finalize, then verify remote size and MD5. Existing mismatched files are never overwritten.
- Customer-facing responses contain only opaque archive references. No NDUS cookie or raw TeraBox download URL is returned.

## Deployment target

The uploader container is designed for **Oracle Cloud Container Instances**, not Cloudflare Containers. The Cloudflare Worker remains the public identity/idempotency gateway and uses an outbound HTTPS request to the Oracle container endpoint. The existing Cloudflare D1 database remains the durable idempotency and audit store.

The Oracle container must be published behind HTTPS. Configure the OCI container with:
- `ARCHIVE_SERVICE_TOKEN`: the same high-entropy token stored as a Cloudflare Worker secret.
- `PORT=8080`.
- No `TERABOX_NDUS` environment variable; the Worker supplies the owner session over the authenticated HTTPS request.
- An ingress policy and TLS endpoint appropriate for the OCI deployment. Do not expose an unauthenticated archive route.

## Cloudflare Worker setup

The uploader implementation was merged into `main` in PR #3 (merge commit `b4ebcda01aa161c6939a99fe90402ea31618022f`). The Worker and Oracle container are configured in the repository but **have not been deployed**.

Set the Oracle HTTPS endpoint and Google OAuth client ID using Wrangler:

```powershell
npx.cmd wrangler secret put TERABOX_CONTAINER_URL
npx.cmd wrangler secret put GOOGLE_OAUTH_CLIENT_ID
```

After the Worker is deployed and Wrangler is authenticated, run the owner QR setup helper from a trusted Windows machine:

```powershell
npm install --ignore-scripts
npm run connect:owner
```

The helper displays a TeraBox QR code, waits for the Melyqra-owned account to approve login, then uploads the NDUS session and a generated internal Worker-to-Oracle-Container token through Wrangler standard input after explicit confirmation. It prints the generated service token once in the trusted terminal so you can copy it into the Oracle Container Instance environment; avoid terminal recording, do not save it, and never share it. The NDUS cookie is not printed or written to disk. **Never paste the NDUS cookie into ChatGPT, GitHub, logs, or customer-facing settings.**

If the session expires, rerun the owner QR setup. Do not add customer TeraBox cookies.

## Local development

Requires Node.js 22.19+.

```powershell
npm install --ignore-scripts
npm test
npm run check
```

To run the Node gateway locally, set `GOOGLE_OAUTH_CLIENT_ID`, `TERABOX_NDUS`, `ARCHIVE_SERVICE_TOKEN`, `TERABOX_CONTAINER_URL`, and `PORT` in your local environment and run `npm start`. To test the Oracle container entrypoint, set `ARCHIVE_SERVICE_TOKEN` and `PORT=8080`, then run `npm run start:container`. The NDUS session is supplied per request by the Worker.

## Safety controls

- No password-login endpoint or TeraBox account creation flow is exposed.
- NDUS cookie is never returned or logged; it remains a Worker secret and is forwarded only over HTTPS after internal-token authentication.
- TeraBox requests run only from the private Oracle container; no client-supplied host or remote path is accepted.
- Tenant folder is derived from verified Google identity.
- Uploads are non-destructive; upstream sync/delete commands are excluded.
- Duplicate names with different size or checksum fail closed.
- A successful response requires remote metadata verification.
- D1 idempotency reservations and audit events are retained across Worker isolates.
- Customer downloads must be mediated by Melyqra's authenticated, expiring and revocable delivery gateway; raw TeraBox URLs are not customer links.

## Current limits / production gates

- The gateway demo HTTP cap is 10 MiB. Larger CCTV clips need private R2 staging plus streaming/chunk transfer through the Oracle container.
- Adapter tests use mocked TeraBox responses; they do not prove a live TeraBox account connection.
- Oracle Container Instance provisioning, OCIR image publication, HTTPS ingress, service-token configuration and outbound network capability must be confirmed before deployment.
- The Guard customer evidence-request, authenticated staff approval, WhatsApp notification and expiring/revocable delivery workflow remains a separate integration with the Melyqra Guard app.
- No Worker or Oracle container has been deployed. A small non-sensitive live upload and remote read-back remain required after owner setup.

## Upstream attribution

- Source: https://github.com/seiya-dev/terabox-node
- Runtime library: https://github.com/seiya-npm/terabox-api
- License: MIT. See the preserved upstream license and source copy.

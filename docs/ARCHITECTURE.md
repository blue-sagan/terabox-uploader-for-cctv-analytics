# Architecture and operational boundaries

## Trust boundaries

1. Google OIDC ID tokens are verified server-side against Google's rotating JWKS, issuer, audience, signature, expiry and verified-email claim.
2. The immutable Google `sub` is the authorization identity. A verified `@gmail.com` address is used only as the human-readable TeraBox folder label.
3. The caller cannot choose a tenant path, TeraBox account, remote URL or archive reference.
4. One Melyqra-owned TeraBox account is used for archive writes. Customers and Guard staff never receive its NDUS cookie or raw TeraBox links.
5. The Cloudflare Worker exposes a service API. Melyqra Guard must call it over a private authenticated channel; do not expose archive ingestion to arbitrary browsers.

## Runtime and durable state

- `src/worker.js` adapts the Node HTTP gateway through Cloudflare's `cloudflare:node` bridge with `nodejs_compat`.
- Cloudflare Durable Objects host a private Container for the Node.js TeraBox client. The library uses Node TLS/Undici networking and must not be assumed to run in a Workers isolate.
- The Worker binds the dedicated `terabox-evidence-gateway` D1 database as `DB`.
- `D1IdempotencyStore` atomically reserves archive operations, returns completed replays, and reclaims expired leases.
- `D1AuditLog` writes metadata-only audit events; it deliberately omits Gmail folder paths and raw URLs.
- The owner NDUS session cookie and Worker-to-Container shared token are Cloudflare Worker secrets. The Worker passes them to the private Container at startup; neither is persisted in D1 or returned by an API.
- The local Node demo uses the same cookie adapter directly. Temporary evidence files are created with restrictive permissions and removed after upload attempts.

## TeraBox authentication and owner setup

The runtime uses the cloned `seiya-dev/terabox-node` approach through its `terabox-api` package dependency. It does not use TeraBox Open Platform registration, client credentials, OAuth, or official API tokens.

The owner runs `npm run connect:owner` from a trusted local machine. The helper uses the upstream QR login flow, extracts only the NDUS cookie value in memory, asks for confirmation, and writes the value to the Cloudflare Worker secret using Wrangler standard input. It never prints or writes the cookie to disk. The helper also generates and uploads a separate internal Worker-to-Container token. Use only a dedicated Melyqra-owned TeraBox account.

## Upload protocol

- Require a verified Google ID token and idempotency key.
- Accept a bounded base64 payload (10 MiB demo/API cap; production CCTV clips should use private R2 staging and streaming internal transfer).
- Verify SHA-256 before archive.
- Derive `/evidence/<verified-lowercase-gmail>/` server-side. The caller cannot supply a remote path.
- Use the cloned TeraBox client to check the owner session and create the tenant folder when absent.
- Hash the local staged file using the upstream helper, precreate the upload, send missing chunks, and finalize the file.
- Verify final remote size and MD5. Existing files with a different size or checksum are never overwritten.
- Audit metadata only; never log tokens, content, cookies, or raw TeraBox URLs.
- Return only an opaque `terabox-fsid:<id>` reference to the internal caller.

## Runtime package and upstream source

The MIT-licensed upstream source is preserved under `vendor/legacy-upstream-terabox-node/` for review and attribution. The runtime imports the maintained `terabox-api` package, not the upstream CLI entrypoints. Interactive CLI commands, login output that prints cookies, and destructive sync/delete modules are not invoked.

## Current limitations

- The uploader implementation is merged into `main` in PR #3 (merge commit `b4ebcda01aa161c6939a99fe90402ea31618022f`).
- The current HTTP payload cap is 10 MiB. Production CCTV clips need private R2 staging and streaming/chunk transfer through the Container.
- Mocked adapter tests do not prove a live owner-account upload. A small non-sensitive upload and remote read-back must be performed after the owner session is configured.
- Cloudflare Container availability, build support and outbound network capability must be confirmed with a manual Wrangler dry run/build in the account.
- The Guard customer request/reviewer workflow, WhatsApp notification, and authenticated expiring/revocable delivery gateway are not implemented in this repository. Integrate them with Melyqra Guard before customer delivery is enabled.
- The Worker and Container are configured but intentionally not deployed.

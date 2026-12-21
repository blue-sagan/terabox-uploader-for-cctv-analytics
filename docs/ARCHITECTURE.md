# Architecture and operational boundaries

## Trust boundaries

1. Google OIDC ID tokens are verified server-side against Google's rotating JWKS, issuer, audience, signature, expiry and verified-email claim.
2. The immutable Google `sub` is the authorization identity. A verified `@gmail.com` address is used only as the human-readable TeraBox folder label.
3. The caller cannot choose a tenant path, TeraBox account, remote URL or archive reference.
4. One owner-authorized TeraBox account is used for archive writes. The customer and Melyqra Guard staff do not receive the account's TeraBox credentials or raw share/download URLs.
5. The Cloudflare Worker exposes a service API. Melyqra Guard must call it over a private authenticated channel; do not expose archive ingestion to arbitrary browsers.

## Runtime and durable state

- `src/worker.js` adapts the Node HTTP service through Cloudflare's documented `httpServerHandler` bridge with `nodejs_compat`.
- `wrangler.toml` binds the dedicated `terabox-evidence-gateway` D1 database as `DB`.
- `D1EncryptedTokenStore` persists AES-256-GCM-encrypted owner OAuth tokens in D1.
- `D1EncryptedTokenStore.withLock` uses a lease row to serialize refresh-token rotation across Worker isolates.
- `D1IdempotencyStore` atomically reserves archive operations, returns completed replays, and reclaims expired leases.
- `D1AuditLog` writes metadata-only audit events; it deliberately omits customer email folder paths and raw URLs.
- The local Node demo uses the encrypted file token store and in-memory idempotency adapter. The Cloudflare Worker is the intended persistent runtime.

## Upload protocol

- Require a verified Google ID token and idempotency key.
- Accept a bounded base64 payload (10 MiB demo/API cap; production CCTV clips should use private R2 staging and streaming internal transfer).
- Verify SHA-256 before archive.
- Construct `<TERABOX_APP_ROOT>/evidence/<verified-lowercase-gmail>/` server-side.
- Verify that the tenant directory exists before uploading.
- Retain source staging until remote final metadata and a post-upload folder listing match expected path, size, file ID and MD5.
- Audit metadata only; never log tokens, content, cookies, or raw TeraBox URLs.
- Return only an opaque `terabox-fsid:<id>` reference to the internal caller.

## Official TeraBox adapter

The Melyqra adapter uses TeraBox's documented Open Platform application credentials and OAuth authorization-code exchange. It then resolves the account-specific `api_domain` and `upload_domain` from `/oauth/tokeninfo`. Refresh uses the rotating refresh token and persists the replacement token after success.

Uploads follow the documented sequence:
1. `/openapi/api/precreate` with the absolute app-scoped path and per-chunk MD5 list.
2. `/rest/2.0/pcs/superfile2` on the returned upload domain, in precreate block order.
3. `/openapi/api/create` with `rtype=0` (fail on name conflict; never overwrite).
4. Verify returned final path, size, file ID and MD5.
5. List the remote tenant folder and verify the new file's path, size, file ID and MD5 again.

The TeraBox access token is supplied only in server-to-server API requests. The adapter rejects provider-supplied API domains outside `*.terabox.com` to prevent SSRF. Redirects are disabled for authenticated calls.

The upstream `terabox-node` project uses an NDUS web-session cookie and includes interactive login output that can expose cookie material. That implementation is preserved for review only; it is not part of the Melyqra runtime.

## Token persistence

Cloudflare Worker tokens are encrypted before they enter D1. The encryption key, TeraBox application credentials, Google OAuth client ID and owner admin token are Worker secrets. D1 stores only the authenticated-encryption envelope. The local Node demo uses an AES-256-GCM encrypted file on a persistent private volume.

## Folder provisioning

The public TeraBox Open Platform documentation specifies an application-scoped root and documents list, precreate, multipart upload and create-file operations. It does not document a supported directory-creation operation. The adapter therefore checks that the tenant folder exists and fails closed when it does not. Automatic folder creation must wait for TeraBox to confirm an official supported endpoint; do not guess an undocumented `mkdir` API.

## Current limitations

- The owner must obtain Open Platform credentials and authorize the TeraBox account. No credentials are included in the repository.
- Tenant folders must be provisioned in the TeraBox app until the provider documents a supported folder-creation API.
- The current HTTP payload cap is for deterministic integration tests; production CCTV clips must use private R2 staging/streaming.
- The Guard customer request/reviewer workflow, WhatsApp notification, and authenticated expiring/revocable delivery gateway are not implemented in this repository. Integrate them with Melyqra Guard before customer delivery is enabled.
- The Cloudflare Worker and D1 schema are configured, but the Worker is intentionally not deployed and the PR is not merged.

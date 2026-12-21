# Architecture and operational boundaries

## Trust boundaries

1. Google OIDC ID tokens are verified server-side against Google's rotating JWKS, issuer, audience, signature, expiry and verified-email claim.
2. The immutable Google `sub` is the authorization identity. A verified `@gmail.com` address is used only as the human-readable TeraBox folder label.
3. The caller cannot choose a tenant path, TeraBox account, remote URL or archive reference.
4. One owner-authorized TeraBox account is used for archive writes. The customer and Melyqra Guard staff do not receive the account's TeraBox credentials or raw share/download URLs.
5. The Melyqra Guard API calls this service over a private authenticated channel. Do not expose the Node listener directly to browsers or the public internet.

## Upload protocol

- Require a verified Google ID token and idempotency key.
- Accept a bounded base64 payload (10 MiB demo/API cap; production CCTV clips should use private R2 staging and streaming internal transfer).
- Verify SHA-256 before archive.
- Construct `<TERABOX_APP_ROOT>/evidence/<verified-lowercase-gmail>/` server-side.
- Verify that the tenant directory exists before uploading.
- Retain source staging until remote final metadata matches expected path, size and MD5.
- Audit metadata only; never log tokens, content, cookies, or raw TeraBox URLs.

## Official TeraBox adapter

The Melyqra adapter uses TeraBox's documented Open Platform application credentials and OAuth authorization-code exchange. It then resolves the account-specific `api_domain` and `upload_domain` from `/oauth/tokeninfo`. Refresh uses the rotating refresh token and persists the replacement token after success.

Uploads follow the documented sequence:
1. `/openapi/api/precreate` with the absolute app-scoped path and per-chunk MD5 list.
2. `/rest/2.0/pcs/superfile2` on the returned upload domain, in precreate block order.
3. `/openapi/api/create` with `rtype=0` (fail on name conflict; never overwrite).
4. Verify returned final path, size, file ID and MD5 before reporting archive success.

The TeraBox access token is supplied only in the server-to-server API request. The adapter rejects provider-supplied API domains outside `*.terabox.com` to prevent SSRF. Redirects are disabled for authenticated calls.

The upstream `terabox-node` project uses an NDUS web-session cookie and includes interactive login output that can expose cookie material. That implementation is preserved for review only; it is not part of the Melyqra runtime.

## Token persistence

Owner OAuth tokens are stored in a single encrypted file using AES-256-GCM. The file is atomically replaced with restrictive permissions. The encryption key, TeraBox application credentials and owner admin token must be supplied through a secret manager/runtime environment. The token file must live on a persistent, access-controlled volume. Do not use an ephemeral filesystem or commit the token file.

## Folder provisioning

The public TeraBox Open Platform documentation specifies an application-scoped root and documents list, precreate, multipart upload and create-file operations. It does not document a supported directory-creation operation. The adapter therefore checks that the tenant folder exists and fails closed when it does not. Automatic folder creation must wait for TeraBox to confirm an official supported endpoint; do not guess an undocumented `mkdir` API.

## Current limitations

- The owner must obtain Open Platform credentials and authorize the TeraBox account. No credentials are included in the repository.
- Tenant folders must be provisioned in the TeraBox app until the provider documents a supported folder-creation API.
- The current HTTP payload cap is for deterministic integration tests; production CCTV clips must use private R2 staging/streaming.
- Idempotency and audit storage are process-memory only in this standalone Node demo. Production deployment needs durable storage and single-writer/locking semantics.
- This repository does not implement the Guard customer request/reviewer workflow, WhatsApp notification, or authenticated evidence-delivery gateway. Those must be integrated with the existing Melyqra Guard application before customer delivery is enabled.

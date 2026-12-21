# Architecture and operational boundaries

## Trust boundaries

1. Google OIDC ID token is verified server-side against Google's rotating JWKS, issuer, audience, expiry, signature and verified-email claim.
2. The immutable Google `sub` is the authorization identity. A verified `@gmail.com` address is used only as the human-readable TeraBox folder label.
3. The caller cannot choose a tenant path, TeraBox account, remote URL or archive reference.
4. TeraBox access is owner-side only. The adapter must never return raw share/download URLs or session data.
5. The Melyqra Guard API should call this service over a private authenticated channel. Do not expose this service directly to browsers.

## Upload protocol

- Require a customer Google ID token and an idempotency key.
- Accept a bounded base64 payload (10 MiB demo/API cap; production CCTV clips should use R2 staging and a streaming internal transfer).
- Verify SHA-256 before archive.
- Construct `evidence/<verified-lowercase-gmail>/` server-side.
- Retain source staging until a production adapter confirms remote size and checksum.
- Audit only metadata; never log tokens, content, cookies, or raw TeraBox URLs.

## TeraBox adapter gate

The upstream `terabox-node` CLI depends on `terabox-api` and an `ndus` session cookie. That is a reverse-engineered session-based integration, not proof of official Open Platform OAuth compatibility. The library's own API docs mention access-token parameters for Open API calls, while the upstream CLI configuration documents NDUS cookies. This project therefore does not silently treat the two credential models as interchangeable.

The adapter is deliberately disabled in the server entrypoint. It may only be enabled after:
- the account is authorised for the integration and the chosen authentication method is confirmed against current TeraBox terms and official documentation;
- session secrets are stored in a dedicated secret manager accessible only to the archive service owner;
- uploads use a least-privilege, non-destructive operation set;
- a real test upload, remote metadata read-back, size/hash verification and delete-free rollback test pass.

No customer-facing endpoint accepts TeraBox cookies, passwords, share URLs or arbitrary remote paths.

## Current limitations

- The demo HTTP API is operational, but live TeraBox archive writes are intentionally disabled until the adapter's authentication and API behavior are validated.
- The current API body cap is for deterministic integration tests only; large CCTV evidence must flow through private R2 staging/streaming.
- Persistent audit/idempotency storage and authenticated staff delivery approvals are integration requirements for the Guard production workflow, not implemented by this isolated uploader gateway.

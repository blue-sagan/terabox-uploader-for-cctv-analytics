# Security policy

## TeraBox authentication

The runtime uses the upstream `terabox-api` NDUS-cookie integration, not TeraBox Open Platform OAuth. The owner NDUS cookie is equivalent to an account password and must be stored only as a Cloudflare Worker secret. It is passed to the private Cloudflare Container at startup and must never appear in source control, logs, API responses, customer devices, or support tickets.

Do not implement password capture, customer-cookie collection, authentication bypass, cookie extraction from browsers, or session sharing. The owner must deliberately provide their own session cookie through Cloudflare's secret-management interface and rotate it when expired or exposed.

## Tenant isolation

Verify Google ID tokens server-side. Use immutable Google `sub` for tenant identity and verified Gmail only as a folder label. Never accept customer-provided TeraBox account identifiers, remote paths, or destination URLs.

## Container boundary

The Worker-to-Container call uses a high-entropy internal service token. The container is not exposed as a public route; it accepts only the internal token and validates the evidence SHA-256 before calling TeraBox. Keep the Container's outbound network access limited to what the TeraBox library requires where Cloudflare supports egress controls.

## Evidence integrity and retention

Uploads are non-destructive. Never enable the upstream sync/delete module for CCTV archives. Reject path traversal and filename collisions. Verify the remote file's size and MD5 before recording success. Keep evidence until an explicit retention/legal-hold policy authorizes deletion.

## Delivery and approvals

Never expose raw TeraBox URLs or the owner cookie. Customer delivery must use a Melyqra-controlled, authenticated, expiring and revocable link. WhatsApp is a notification channel only; evidence release requires authenticated staff approval and an audit record.

## Reporting

Report vulnerabilities privately to the Melyqra Guard maintainers. Do not publish credentials, customer footage, or exploitable details in public issues.

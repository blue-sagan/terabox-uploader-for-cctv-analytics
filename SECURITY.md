# Security policy

## Secrets

Never commit TeraBox application credentials, access/refresh tokens, NDUS cookies, passwords, browser cookies, Google tokens, R2 credentials, owner admin tokens or encryption keys. Never print secrets or include them in API responses. Use an owner-only secret manager/runtime environment and rotate any exposed credential immediately.

## TeraBox integration

The runtime uses the official Open Platform OAuth flow and documented non-destructive upload APIs. The upstream NDUS-cookie CLI is preserved only for review and is not installed or executed. The adapter rejects non-TeraBox API domains, disables redirects, avoids overwrite operations and never returns raw TeraBox URLs. Do not add scraping, authentication bypass, recycle-bin purge or destructive sync functionality.

## Tenant isolation

Tenant authorization derives from the verified Google subject. A verified Gmail address is only a folder label. Never accept a folder path, owner account selector or arbitrary remote URL from a customer request.

## Owner controls

OAuth exchange and connection-status routes require a separate high-entropy owner admin token. Keep the service bound to loopback and expose it only through a private authenticated service channel. Do not send the owner token to customer browsers or staff clients.

## Evidence retention and delivery

Keep original archive evidence until an explicit retention/legal-hold policy authorizes deletion. Customer downloads must use a Melyqra-controlled authenticated, expiring and revocable delivery gateway. Never send raw TeraBox URLs or credentials to customers. WhatsApp is a notification channel; evidence approvals must come from authenticated staff.

## Reporting

Report security issues privately to the Melyqra Guard maintainers. Do not publish credentials, customer footage, or exploitable details in public issues.

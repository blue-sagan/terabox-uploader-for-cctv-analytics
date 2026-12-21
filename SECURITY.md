# Security policy

## Secrets
Never commit `ndus`, access tokens, passwords, browser cookies, Google tokens, R2 credentials or signing keys. Never print secrets or include them in API responses. Use a secret manager and rotate any exposed credential immediately.

## TeraBox integration
The upstream CLI uses a session cookie and includes login flows that print credentials. Those flows are not used by this service. No login, scraping, access-control bypass, recycle-bin purge, or destructive sync is exposed. Live archive access stays disabled until the account's approved authentication path and applicable terms are confirmed.

## Tenant isolation
Tenant scope is derived only from the verified Google subject and verified Gmail claim. Never accept a folder path from a request. Folder names are labels, not authorization principals.

## Reporting
Report security issues privately to the Melyqra Guard maintainers. Do not publish credentials, customer footage, or exploitable details in public issues.

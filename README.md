# Melyqra TeraBox Evidence Gateway

A private, owner-controlled archive gateway for Melyqra Guard CCTV evidence. This repository is a Melyqra-owned hardening project based on the MIT-licensed upstream project [seiya-dev/terabox-node](https://github.com/seiya-dev/terabox-node). Upstream attribution and license terms are retained in `LICENSE`.

## Security posture

- No customer receives TeraBox credentials, session cookies, or raw TeraBox share/download URLs.
- TeraBox session material is owner-only and must be injected through a secret manager; never committed or returned by an API.
- Tenant ownership is keyed by the immutable verified Google subject (`sub`); a normalized verified Gmail address is only the folder label.
- Customer-supplied paths and folder names are never trusted.
- Uploads are idempotent, size/hash verified, and retain staging data until archive verification completes.
- Evidence delivery uses expiring, revocable Melyqra gateway tokens.
- Review approval is restricted to authenticated staff and audited; WhatsApp is notification-only.
- Destructive sync/deletion is disabled.

## Status

This repository is being rebuilt as a hardened service boundary, not as a blind deployment of the upstream CLI. The upstream CLI currently relies on an `ndus` session cookie and includes interactive login flows that print the cookie to stdout; those patterns are not suitable for a multi-tenant CCTV evidence service. The connector is intentionally fail-closed until a supported TeraBox API adapter is configured and independently verified.

## Development

Requires Node.js 20 or later.

```sh
npm test
npm start
```

The service refuses to start without explicit authentication and archive-adapter configuration. See [SECURITY.md](SECURITY.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Upstream

- Upstream: https://github.com/seiya-dev/terabox-node
- License: MIT (see `LICENSE`)
- Melyqra-specific service, tenant isolation, audit, delivery, and test code are original additions.

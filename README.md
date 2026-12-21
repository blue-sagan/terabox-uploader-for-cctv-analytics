# Melyqra TeraBox Evidence Gateway

A private, owner-controlled archive gateway for Melyqra Guard CCTV evidence. The complete MIT-licensed upstream source snapshot from [seiya-dev/terabox-node](https://github.com/seiya-dev/terabox-node) is preserved under `vendor/legacy-upstream-terabox-node/` for audit and attribution. Melyqra's hardened service is implemented separately in `src/`.

## Security posture

- No customer receives TeraBox credentials, session cookies, or raw TeraBox share/download URLs.
- TeraBox session material is owner-only and must be injected through a secret manager; never committed or returned by an API.
- Tenant ownership is keyed by the immutable verified Google subject (`sub`); a normalized verified Gmail address is only the folder label.
- Customer-supplied paths and folder names are never trusted.
- Upload requests are idempotent, size/hash verified and audited.
- Evidence staging must be retained until a production adapter confirms remote size and checksum.
- Delivery-token primitives hash tokens and enforce expiry/revocation; the authenticated customer delivery gateway is a separate production integration.
- Destructive sync/deletion is not exposed by the Melyqra runtime.

## Status

The gateway's HTTP, identity and tenant-isolation core is implemented and tested. Live TeraBox writes are deliberately disabled. The upstream CLI relies on an `ndus` session cookie and includes login flows that print cookie material; its sync CLI can perform destructive operations. Those flows are not suitable for direct use in a multi-tenant CCTV service. The runtime does not install or execute the upstream package and does not silently use undocumented session endpoints.

A live adapter may be enabled only after the owner's approved TeraBox authentication method and applicable terms are confirmed, secrets are placed in an owner-only secret manager, and real upload/read-back/hash verification tests pass.

## Development

Requires Node.js 22.19 or later.

```sh
npm ci --ignore-scripts
npm test
npm run check
npm start
```

The service requires `GOOGLE_OAUTH_CLIENT_ID` and `PORT`. It can start in fail-closed mode, but archive requests return `503 archive_adapter_unavailable` until a reviewed TeraBox adapter is supplied. It listens on loopback only; expose it only behind a private authenticated service channel.

See [SECURITY.md](SECURITY.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Upstream

- Upstream: https://github.com/seiya-dev/terabox-node
- License: MIT (see root `LICENSE` and the preserved vendor copy)
- The upstream source is preserved unchanged for review; Melyqra's gateway and tests are original additions.

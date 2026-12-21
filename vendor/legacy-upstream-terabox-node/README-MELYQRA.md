# Upstream source snapshot

This directory preserves the MIT-licensed upstream source snapshot from https://github.com/seiya-dev/terabox-node (upstream main commit 639bda43887381e9e14495eefbc0b7b054fbe14d).

The source tree is retained unchanged for attribution and review. The Melyqra runtime does not execute the interactive CLI entrypoints or destructive sync/delete module. It imports the upstream TeraBox client library separately as the pinned npm dependency `terabox-api@2.9.5`.

Security controls added by Melyqra:
- The owner NDUS cookie is entered through a local QR setup helper and sent to Cloudflare Worker secrets without printing or writing the value to disk.
- The runtime validates the owner session before every archive operation.
- The customer tenant path is derived only from a verified Google identity.
- Uploads are non-destructive and verify remote size and MD5.
- Customer APIs never expose the owner cookie or raw TeraBox URLs.

Preserve the upstream MIT license when modifying or redistributing this derivative project.

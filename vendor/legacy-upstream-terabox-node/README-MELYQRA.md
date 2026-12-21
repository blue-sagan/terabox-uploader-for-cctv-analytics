# Upstream source snapshot (reference only)

This directory preserves the MIT-licensed upstream source snapshot from https://github.com/seiya-dev/terabox-node (upstream main commit 639bda43887381e9e14495eefbc0b7b054fbe14d).

**This snapshot is for source review and attribution only. It is not part of the Melyqra runtime and must not be installed or executed.**

Security findings requiring hardening before any reuse:
- The upstream root package declares a native `postinstall` build script.
- Interactive login code exposes NDUS session-cookie material in terminal output.
- The upstream sync CLI can perform destructive remote operations.
- Its NDUS-cookie session authentication is not equivalent to the official Open Platform OAuth flow.

Melyqra's hardened gateway lives in `src/`. Only reviewed, non-destructive adapter code may be added to that runtime. Preserve this source snapshot and the upstream MIT license when making derivative changes.

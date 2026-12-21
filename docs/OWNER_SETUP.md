# Owner setup and first archive

This is the operational checklist for the single Melyqra-owned TeraBox account. Customers and Guard staff must never receive the owner credentials or raw TeraBox links.

## 1. Register the TeraBox Open Platform application

1. Sign in to the TeraBox account owned by Melyqra.
2. Open the official [TeraBox Open Platform documentation](https://www.terabox.com/integrations/docs?lang=en) and register an application.
3. Obtain the application's `client_id`, `client_secret`, and `private_secret`.
4. Record the app-assigned application root exactly as TeraBox displays it. The path is under `/From：Other Applications/`; do not guess the application name or ID.

These credentials are issued by TeraBox. This repository cannot generate or substitute them.

## 2. Prepare Cloudflare secrets

Use Node.js locally to generate two independent values:

```powershell
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"
node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"
```

- First output: `TERABOX_TOKEN_ENCRYPTION_KEY` (exactly 32 random bytes, base64 encoded).
- Second output: `OWNER_ADMIN_TOKEN` (high-entropy owner-only password).

Save both in a password manager. Do not paste them into chat, commit them, or place them in browser JavaScript.

After the Worker is intentionally deployed, set the secrets from PowerShell:

```powershell
npx.cmd wrangler secret put GOOGLE_OAUTH_CLIENT_ID
npx.cmd wrangler secret put TERABOX_CLIENT_ID
npx.cmd wrangler secret put TERABOX_CLIENT_SECRET
npx.cmd wrangler secret put TERABOX_PRIVATE_SECRET
npx.cmd wrangler secret put TERABOX_TOKEN_ENCRYPTION_KEY
npx.cmd wrangler secret put OWNER_ADMIN_TOKEN
npx.cmd wrangler secret put TERABOX_APP_ROOT
```

Set `TERABOX_APP_ROOT` to the exact app-scoped root from TeraBox in the Worker environment (the command above stores it as a secret for convenience). It is a path, not a secret, but it must be owner-controlled.

All TeraBox settings must be configured together. Partial configuration intentionally prevents the Worker from starting.

## 3. Connect the owner account

After manual deployment, visit:

```text
https://<worker-host>/owner/terabox/connect
```

Use HTTP Basic authentication:

- Username: `owner`
- Password: the generated `OWNER_ADMIN_TOKEN`

Sign in to the Melyqra-owned TeraBox account and approve the application. The one-time authorization code is exchanged server-side. Access and refresh tokens are encrypted before they are stored in D1.

Check the owner-only status endpoint:

```powershell
curl.exe https://<worker-host>/v1/owner/terabox/status -H "Authorization: Bearer <OWNER_ADMIN_TOKEN>"
```

The response reports only connection metadata, never access or refresh tokens.

## 4. Provision the app folders

The current published Open Platform API documentation does not document a supported folder-creation operation. The adapter therefore refuses to upload until the target folder already exists.

In the owner's TeraBox app space, create:

```text
<app-root>/
  evidence/
    verified-user@gmail.com/
    another-user@gmail.com/
```

Use each user's verified, normalized Gmail address exactly as the folder name. Never accept a folder path supplied by a customer. If TeraBox publishes a supported directory-creation API, automatic provisioning can replace this manual step after an integration test.

## 5. Run a live owner-account verification

Before connecting Melyqra Guard:

1. Upload a small non-sensitive test clip through the private gateway.
2. Confirm the destination path is under the expected Gmail folder.
3. Compare the uploaded file's size and MD5 with the final TeraBox metadata and a remote folder listing.
4. Retry the same idempotency key and verify that the file is not uploaded a second time.
5. Confirm the D1 audit row contains metadata only and no Gmail folder path, content, access token, or raw TeraBox URL.

Do not use real customer CCTV footage for the first test.

## 6. Melyqra Guard integration still required

The gateway currently accepts a verified Google OIDC ID token. The Guard API must obtain and forward an appropriate short-lived Google identity assertion over a private service channel. The Guard customer request/reviewer approval workflow, existing website WhatsApp notification, and expiring/revocable evidence delivery gateway are not implemented in this repository yet.

Until those pieces are integrated and tested, do not expose this gateway to customer-facing clients or claim that customer evidence requests are available.

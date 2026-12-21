# Owner setup and first archive

This checklist configures one private TeraBox account owned by Melyqra. Customers and Guard staff must never receive the owner credentials, session cookie or raw TeraBox links.

## 1. Prepare the owner account

1. Use a dedicated TeraBox account owned by Melyqra, not a customer's account.
2. Keep its recovery email and account recovery methods under Melyqra's control.
3. Confirm that the account has sufficient storage for CCTV evidence.
4. Do not share the account password or NDUS cookie with customers or staff.

There is no Open Platform registration, client ID, client secret, private secret or OAuth authorization step in this design.

## 2. Prepare Cloudflare

The Worker must be deployed manually before secrets can be uploaded. The uploader implementation is already merged into `main`; do not wait for or attempt to merge the old draft PR. Do not deploy until the Cloudflare Container configuration has been reviewed and the account's Container entitlement/build support is confirmed.

Set the Google OAuth client ID through Wrangler:

```powershell
npx.cmd wrangler secret put GOOGLE_OAUTH_CLIENT_ID
```

The owner setup script generates a separate high-entropy internal service token and uploads it with the NDUS cookie. Do not generate or paste either secret into chat.

## 3. Connect the owner account by QR

On the trusted Windows machine used for administration:

```powershell
npm install --ignore-scripts
npm run connect:owner
```

The script:

1. Requests a TeraBox QR login using the cloned upstream library.
2. Displays the QR code locally for the Melyqra-owned TeraBox mobile app session.
3. Waits for the owner to approve the login.
4. Extracts the NDUS cookie in memory only.
5. Asks before uploading the session to Cloudflare.
6. Uses Wrangler standard input to set `TERABOX_NDUS` and a generated `ARCHIVE_SERVICE_TOKEN`.

The cookie is not printed, saved to disk, or sent to ChatGPT. The script refuses to upload secrets until you confirm. Run it only from a trusted computer and never use a customer TeraBox account.

If the Cloudflare Worker has not yet been deployed, the secret upload will fail safely. Deploy only after reviewing the Cloudflare Container support and configuration, then rerun the setup script.

## 4. Run a live owner-account verification

After the Worker and Container are deployed and the owner secrets are configured:

1. Upload a small non-sensitive test clip through the private gateway.
2. Confirm the destination folder is under the expected verified Gmail address.
3. Compare the uploaded file's size and MD5 with the final TeraBox metadata.
4. Retry the same idempotency key and verify that the file is not uploaded a second time.
5. Confirm the D1 audit row contains metadata only and no Gmail folder path, content, NDUS cookie, or raw TeraBox URL.

Do not use real customer CCTV footage for the first test.

## 5. Melyqra Guard integration still required

The gateway currently accepts a verified Google OIDC ID token. The Guard API must obtain and forward a verified identity assertion over a private service channel. The Guard customer request/reviewer approval workflow, existing website WhatsApp notification, and expiring/revocable evidence delivery gateway are not implemented in this repository yet.

Until those pieces are integrated and tested, do not expose this gateway to customer-facing clients or claim that customer evidence requests are available.

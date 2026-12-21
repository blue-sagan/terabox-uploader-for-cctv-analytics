# Owner setup and first archive

This checklist configures one private TeraBox account owned by Melyqra. Customers and Guard staff must never receive the owner credentials, session cookie or raw TeraBox links.

## 1. Prepare the owner account

1. Use a dedicated TeraBox account owned by Melyqra, not a customer's account.
2. Keep its recovery email and account recovery methods under Melyqra's control.
3. Confirm that the account has sufficient storage for CCTV evidence.
4. Do not share the account password or NDUS cookie with customers or staff.

There is no Open Platform registration, client ID, client secret, private secret or OAuth authorization step in this design.

## 2. Build and publish the Oracle container image

1. Use the repository `Dockerfile` to build the image from the project root.
2. Tag the image for the Melyqra Oracle Cloud Infrastructure Container Registry (OCIR).
3. Authenticate Docker to the correct OCIR regional registry and push the image.
4. Create an Oracle Container Instance from that image. Set `PORT=8080` and `ARCHIVE_SERVICE_TOKEN` to a high-entropy secret. Do **not** set `TERABOX_NDUS` on the container.
5. Put the container behind an HTTPS endpoint and restrict ingress. The archive endpoint must not be exposed as an unauthenticated public service.
6. Confirm `GET /health` returns `{"ok":true}` through the HTTPS endpoint.

The same `ARCHIVE_SERVICE_TOKEN` must later be stored as a Cloudflare Worker secret. Never put it in Git, shell history, image build arguments, or logs.

## 3. Configure the Cloudflare Worker

The Worker keeps Google identity verification, D1 idempotency and audit records. It calls the Oracle container over HTTPS. No Cloudflare Container binding or Workers Paid Container entitlement is needed.

Set the Oracle HTTPS endpoint and Google OAuth client ID:

```powershell
npx.cmd wrangler secret put TERABOX_CONTAINER_URL
npx.cmd wrangler secret put GOOGLE_OAUTH_CLIENT_ID
```

The uploader implementation is already merged into `main`. Apply the existing D1 migrations only if the database is not already at the current migration version. Do not recreate the production D1 database.

## 4. Connect the owner account by QR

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
5. Asks before uploading the session to Cloudflare Worker secrets.
6. Uses Wrangler standard input to set `TERABOX_NDUS` and a generated `ARCHIVE_SERVICE_TOKEN`.

The cookie is not printed, saved to disk, or sent to ChatGPT. The same generated internal token must be configured on the Oracle container before enabling archive traffic. Run the helper only from a trusted computer and never use a customer TeraBox account.

If the Cloudflare Worker has not been deployed, secret upload fails safely. If the Oracle container is not ready, do not enable the Worker route yet.

## 5. Run a live owner-account verification

After the Worker and Oracle container are deployed and the owner secrets are configured:

1. Upload a small non-sensitive test clip through the private gateway.
2. Confirm the destination folder is under the expected verified Gmail address.
3. Compare the uploaded file's size and MD5 with the final TeraBox metadata.
4. Retry the same idempotency key and verify that the file is not uploaded a second time.
5. Confirm the D1 audit row contains metadata only and no Gmail folder path, content, NDUS cookie, or raw TeraBox URL.

Do not use real customer CCTV footage for the first test.

## 6. Melyqra Guard integration still required

The gateway currently accepts a verified Google OIDC ID token. The Guard API must obtain and forward a verified identity assertion over a private service channel. The Guard customer request/reviewer approval workflow, existing website WhatsApp notification, and expiring/revocable evidence delivery gateway are not implemented in this repository yet.

Until those pieces are integrated and tested, do not expose this gateway to customer-facing clients or claim that customer evidence requests are available.

import { createServer as nodeCreateServer } from 'node:http';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { tenantEvidencePath, safeObjectName } from './security.js';
import { MemoryIdempotencyStore } from './idempotency-store.js';

const MAX_BODY_BYTES = 15 * 1024 * 1024;
const MAX_FILE_BYTES = 10 * 1024 * 1024;

function send(res, status, body) {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
  });
  res.end(JSON.stringify(body));
}

function ownerCredentialMatches(req, expectedToken) {
  const authorization = req.headers.authorization || '';
  let supplied = '';
  if (authorization.startsWith('Bearer ')) {
    supplied = authorization.slice(7);
  } else if (authorization.startsWith('Basic ')) {
    try {
      const decoded = Buffer.from(authorization.slice(6), 'base64').toString('utf8');
      const separator = decoded.indexOf(':');
      if (separator > 0 && decoded.slice(0, separator) === 'owner') {
        supplied = decoded.slice(separator + 1);
      }
    } catch { supplied = ''; }
  }
  if (!supplied || supplied.length > 1024) return false;
  const expectedHash = createHash('sha256').update(expectedToken).digest();
  const suppliedHash = createHash('sha256').update(supplied).digest();
  return timingSafeEqual(expectedHash, suppliedHash);
}

function sendOwnerUnauthorized(res, requestId) {
  res.writeHead(401, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'www-authenticate': 'Basic realm="Melyqra TeraBox owner setup", charset="UTF-8"',
    'x-content-type-options': 'nosniff',
  });
  res.end(JSON.stringify({ error: 'unauthorized', requestId }));
}

function sendOwnerConnectPage(res, clientId) {
  const loginUrl = `https://www.terabox.com/wap/outside/login?clientId=${encodeURIComponent(clientId)}`;
  const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Melyqra TeraBox owner connection</title>
<style>
body{font:16px system-ui,sans-serif;background:#0b1320;color:#e2e8f0;margin:0;padding:32px}
main{max-width:720px;margin:auto}h1{font-size:1.5rem}p{line-height:1.6;color:#cbd5e1}
iframe{display:block;width:100%;height:680px;border:1px solid #334155;border-radius:12px;background:white}
#status{margin:16px 0;padding:12px;border-radius:8px;background:#1e293b}
</style></head>
<body><main><h1>Connect the owner's TeraBox account</h1>
<p>Sign in to the TeraBox account owned by Melyqra and approve the Open Platform application. This connection is for the private archive account only. Do not use a customer account.</p>
<div id="status" role="status">Waiting for TeraBox authorization…</div>
<iframe id="terabox-login" title="TeraBox authorization" src="${loginUrl}" referrerpolicy="no-referrer"></iframe>
<script>
(() => {
  const frame = document.getElementById('terabox-login');
  const status = document.getElementById('status');
  let submitted = false;
  window.addEventListener('message', async event => {
    if (event.origin !== 'https://www.terabox.com' || event.source !== frame.contentWindow || submitted) return;
    let payload = event.data;
    if (typeof payload === 'string') {
      try { payload = JSON.parse(payload); } catch { return; }
    }
    if (!payload || payload.event !== 'teraboxOauth') return;
    const code = payload.code || (typeof payload.data === 'string' ? payload.data : payload.data?.code);
    if (typeof code !== 'string' || code.length < 1 || code.length > 512) return;
    submitted = true;
    status.textContent = 'Authorization received. Exchanging the one-time code securely…';
    try {
      const response = await fetch('/v1/owner/terabox/exchange', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code })
      });
      const result = await response.json();
      if (!response.ok || result.connected !== true) throw new Error('Owner connection failed');
      status.textContent = 'Owner TeraBox account connected. Tokens were stored encrypted on the server.';
      frame.remove();
    } catch {
      submitted = false;
      status.textContent = 'Connection failed. Check the owner setup logs privately and try again.';
    }
  });
})();
</script></main></body></html>`;
  res.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; frame-src https://www.terabox.com; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'",
  });
  res.end(html);
}

async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw Object.assign(new Error('Payload too large'), { status: 413 });
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw Object.assign(new Error('Invalid JSON body'), { status: 400 }); }
}

export function createEvidenceServer({ verifyIdentity, archiveAdapter, audit = async () => {}, now = Date.now, ownerAdminToken, teraboxClient, idempotencyStore, leaseHeartbeatMs = 20000 }) {
  if (typeof verifyIdentity !== 'function') throw new Error('Identity verifier is required');
  const idempotency = idempotencyStore || new MemoryIdempotencyStore();
  const inFlight = new Map();
  const heartbeatIntervalMs = Number.isFinite(leaseHeartbeatMs) && leaseHeartbeatMs > 0
    ? Math.min(Math.floor(leaseHeartbeatMs), 60000)
    : 20000;

  return nodeCreateServer(async (req, res) => {
    const requestId = randomUUID();
    try {
      if (req.method === 'GET' && req.url === '/owner/terabox/connect') {
        if (!ownerAdminToken || ownerAdminToken.length < 32 || !teraboxClient?.clientId) {
          return send(res, 404, { error: 'not_found', requestId });
        }
        if (!ownerCredentialMatches(req, ownerAdminToken)) return sendOwnerUnauthorized(res, requestId);
        return sendOwnerConnectPage(res, teraboxClient.clientId);
      }
      if ((req.method === 'POST' && req.url === '/v1/owner/terabox/exchange') ||
          (req.method === 'GET' && req.url === '/v1/owner/terabox/status')) {
        if (!ownerAdminToken || ownerAdminToken.length < 32 || !teraboxClient) {
          return send(res, 404, { error: 'not_found', requestId });
        }
        if (!ownerCredentialMatches(req, ownerAdminToken)) return sendOwnerUnauthorized(res, requestId);
        if (req.method === 'GET') {
          const status = await teraboxClient.connectionStatus();
          return send(res, 200, { requestId, ...status });
        }
        const body = await readJson(req);
        const result = await teraboxClient.exchangeAuthorizationCode(body.code);
        return send(res, 200, {
          requestId,
          connected: result.connected === true,
          userId: result.userId,
          apiDomain: result.apiDomain,
        });
      }
      if (req.method === 'GET' && req.url === '/healthz') {
        return send(res, 200, { ok: true, service: 'melyqra-terabox-gateway' });
      }
      if (req.method !== 'POST' || req.url !== '/v1/archive') {
        return send(res, 404, { error: 'not_found', requestId });
      }
      const auth = req.headers.authorization || '';
      if (!auth.startsWith('Bearer ') || auth.length < 16) {
        return send(res, 401, { error: 'unauthorized', requestId });
      }
      let identity;
      try { identity = await verifyIdentity(auth.slice(7)); }
      catch { return send(res, 401, { error: 'unauthorized', requestId }); }

      let tenantPath;
      try { tenantPath = tenantEvidencePath(identity); }
      catch { return send(res, 403, { error: 'identity_not_eligible', requestId }); }
      const body = await readJson(req);
      const objectName = safeObjectName(body.objectName);
      if (typeof body.contentBase64 !== 'string' ||
          body.contentBase64.length > Math.ceil(MAX_FILE_BYTES * 4 / 3) + 4 ||
          !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(body.contentBase64)) {
        return send(res, 400, { error: 'invalid_content', requestId });
      }
      const content = Buffer.from(body.contentBase64, 'base64');
      if (content.length === 0 || content.length > MAX_FILE_BYTES) {
        return send(res, 413, { error: 'invalid_size', requestId });
      }
      const sha256 = createHash('sha256').update(content).digest('hex');
      if (body.sha256 !== sha256) return send(res, 422, { error: 'checksum_mismatch', requestId });

      const key = req.headers['idempotency-key'];
      if (typeof key !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(key)) {
        return send(res, 400, { error: 'idempotency_key_required', requestId });
      }
      const idempotencyKey = `${identity.sub}:${key}`;
      const timestamp = now();
      if (!archiveAdapter || typeof archiveAdapter.put !== 'function') {
        return send(res, 503, { error: 'archive_adapter_unavailable', requestId });
      }

      const localPending = inFlight.get(idempotencyKey);
      if (localPending) {
        if (localPending.sha256 !== sha256 || localPending.objectName !== objectName) {
          return send(res, 409, { error: 'idempotency_conflict', requestId });
        }
        try {
          const archiveRef = await localPending.promise;
          return send(res, 200, { requestId, status: 'accepted', archiveRef, replay: true });
        } catch {
          return send(res, 503, { error: 'archive_retry_required', requestId });
        }
      }

      const reservation = await idempotency.reserve(
        idempotencyKey, { sha256, objectName }, timestamp,
      );
      if (reservation.status === 'conflict') {
        return send(res, 409, { error: 'idempotency_conflict', requestId });
      }
      if (reservation.status === 'completed') {
        return send(res, 200, {
          requestId, status: 'accepted', archiveRef: reservation.archiveRef, replay: true,
        });
      }
      if (reservation.status === 'pending') {
        res.writeHead(202, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          'retry-after': '2',
          'x-content-type-options': 'nosniff',
        });
        res.end(JSON.stringify({ requestId, status: 'processing', retryAfterSeconds: 2 }));
        return;
      }
      if (reservation.status !== 'owner') {
        throw new Error('Idempotency reservation returned an unknown state');
      }

      const pendingEntry = { sha256, objectName, promise: null };
      let heartbeatTimer = null;
      let heartbeatError = null;
      let heartbeatStopped = false;
      const scheduleLeaseRenewal = () => {
        if (heartbeatStopped || typeof idempotency.renew !== 'function') return;
        heartbeatTimer = setTimeout(async () => {
          try {
            await idempotency.renew(idempotencyKey, reservation.ownerToken, now());
            scheduleLeaseRenewal();
          } catch (error) {
            heartbeatError = error;
          }
        }, heartbeatIntervalMs);
      };
      scheduleLeaseRenewal();
      pendingEntry.promise = (async () => {
        try {
          const archiveRef = await archiveAdapter.put({
            tenantSubject: identity.sub,
            identity,
            tenantPath,
            objectName,
            content,
            sha256,
          });
          if (heartbeatError) throw heartbeatError;
          if (!archiveRef || typeof archiveRef !== 'string' || archiveRef.length > 512 ||
              /https?:\/\//i.test(archiveRef)) {
            throw new Error('Archive adapter returned an invalid private reference');
          }
          await audit({
            event: 'evidence.archived',
            requestId,
            tenantSubject: identity.sub,
            tenantPath,
            objectName,
            sha256,
            at: new Date(now()).toISOString(),
          });
          await idempotency.complete(idempotencyKey, archiveRef, now(), reservation.ownerToken);
          return archiveRef;
        } catch (error) {
          await idempotency.release(idempotencyKey, reservation.ownerToken).catch(() => {});
          throw error;
        } finally {
          heartbeatStopped = true;
          if (heartbeatTimer) clearTimeout(heartbeatTimer);
        }
      })();
      inFlight.set(idempotencyKey, pendingEntry);
      try {
        const archiveRef = await pendingEntry.promise;
        return send(res, 201, { requestId, status: 'archived', archiveRef });
      } finally {
        inFlight.delete(idempotencyKey);
      }
    } catch (error) {
      const status = Number.isInteger(error.status) ? error.status : 500;
      return send(res, status, {
        error: status === 500 ? 'internal_error' : 'request_error',
        requestId,
      });
    }
  });
}

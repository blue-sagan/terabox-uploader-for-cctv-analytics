import { createServer as nodeCreateServer } from 'node:http';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { tenantEvidencePath, safeObjectName } from './security.js';

const MAX_BODY_BYTES = 15 * 1024 * 1024;
const MAX_FILE_BYTES = 10 * 1024 * 1024;
const IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_IDEMPOTENCY_ENTRIES = 5000;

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

function pruneIdempotency(store, now) {
  if (store.size < MAX_IDEMPOTENCY_ENTRIES) return;
  for (const [key, value] of store) {
    if (value.expiresAt <= now) store.delete(key);
    if (store.size < MAX_IDEMPOTENCY_ENTRIES * 0.8) break;
  }
}

export function createEvidenceServer({ verifyIdentity, archiveAdapter, audit = async () => {}, now = Date.now, ownerAdminToken, teraboxClient }) {
  if (typeof verifyIdentity !== 'function') throw new Error('Identity verifier is required');
  const idempotency = new Map();
  const inFlight = new Map();

  return nodeCreateServer(async (req, res) => {
    const requestId = randomUUID();
    try {
      if ((req.method === 'POST' && req.url === '/v1/owner/terabox/exchange') ||
          (req.method === 'GET' && req.url === '/v1/owner/terabox/status')) {
        if (!ownerAdminToken || ownerAdminToken.length < 32 || !teraboxClient) {
          return send(res, 404, { error: 'not_found', requestId });
        }
        const supplied = req.headers.authorization?.startsWith('Bearer ')
          ? req.headers.authorization.slice(7) : '';
        const expectedHash = createHash('sha256').update(ownerAdminToken).digest();
        const suppliedHash = createHash('sha256').update(supplied).digest();
        if (!supplied || !timingSafeEqual(expectedHash, suppliedHash)) {
          return send(res, 401, { error: 'unauthorized', requestId });
        }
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

      const tenantPath = tenantEvidencePath(identity);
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
      const previous = idempotency.get(idempotencyKey);
      if (previous && previous.expiresAt > timestamp) {
        if (previous.sha256 !== sha256 || previous.objectName !== objectName) {
          return send(res, 409, { error: 'idempotency_conflict', requestId });
        }
        return send(res, 200, { requestId, status: 'accepted', archiveRef: previous.archiveRef, replay: true });
      }
      if (previous) idempotency.delete(idempotencyKey);

      const pending = inFlight.get(idempotencyKey);
      if (pending) {
        if (pending.sha256 !== sha256 || pending.objectName !== objectName) {
          return send(res, 409, { error: 'idempotency_conflict', requestId });
        }
        const archiveRef = await pending.promise;
        return send(res, 200, { requestId, status: 'accepted', archiveRef, replay: true });
      }

      if (!archiveAdapter || typeof archiveAdapter.put !== 'function') {
        return send(res, 503, { error: 'archive_adapter_unavailable', requestId });
      }

      const pendingEntry = { sha256, objectName, promise: null };
      pendingEntry.promise = (async () => {
        const archiveRef = await archiveAdapter.put({
          tenantSubject: identity.sub,
          identity,
          tenantPath,
          objectName,
          content,
          sha256,
        });
        if (!archiveRef || typeof archiveRef !== 'string' || archiveRef.length > 512 ||
            /https?:\/\//i.test(archiveRef)) {
          throw new Error('Archive adapter returned an invalid private reference');
        }
        pruneIdempotency(idempotency, now());
        idempotency.set(idempotencyKey, {
          sha256, objectName, archiveRef, expiresAt: now() + IDEMPOTENCY_TTL_MS,
        });
        await audit({
          event: 'evidence.archived',
          requestId,
          tenantSubject: identity.sub,
          tenantPath,
          objectName,
          sha256,
          at: new Date(now()).toISOString(),
        });
        return archiveRef;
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

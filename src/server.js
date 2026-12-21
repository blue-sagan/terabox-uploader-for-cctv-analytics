import { createServer as nodeCreateServer } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { tenantEvidencePath, safeObjectName } from './security.js';

const MAX_BODY_BYTES = 12 * 1024 * 1024;
const IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;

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

export function createEvidenceServer({ verifyIdentity, archiveAdapter, audit = async () => {}, now = Date.now }) {
  if (typeof verifyIdentity !== 'function') throw new Error('Identity verifier is required');
  const idempotency = new Map();

  return nodeCreateServer(async (req, res) => {
    const requestId = randomUUID();
    try {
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
          body.contentBase64.length > MAX_BODY_BYTES * 1.4 ||
          !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(body.contentBase64)) {
        return send(res, 400, { error: 'invalid_content', requestId });
      }
      const content = Buffer.from(body.contentBase64, 'base64');
      if (content.length === 0 || content.length > 10 * 1024 * 1024) {
        return send(res, 413, { error: 'invalid_size', requestId });
      }
      const sha256 = createHash('sha256').update(content).digest('hex');
      if (body.sha256 !== sha256) return send(res, 422, { error: 'checksum_mismatch', requestId });

      const key = req.headers['idempotency-key'];
      if (typeof key !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(key)) {
        return send(res, 400, { error: 'idempotency_key_required', requestId });
      }
      const idempotencyKey = `${identity.sub}:${key}`;
      const previous = idempotency.get(idempotencyKey);
      if (previous && previous.expiresAt > now()) {
        if (previous.sha256 !== sha256 || previous.objectName !== objectName) {
          return send(res, 409, { error: 'idempotency_conflict', requestId });
        }
        return send(res, 200, { requestId, status: 'accepted', archiveRef: previous.archiveRef, replay: true });
      }
      if (!archiveAdapter || typeof archiveAdapter.put !== 'function') {
        return send(res, 503, { error: 'archive_adapter_unavailable', requestId });
      }

      const archiveRef = await archiveAdapter.put({
        tenantSubject: identity.sub,
        tenantPath,
        objectName,
        content,
        sha256,
      });
      if (!archiveRef || typeof archiveRef !== 'string' || archiveRef.length > 512 ||
          /https?:\/\//i.test(archiveRef)) {
        throw new Error('Archive adapter returned an invalid private reference');
      }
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
      return send(res, 201, { requestId, status: 'archived', archiveRef });
    } catch (error) {
      const status = Number.isInteger(error.status) ? error.status : 500;
      return send(res, status, {
        error: status === 500 ? 'internal_error' : 'request_error',
        requestId,
      });
    }
  });
}

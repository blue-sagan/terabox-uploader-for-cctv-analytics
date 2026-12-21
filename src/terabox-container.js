import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TeraBoxCookieArchive, safeInternalTokenMatch } from './terabox-cookie.js';

const PORT = Number(process.env.PORT || 8080);
const MAX_BODY_BYTES = 15 * 1024 * 1024;

function send(res, status, body) {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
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

export function createTeraBoxContainerServer({
  serviceToken = process.env.ARCHIVE_SERVICE_TOKEN,
  archiveFactory = ndus => new TeraBoxCookieArchive({ ndus }),
} = {}) {
  if (typeof serviceToken !== 'string' || serviceToken.length < 32) {
    throw new Error('ARCHIVE_SERVICE_TOKEN secret is required');
  }
  if (typeof archiveFactory !== 'function') throw new Error('TeraBox archive factory is required');

  return createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/health') return send(res, 200, { ok: true });
      if (req.method !== 'POST' || req.url !== '/v1/archive') return send(res, 404, { error: 'not_found' });
      if (!safeInternalTokenMatch(serviceToken, req.headers['x-melyqra-archive-token'])) {
        return send(res, 401, { error: 'unauthorized' });
      }
      const ndus = req.headers['x-melyqra-terabox-session'];
      if (typeof ndus !== 'string' || ndus.length < 16 || ndus.length > 8192 || /[\\r\\n]/.test(ndus)) {
        return send(res, 400, { error: 'owner_session_required' });
      }
      const body = await readJson(req);
      if (typeof body.contentBase64 !== 'string' ||
          !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(body.contentBase64)) {
        return send(res, 400, { error: 'invalid_content' });
      }
      const content = Buffer.from(body.contentBase64, 'base64');
      const digest = createHash('sha256').update(content).digest('hex');
      if (digest !== body.sha256) return send(res, 422, { error: 'checksum_mismatch' });
      const archive = archiveFactory(ndus);
      const result = await archive.putEvidence({
        identity: body.identity,
        objectName: body.objectName,
        content,
      });
      return send(res, 201, {
        status: 'archived',
        archiveRef: `terabox-fsid:${result.fsId}`,
        size: result.size,
        md5: result.md5,
      });
    } catch (error) {
      return send(res, Number.isInteger(error.status) ? error.status : 500, {
        error: Number.isInteger(error.status) ? 'request_error' : 'archive_failed',
      });
    }
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const server = createTeraBoxContainerServer();
  server.listen(PORT, '0.0.0.0', () => process.stdout.write(`TeraBox archive container listening on ${PORT}\\n`));
}

import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { TeraBoxCookieArchive, safeInternalTokenMatch } from './terabox-cookie.js';

const PORT = Number(process.env.PORT || 8080);
const MAX_BODY_BYTES = 15 * 1024 * 1024;
const serviceToken = process.env.ARCHIVE_SERVICE_TOKEN;
const ndus = process.env.TERABOX_NDUS;

if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) throw new Error('Invalid container port');
if (typeof serviceToken !== 'string' || serviceToken.length < 32) throw new Error('ARCHIVE_SERVICE_TOKEN secret is required');
if (typeof ndus !== 'string' || ndus.length < 16) throw new Error('TERABOX_NDUS secret is required');

const archive = new TeraBoxCookieArchive({ ndus });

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

function send(res, status, body) {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(JSON.stringify(body));
}

const server = createServer(async (req, res) => {
  try {
    if (req.method === 'GET' && req.url === '/health') return send(res, 200, { ok: true });
    if (req.method !== 'POST' || req.url !== '/v1/archive') return send(res, 404, { error: 'not_found' });
    if (!safeInternalTokenMatch(serviceToken, req.headers['x-melyqra-archive-token'])) {
      return send(res, 401, { error: 'unauthorized' });
    }
    const body = await readJson(req);
    if (typeof body.contentBase64 !== 'string' ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(body.contentBase64)) {
      return send(res, 400, { error: 'invalid_content' });
    }
    const content = Buffer.from(body.contentBase64, 'base64');
    const digest = createHash('sha256').update(content).digest('hex');
    if (digest !== body.sha256) return send(res, 422, { error: 'checksum_mismatch' });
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

server.listen(PORT, '0.0.0.0', () => process.stdout.write(`TeraBox cookie archive container listening on ${PORT}\n`));

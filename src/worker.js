import { handleAsNodeRequest } from 'cloudflare:node';
import { createEvidenceServer } from './server.js';
import { D1IdempotencyStore, D1AuditLog } from './d1-stores.js';

function oracleArchiveUrl(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error('TERABOX_CONTAINER_URL must be a valid HTTPS URL'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    throw new Error('TERABOX_CONTAINER_URL must be an HTTPS origin or path without credentials, query, or fragment');
  }
  return url.toString().replace(/\\/$/, '') + '/v1/archive';
}

function createHandler(env) {
  if (!env.DB || typeof env.DB.prepare !== 'function') throw new Error('Cloudflare D1 binding DB is required');
  if (!env.GOOGLE_OAUTH_CLIENT_ID) throw new Error('GOOGLE_OAUTH_CLIENT_ID secret is required');
  if (typeof env.TERABOX_NDUS !== 'string' || env.TERABOX_NDUS.length < 16) {
    throw new Error('TERABOX_NDUS secret is required');
  }
  if (typeof env.ARCHIVE_SERVICE_TOKEN !== 'string' || env.ARCHIVE_SERVICE_TOKEN.length < 32) {
    throw new Error('ARCHIVE_SERVICE_TOKEN secret must contain at least 32 characters');
  }
  const archiveUrl = oracleArchiveUrl(env.TERABOX_CONTAINER_URL);

  const idempotencyStore = new D1IdempotencyStore({ db: env.DB });
  const auditLog = new D1AuditLog({ db: env.DB });
  const verifyIdentity = async jwt => {
    const { verifyGoogleIdentityToken } = await import('./google-identity.js');
    return verifyGoogleIdentityToken(jwt, env.GOOGLE_OAUTH_CLIENT_ID);
  };
  const archiveAdapter = {
    put: async ({ identity, objectName, content, sha256 }) => {
      const response = await fetch(archiveUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-melyqra-archive-token': env.ARCHIVE_SERVICE_TOKEN,
          'x-melyqra-terabox-session': env.TERABOX_NDUS,
        },
        body: JSON.stringify({
          identity,
          objectName,
          contentBase64: content.toString('base64'),
          sha256,
        }),
        signal: AbortSignal.timeout(120000),
      });
      let result;
      try { result = await response.json(); } catch { throw new Error('Oracle archive container returned invalid JSON'); }
      if (!response.ok || result.status !== 'archived' || typeof result.archiveRef !== 'string') {
        throw new Error('Oracle TeraBox archive container rejected the evidence upload');
      }
      return result.archiveRef;
    },
  };
  const server = createEvidenceServer({
    verifyIdentity,
    archiveAdapter,
    audit: event => auditLog.write(event),
    idempotencyStore,
  });
  server.listen(8080);
  return request => handleAsNodeRequest(8080, request);
}

let handler;
export default {
  fetch(request, env, ctx) {
    if (!handler) handler = createHandler(env);
    return handler(request, env, ctx);
  },
};

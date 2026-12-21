import { handleAsNodeRequest } from 'cloudflare:node';
import { createEvidenceServer } from './server.js';
import { TeraBoxOpenPlatform } from './terabox-openapi.js';
import { D1EncryptedTokenStore, D1IdempotencyStore, D1AuditLog } from './d1-stores.js';

const TERABOX_REQUIRED = [
  'TERABOX_CLIENT_ID',
  'TERABOX_CLIENT_SECRET',
  'TERABOX_PRIVATE_SECRET',
  'TERABOX_TOKEN_ENCRYPTION_KEY',
  'TERABOX_APP_ROOT',
  'OWNER_ADMIN_TOKEN',
];

function createHandler(env) {
  if (!env.DB || typeof env.DB.prepare !== 'function') {
    throw new Error('Cloudflare D1 binding DB is required');
  }
  const configured = TERABOX_REQUIRED.filter(name => Boolean(env[name]));
  if (configured.length > 0 && configured.length !== TERABOX_REQUIRED.length) {
    throw new Error('TeraBox configuration is partial; configure all owner secrets together or leave all unset');
  }

  const idempotencyStore = new D1IdempotencyStore({ db: env.DB });
  const auditLog = new D1AuditLog({ db: env.DB });
  let teraboxClient = null;
  let archiveAdapter = null;

  if (configured.length === TERABOX_REQUIRED.length) {
    const tokenStore = new D1EncryptedTokenStore({
      db: env.DB,
      encryptionKey: env.TERABOX_TOKEN_ENCRYPTION_KEY,
      leaseMs: 90000,
    });
    teraboxClient = new TeraBoxOpenPlatform({
      clientId: env.TERABOX_CLIENT_ID,
      clientSecret: env.TERABOX_CLIENT_SECRET,
      privateSecret: env.TERABOX_PRIVATE_SECRET,
      tokenStore,
      appRoot: env.TERABOX_APP_ROOT,
    });
    archiveAdapter = {
      put: async ({ identity, objectName, content }) => {
        const result = await teraboxClient.putEvidence({ identity, objectName, content });
        return `terabox-fsid:${result.fsId}`;
      },
    };
  }

  const verifyIdentity = async jwt => {
    if (!env.GOOGLE_OAUTH_CLIENT_ID) {
      throw new Error('GOOGLE_OAUTH_CLIENT_ID secret is required');
    }
    const { verifyGoogleIdentityToken } = await import('./google-identity.js');
    return verifyGoogleIdentityToken(jwt, env.GOOGLE_OAUTH_CLIENT_ID);
  };

  const server = createEvidenceServer({
    verifyIdentity,
    archiveAdapter,
    audit: event => auditLog.write(event),
    ownerAdminToken: env.OWNER_ADMIN_TOKEN,
    teraboxClient,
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

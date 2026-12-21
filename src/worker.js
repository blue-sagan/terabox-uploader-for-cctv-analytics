import { DurableObject } from 'cloudflare:workers';
import { handleAsNodeRequest } from 'cloudflare:node';
import { createEvidenceServer } from './server.js';
import { D1IdempotencyStore, D1AuditLog } from './d1-stores.js';

const CONTAINER_PORT = 8080;

export class TeraBoxArchiveContainer extends DurableObject {
  starting;

  async fetch(request) {
    this.starting ??= this.startAndWaitForPort().finally(() => { this.starting = undefined; });
    await this.starting;
    const url = new URL(request.url);
    url.protocol = 'http:';
    url.host = 'container';
    const forwarded = new Request(url, request);
    forwarded.headers.delete('host');
    return this.ctx.container.getTcpPort(CONTAINER_PORT).fetch(forwarded);
  }

  async startAndWaitForPort() {
    const container = this.ctx.container;
    if (!container.running) {
      if (!this.env.TERABOX_NDUS || !this.env.ARCHIVE_SERVICE_TOKEN) {
        throw new Error('TERABOX_NDUS and ARCHIVE_SERVICE_TOKEN Worker secrets are required');
      }
      container.start({
        image: container.images.base,
        instance: 'lite',
        enableInternet: true,
        env: {
          TERABOX_NDUS: this.env.TERABOX_NDUS,
          ARCHIVE_SERVICE_TOKEN: this.env.ARCHIVE_SERVICE_TOKEN,
          PORT: String(CONTAINER_PORT),
        },
      });
    }
    await container.setInactivityTimeout(10 * 60 * 1000);
    const port = container.getTcpPort(CONTAINER_PORT);
    let lastError;
    for (let attempt = 0; attempt < 60; attempt++) {
      try {
        const response = await port.fetch('http://container/health', {
          signal: AbortSignal.timeout(1500),
        });
        await response.body?.cancel();
        if (response.ok) return;
        throw new Error('Archive container health returned ' + response.status);
      } catch (error) {
        lastError = error;
        await scheduler.wait(250);
      }
    }
    throw new Error('TeraBox archive container failed readiness checks', { cause: lastError });
  }
}

function createHandler(env) {
  if (!env.DB || typeof env.DB.prepare !== 'function') throw new Error('Cloudflare D1 binding DB is required');
  if (!env.GOOGLE_OAUTH_CLIENT_ID) throw new Error('GOOGLE_OAUTH_CLIENT_ID secret is required');
  if (!env.TERABOX_CONTAINER) throw new Error('TERABOX_CONTAINER binding is required');
  if (typeof env.ARCHIVE_SERVICE_TOKEN !== 'string' || env.ARCHIVE_SERVICE_TOKEN.length < 32) {
    throw new Error('ARCHIVE_SERVICE_TOKEN secret must contain at least 32 characters');
  }

  const idempotencyStore = new D1IdempotencyStore({ db: env.DB });
  const auditLog = new D1AuditLog({ db: env.DB });
  const container = env.TERABOX_CONTAINER.getByName('melyqra-owner-archive');
  const verifyIdentity = async jwt => {
    const { verifyGoogleIdentityToken } = await import('./google-identity.js');
    return verifyGoogleIdentityToken(jwt, env.GOOGLE_OAUTH_CLIENT_ID);
  };
  const archiveAdapter = {
    put: async ({ identity, objectName, content, sha256 }) => {
      const response = await container.fetch('https://archive.internal/v1/archive', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-melyqra-archive-token': env.ARCHIVE_SERVICE_TOKEN,
        },
        body: JSON.stringify({
          identity,
          objectName,
          contentBase64: content.toString('base64'),
          sha256,
        }),
      });
      let result;
      try { result = await response.json(); } catch { throw new Error('Archive container returned invalid JSON'); }
      if (!response.ok || result.status !== 'archived' || typeof result.archiveRef !== 'string') {
        throw new Error('Cloned TeraBox archive container rejected the evidence upload');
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

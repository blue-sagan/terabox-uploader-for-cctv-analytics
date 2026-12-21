import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createEvidenceServer } from '../src/server.js';

async function withServer(options, fn) {
  const server = createEvidenceServer(options);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  try { await fn(`http://127.0.0.1:${address.port}`); }
  finally { await new Promise(resolve => server.close(resolve)); }
}

function payload(text) {
  const content = Buffer.from(text);
  return {
    objectName: 'front-gate-clip.mp4',
    contentBase64: content.toString('base64'),
    sha256: createHash('sha256').update(content).digest('hex'),
  };
}

test('health endpoint is public and does not reveal configuration', async () => {
  await withServer({ verifyIdentity: async () => { throw new Error('not called'); } }, async base => {
    const response = await fetch(base + '/healthz');
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true, service: 'melyqra-terabox-gateway' });
  });
});

test('rejects unauthenticated archive requests', async () => {
  await withServer({ verifyIdentity: async () => ({}) }, async base => {
    const response = await fetch(base + '/v1/archive', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload('clip')),
    });
    assert.equal(response.status, 401);
  });
});

test('archives to the server-derived Gmail folder and audits without exposing a URL', async () => {
  const stored = [];
  const audits = [];
  await withServer({
    verifyIdentity: async token => token === 'valid-demo-token'
      ? { sub: 'google-subject-123', email: 'Demo.User@gmail.com', email_verified: true }
      : Promise.reject(new Error('invalid')),
    archiveAdapter: { put: async input => {
      stored.push(input);
      return 'terabox-object:opaque-123';
    } },
    audit: async event => audits.push(event),
    now: () => 1700000000000,
  }, async base => {
    const body = payload('cctv-demo-clip');
    const response = await fetch(base + '/v1/archive', {
      method: 'POST',
      headers: {
        authorization: 'Bearer valid-demo-token',
        'content-type': 'application/json',
        'idempotency-key': 'demo-request-000001',
      },
      body: JSON.stringify(body),
    });
    assert.equal(response.status, 201);
    const result = await response.json();
    assert.equal(result.status, 'archived');
    assert.equal(result.archiveRef, 'terabox-object:opaque-123');
    assert.equal(stored.length, 1);
    assert.equal(stored[0].tenantPath, 'evidence/demo.user@gmail.com/');
    assert.equal(stored[0].tenantSubject, 'google-subject-123');
    assert.equal(stored[0].content.toString(), 'cctv-demo-clip');
    assert.equal(audits.length, 1);
    assert.equal(audits[0].tenantSubject, 'google-subject-123');
    assert.equal(JSON.stringify(result).includes('https://'), false);
  });
});

test('idempotent retry does not upload the same evidence twice', async () => {
  let uploads = 0;
  await withServer({
    verifyIdentity: async () => ({ sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true }),
    archiveAdapter: { put: async () => { uploads++; return 'opaque-ref'; } },
  }, async base => {
    const body = payload('same-content');
    const options = {
      method: 'POST',
      headers: { authorization: 'Bearer valid-token', 'content-type': 'application/json', 'idempotency-key': 'same-request-000001' },
      body: JSON.stringify(body),
    };
    assert.equal((await fetch(base + '/v1/archive', options)).status, 201);
    const retry = await fetch(base + '/v1/archive', options);
    assert.equal(retry.status, 200);
    assert.equal((await retry.json()).replay, true);
    assert.equal(uploads, 1);
  });
});

test('rejects idempotency-key reuse for different evidence', async () => {
  await withServer({
    verifyIdentity: async () => ({ sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true }),
    archiveAdapter: { put: async () => 'opaque-ref' },
  }, async base => {
    const headers = { authorization: 'Bearer valid-token', 'content-type': 'application/json', 'idempotency-key': 'same-request-000002' };
    assert.equal((await fetch(base + '/v1/archive', { method: 'POST', headers, body: JSON.stringify(payload('one')) })).status, 201);
    assert.equal((await fetch(base + '/v1/archive', { method: 'POST', headers, body: JSON.stringify(payload('two')) })).status, 409);
  });
});

test('rejects path traversal and checksum tampering before archive write', async () => {
  let uploads = 0;
  await withServer({
    verifyIdentity: async () => ({ sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true }),
    archiveAdapter: { put: async () => { uploads++; return 'opaque-ref'; } },
  }, async base => {
    const headers = { authorization: 'Bearer valid-token', 'content-type': 'application/json', 'idempotency-key': 'bad-request-000001' };
    const traversal = payload('x'); traversal.objectName = '../escape.mp4';
    assert.equal((await fetch(base + '/v1/archive', { method: 'POST', headers, body: JSON.stringify(traversal) })).status, 400);
    const tampered = payload('x'); tampered.sha256 = '0'.repeat(64);
    assert.equal((await fetch(base + '/v1/archive', { method: 'POST', headers, body: JSON.stringify(tampered) })).status, 422);
    assert.equal(uploads, 0);
  });
});

test('fails closed when no TeraBox adapter is configured', async () => {
  await withServer({
    verifyIdentity: async () => ({ sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true }),
    archiveAdapter: null,
  }, async base => {
    const response = await fetch(base + '/v1/archive', {
      method: 'POST',
      headers: { authorization: 'Bearer valid-token', 'content-type': 'application/json', 'idempotency-key': 'offline-demo-000001' },
      body: JSON.stringify(payload('clip')),
    });
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error, 'archive_adapter_unavailable');
  });
});

test('concurrent retries with one idempotency key produce one archive write', async () => {
  let uploads = 0;
  await withServer({
    verifyIdentity: async () => ({ sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true }),
    archiveAdapter: { put: async () => {
      uploads++;
      await new Promise(resolve => setTimeout(resolve, 40));
      return 'opaque-concurrent-ref';
    } },
  }, async base => {
    const body = payload('concurrent-content');
    const options = {
      method: 'POST',
      headers: { authorization: 'Bearer valid-token', 'content-type': 'application/json', 'idempotency-key': 'concurrent-request-001' },
      body: JSON.stringify(body),
    };
    const [first, second] = await Promise.all([
      fetch(base + '/v1/archive', options),
      fetch(base + '/v1/archive', options),
    ]);
    assert.deepEqual([first.status, second.status].sort(), [200, 201]);
    assert.equal(uploads, 1);
  });
});

test('owner-only TeraBox OAuth exchange never returns token material', async () => {
  let exchanged = null;
  const teraboxClient = {
    exchangeAuthorizationCode: async code => {
      exchanged = code;
      return { connected: true, userId: 'owner-1', apiDomain: 'www.terabox.com' };
    },
    connectionStatus: async () => ({ connected: true, userId: 'owner-1' }),
  };
  await withServer({
    verifyIdentity: async () => ({}),
    archiveAdapter: null,
    ownerAdminToken: 'owner-admin-token-that-is-long-enough-123456',
    teraboxClient,
  }, async base => {
    const denied = await fetch(base + '/v1/owner/terabox/exchange', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code: 'one-time-code' }),
    });
    assert.equal(denied.status, 401);
    const response = await fetch(base + '/v1/owner/terabox/exchange', {
      method: 'POST',
      headers: {
        authorization: 'Bearer owner-admin-token-that-is-long-enough-123456',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ code: 'one-time-code' }),
    });
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.equal(result.connected, true);
    assert.equal(result.userId, 'owner-1');
    assert.equal(result.apiDomain, 'www.terabox.com');
    assert.equal(typeof result.requestId, 'string');
    assert.equal(exchanged, 'one-time-code');
  });
});

test('owner OAuth setup page requires Basic auth and validates TeraBox message origin', async () => {
  const ownerAdminToken = 'owner-admin-token-that-is-long-enough-123456';
  await withServer({
    verifyIdentity: async () => ({}),
    archiveAdapter: null,
    ownerAdminToken,
    teraboxClient: { clientId: 'registered-app-client-id' },
  }, async base => {
    const denied = await fetch(base + '/owner/terabox/connect');
    assert.equal(denied.status, 401);
    assert.match(denied.headers.get('www-authenticate'), /Basic realm=/);
    const credentials = Buffer.from('owner:' + ownerAdminToken).toString('base64');
    const page = await fetch(base + '/owner/terabox/connect', {
      headers: { authorization: 'Basic ' + credentials },
    });
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.match(html, /https:\/\/www\.terabox\.com\/wap\/outside\/login/);
    assert.match(html, /event\.origin !== 'https:\/\/www\.terabox\.com'/);
    assert.equal(html.includes(ownerAdminToken), false);
    assert.equal(page.headers.get('cache-control'), 'no-store');
  });
});


test('rejects a verified non-Gmail identity before writing evidence', async () => {
  let uploads = 0;
  await withServer({
    verifyIdentity: async () => ({ sub: 'google-subject-123', email: 'person@example.com', email_verified: true }),
    archiveAdapter: { put: async () => { uploads++; return 'opaque-ref'; } },
  }, async base => {
    const response = await fetch(base + '/v1/archive', {
      method: 'POST',
      headers: { authorization: 'Bearer valid-token', 'content-type': 'application/json', 'idempotency-key': 'non-gmail-demo-0001' },
      body: JSON.stringify(payload('clip')),
    });
    assert.equal(response.status, 403);
    assert.equal((await response.json()).error, 'identity_not_eligible');
    assert.equal(uploads, 0);
  });
});

test('renews the archive lease while a slow upload is in progress', async () => {
  let renewals = 0;
  let completed = false;
  const idempotencyStore = {
    reserve: async () => ({ status: 'owner', ownerToken: 'owner-token-1234567890' }),
    renew: async () => { renewals++; },
    complete: async () => { completed = true; },
    release: async () => {},
  };
  await withServer({
    verifyIdentity: async () => ({ sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true }),
    archiveAdapter: { put: async () => {
      await new Promise(resolve => setTimeout(resolve, 35));
      return 'opaque-slow-upload';
    } },
    idempotencyStore,
    leaseHeartbeatMs: 5,
  }, async base => {
    const response = await fetch(base + '/v1/archive', {
      method: 'POST',
      headers: { authorization: 'Bearer valid-token', 'content-type': 'application/json', 'idempotency-key': 'slow-upload-demo-0001' },
      body: JSON.stringify(payload('slow-clip')),
    });
    assert.equal(response.status, 201);
    assert.ok(renewals >= 1);
    assert.equal(completed, true);
  });
});

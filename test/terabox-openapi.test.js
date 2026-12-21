import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { TeraBoxOpenPlatform, signTeraBoxRequest, tenantArchivePath } from '../src/terabox-openapi.js';

const credentials = {
  clientId: 'app-client-id',
  clientSecret: 'app-client-secret',
  privateSecret: 'app-private-secret',
};
const response = (body, ok = true) => ({
  ok, status: ok ? 200 : 400, text: async () => JSON.stringify(body),
});
const md5 = value => createHash('md5').update(value).digest('hex');
const appRoot = '/From：Other Applications/MelyqraGuard-123';

test('signs OAuth requests using the documented ordered MD5 input', () => {
  const expected = createHash('md5')
    .update('app-client-id_1700000000_app-client-secret_app-private-secret')
    .digest('hex');
  assert.equal(signTeraBoxRequest({ ...credentials, timestamp: 1700000000 }), expected);
});

test('derives a tenant folder only from verified Gmail and immutable subject', () => {
  assert.equal(
    tenantArchivePath('/From：Other Applications/MelyqraGuard-123', {
      sub: 'google-subject-123', email: 'Camera.Owner@gmail.com', email_verified: true,
    }),
    '/From：Other Applications/MelyqraGuard-123/evidence/camera.owner@gmail.com/',
  );
  assert.throws(() => tenantArchivePath('/app-root', {
    sub: 'google-subject-123', email: 'owner@gmail.com', email_verified: true,
  }));
  assert.throws(() => tenantArchivePath('/app-root', {
    sub: 'google-subject-123', email: 'not-gmail@example.com', email_verified: true,
  }));
  assert.throws(() => tenantArchivePath('/app-root', {
    sub: '../escape', email: 'a@gmail.com', email_verified: true,
  }));
});

test('exchanges an owner authorization code and resolves TeraBox API domains', async () => {
  const calls = [];
  const tokenStore = {
    value: null,
    async get() { return this.value; },
    async set(value) { this.value = value; },
  };
  const fetchImpl = async (url, options) => {
    calls.push({ url: String(url), options });
    if (String(url).endsWith('/oauth/gettoken')) {
      return response({ errno: 0, data: { access_token: 'owner-access', refresh_token: 'owner-refresh', expires_in: 172800 } });
    }
    if (String(url).endsWith('/oauth/tokeninfo')) {
      return response({ errno: 0, data: { api_domain: 'www.terabox.com', upload_domain: 'c-jp.terabox.com', user_id: 'owner-1' } });
    }
    throw new Error('Unexpected request');
  };
  const api = new TeraBoxOpenPlatform({ ...credentials, tokenStore, fetchImpl, now: () => 1700000000000 });
  const connected = await api.exchangeAuthorizationCode('one-time-code');
  assert.equal(connected.userId, 'owner-1');
  assert.equal(tokenStore.value.refreshToken, 'owner-refresh');
  assert.equal(calls.length, 2);
  const form = calls[0].options.body;
  assert.equal(form.get('grant_type'), 'authorization_code');
  assert.equal(form.get('code'), 'one-time-code');
});

test('rejects tokeninfo domains outside TeraBox to prevent SSRF', async () => {
  const tokenStore = { async get() { return null; }, async set() {} };
  const fetchImpl = async url => String(url).endsWith('/oauth/gettoken')
    ? response({ errno: 0, data: { access_token: 'a', refresh_token: 'r', expires_in: 3600 } })
    : response({ errno: 0, data: { api_domain: 'attacker.example', upload_domain: 'c-jp.terabox.com', user_id: 'x' } });
  const api = new TeraBoxOpenPlatform({ ...credentials, tokenStore, fetchImpl });
  await assert.rejects(api.exchangeAuthorizationCode('code'), /untrusted TeraBox domain/);
});

test('refreshes a single-use rotating refresh token and persists its replacement', async () => {
  const tokenStore = {
    value: { accessToken: 'expired', refreshToken: 'old-refresh', expiresAt: 1, refreshExpiresAt: 1702500000000, domainsFetchedAt: 1, apiDomain: 'www.terabox.com', uploadDomain: 'c-jp.terabox.com', userId: 'owner-1' },
    async get() { return this.value; },
    async set(value) { this.value = value; },
  };
  const fetchImpl = async url => {
    if (String(url).endsWith('/oauth/refreshtoken')) {
      return response({ errno: 0, data: { access_token: 'new-access', refresh_token: 'new-refresh', expires_in: 172800 } });
    }
    if (String(url).endsWith('/oauth/tokeninfo')) {
      return response({ errno: 0, data: { api_domain: 'www.terabox.com', upload_domain: 'c-jp.terabox.com', user_id: 'owner-1' } });
    }
    throw new Error('Unexpected request');
  };
  const api = new TeraBoxOpenPlatform({ ...credentials, tokenStore, fetchImpl, now: () => 1700000000000 });
  const token = await api.getAccessContext();
  assert.equal(token.accessToken, 'new-access');
  assert.equal(tokenStore.value.refreshToken, 'new-refresh');
});

test('uploads with documented precreate, ordered chunk, and no-overwrite create calls', async () => {
  const content = Buffer.from('small evidence fixture');
  const calls = [];
  const tokenStore = {
    async get() {
      return {
        accessToken: 'owner-access', refreshToken: 'owner-refresh',
        expiresAt: 1700009999000, refreshExpiresAt: 1702500000000, domainsFetchedAt: 1700000000000, apiDomain: 'www.terabox.com',
        uploadDomain: 'c-jp.terabox.com', userId: 'owner-1',
      };
    },
    async set() {},
  };
  const fetchImpl = async (url, options) => {
    calls.push({ url: String(url), options });
    if (String(url).includes('/openapi/api/list')) {
      const dir = new URL(String(url)).searchParams.get('dir');
      if (dir === '/From：Other Applications/MelyqraGuard-123/evidence') {
        return response({ errno: 0, info: [{ server_filename: 'a@gmail.com', isdir: 1, path: '/From：Other Applications/MelyqraGuard-123/evidence/a@gmail.com' }] });
      }
      return response({ errno: 0, info: [{
        server_filename: 'clip.mp4', isdir: 0,
        path: '/From：Other Applications/MelyqraGuard-123/evidence/a@gmail.com/clip.mp4',
        fs_id: 987654321, size: content.length, md5: md5(content),
      }] });
    }
    if (String(url).includes('/openapi/api/precreate')) {
      return response({ errno: 0, uploadid: 'upload-123', block_list: [0], return_type: 1 });
    }
    if (String(url).includes('/rest/2.0/pcs/superfile2')) {
      const uploadUrl = new URL(String(url));
      const form = options.body;
      assert.equal(uploadUrl.searchParams.get('partseq'), '0');
      assert.equal(uploadUrl.searchParams.get('method'), 'upload');
      assert.equal(form.get('file').size, content.length);
      return response({ errno: 0, md5: md5(content), partseq: 0 });
    }
    if (String(url).includes('/openapi/api/create')) {
      return response({ errno: 0, fs_id: 987654321, path: '/From：Other Applications/MelyqraGuard-123/evidence/a@gmail.com/clip.mp4', size: content.length, md5: md5(content) });
    }
    throw new Error('Unexpected request: ' + url);
  };
  const api = new TeraBoxOpenPlatform({
    ...credentials, tokenStore, fetchImpl, now: () => 1700000000000,
    appRoot, chunkSize: 8 * 1024 * 1024,
  });
  const result = await api.putEvidence({
    identity: { sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true },
    objectName: 'clip.mp4',
    content,
  });
  assert.equal(result.size, content.length);
  assert.equal(result.fsId, '987654321');
  assert.equal(calls.length, 5);
  assert.match(calls[1].url, /access_tokens=owner-access/);
  const createForm = calls[3].options.body;
  assert.match(calls[4].url, /openapi\/api\/list/);
  assert.equal(createForm.get('rtype'), '0');
  assert.equal(createForm.get('path'), '/From：Other Applications/MelyqraGuard-123/evidence/a@gmail.com/clip.mp4');
});

test('does not report an existing file as archived without matching size and MD5', async () => {
  const content = Buffer.from('same evidence');
  const tokenStore = {
    async get() {
      return { accessToken: 'a', refreshToken: 'r', expiresAt: 1700009999000, refreshExpiresAt: 1702500000000, domainsFetchedAt: 1700000000000, apiDomain: 'www.terabox.com', uploadDomain: 'c-jp.terabox.com', userId: 'owner-1' };
    },
    async set() {},
  };
  const fetchImpl = async url => {
    if (String(url).includes('/openapi/api/list')) {
      return response({ errno: 0, info: [{
        server_filename: 'a@gmail.com', isdir: 1,
        path: '/From：Other Applications/MelyqraGuard-123/evidence/a@gmail.com',
      }] });
    }
    return response({
      errno: 0, return_type: 2,
      info: { size: content.length, md5: '0'.repeat(32), fs_id: 22, path: appRoot + '/evidence/a@gmail.com/clip.mp4' },
    });
  };
  const api = new TeraBoxOpenPlatform({ ...credentials, tokenStore, fetchImpl, now: () => 1700000000000, appRoot });
  await assert.rejects(api.putEvidence({
    identity: { sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true },
    objectName: 'clip.mp4', content,
  }), /existing remote file does not match/);
});


test('refuses to use an expired 30-day refresh token and requires owner reauthorization', async () => {
  const now = 1700000000000;
  const tokenStore = {
    async get() {
      return {
        accessToken: 'expired-access', refreshToken: 'expired-refresh',
        expiresAt: now - 1, refreshExpiresAt: now - 1,
        domainsFetchedAt: now - 3600000,
        apiDomain: 'www.terabox.com', uploadDomain: 'c-jp.terabox.com', userId: 'owner-1',
      };
    },
    async set() {},
  };
  const api = new TeraBoxOpenPlatform({
    ...credentials, tokenStore, fetchImpl: async () => { throw new Error('must not refresh expired grant'); },
    now: () => now, appRoot,
  });
  await assert.rejects(api.getAccessContext(), /authorization expired; reauthorize/);
});

test('refreshes TeraBox domain metadata after the documented one-hour cache window', async () => {
  const now = 1700000000000;
  let stored = {
    accessToken: 'valid-access', refreshToken: 'valid-refresh',
    expiresAt: now + 3600000, refreshExpiresAt: now + 20 * 86400000,
    domainsFetchedAt: now - 2 * 3600000,
    apiDomain: 'www.terabox.com', uploadDomain: 'c-jp.terabox.com', userId: 'owner-1',
  };
  let calls = 0;
  const tokenStore = {
    async get() { return stored; },
    async set(value) { stored = value; },
  };
  const api = new TeraBoxOpenPlatform({
    ...credentials, tokenStore, now: () => now, appRoot,
    fetchImpl: async url => {
      calls++;
      assert.ok(String(url).endsWith('/oauth/tokeninfo'));
      return response({ errno: 0, data: {
        api_domain: 'uk.terabox.com', upload_domain: 'upload.terabox.com', user_id: 'owner-1',
      } });
    },
  });
  const context = await api.getAccessContext();
  assert.equal(context.apiDomain, 'uk.terabox.com');
  assert.equal(context.uploadDomain, 'upload.terabox.com');
  assert.equal(stored.domainsFetchedAt, now);
  assert.equal(calls, 1);
});


test('accepts the documented multipart upload success response when errno is omitted', async () => {
  const content = Buffer.from('official multipart response fixture');
  const tokenStore = {
    async get() {
      return {
        accessToken: 'owner-access', refreshToken: 'owner-refresh',
        expiresAt: 1700009999000, refreshExpiresAt: 1702500000000,
        domainsFetchedAt: 1700000000000, apiDomain: 'www.terabox.com',
        uploadDomain: 'c-jp.terabox.com', userId: 'owner-1',
      };
    },
    async set() {},
  };
  const fetchImpl = async url => {
    if (String(url).includes('/openapi/api/list')) {
      const dir = new URL(String(url)).searchParams.get('dir');
      return response({ errno: 0, info: dir.endsWith('/evidence')
        ? [{ server_filename: 'a@gmail.com', isdir: 1, path: dir + '/a@gmail.com' }]
        : [{ server_filename: 'clip.mp4', isdir: 0, path: dir + '/clip.mp4',
          fs_id: 987654321, size: content.length, md5: md5(content) }] });
    }
    if (String(url).includes('/openapi/api/precreate')) {
      return response({ errno: 0, uploadid: 'upload-no-errno', block_list: [0], return_type: 1 });
    }
    if (String(url).includes('/rest/2.0/pcs/superfile2')) {
      // TeraBox's published multipart response example omits errno.
      return response({ md5: md5(content), partseq: 0, request_id: 123456, uploadid: 'upload-no-errno' });
    }
    if (String(url).includes('/openapi/api/create')) {
      return response({ errno: 0, fs_id: 987654321, path: appRoot + '/evidence/a@gmail.com/clip.mp4',
        size: content.length, md5: md5(content) });
    }
    throw new Error('Unexpected request: ' + url);
  };
  const api = new TeraBoxOpenPlatform({
    ...credentials, tokenStore, fetchImpl, now: () => 1700000000000, appRoot,
  });
  const result = await api.putEvidence({
    identity: { sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true },
    objectName: 'clip.mp4', content,
  });
  assert.equal(result.fsId, '987654321');
  assert.equal(result.size, content.length);
});


test('rejects an oversized chunked TeraBox response without a Content-Length header', async () => {
  const content = Buffer.from('small evidence');
  const tokenStore = {
    async get() {
      return {
        accessToken: 'owner-access', refreshToken: 'owner-refresh',
        expiresAt: 1700009999000, refreshExpiresAt: 1702500000000,
        domainsFetchedAt: 1700000000000, apiDomain: 'www.terabox.com',
        uploadDomain: 'c-jp.terabox.com', userId: 'owner-1',
      };
    },
    async set() {},
  };
  const fetchImpl = async () => new Response('x'.repeat(1024 * 1024 + 1));
  const api = new TeraBoxOpenPlatform({
    ...credentials, tokenStore, fetchImpl, now: () => 1700000000000, appRoot,
  });
  await assert.rejects(
    api.putEvidence({ identity: { sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true }, objectName: 'clip.mp4', content }),
    /response was too large/,
  );
});

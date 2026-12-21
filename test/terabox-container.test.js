import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createTeraBoxContainerServer } from '../src/terabox-container.js';

async function withServer(options, fn) {
  const server = createTeraBoxContainerServer(options);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try { await fn(`http://127.0.0.1:${port}`); }
  finally { await new Promise(resolve => server.close(resolve)); }
}

function body(text) {
  const content = Buffer.from(text);
  return {
    identity: { sub: 'google-subject-1', email: 'owner@gmail.com', email_verified: true },
    objectName: 'gate.mp4',
    contentBase64: content.toString('base64'),
    sha256: createHash('sha256').update(content).digest('hex'),
  };
}

test('Oracle archive service rejects requests without the internal service token', async () => {
  await withServer({ serviceToken: 'a'.repeat(48), archiveFactory: () => ({ putEvidence: async () => { throw new Error('must not run'); } }) }, async base => {
    const response = await fetch(base + '/v1/archive', { method: 'POST', body: JSON.stringify(body('clip')) });
    assert.equal(response.status, 401);
  });
});

test('Oracle archive service requires the owner session only after service authentication', async () => {
  await withServer({ serviceToken: 'a'.repeat(48), archiveFactory: () => ({ putEvidence: async () => { throw new Error('must not run'); } }) }, async base => {
    const response = await fetch(base + '/v1/archive', {
      method: 'POST',
      headers: { 'x-melyqra-archive-token': 'a'.repeat(48), 'content-type': 'application/json' },
      body: JSON.stringify(body('clip')),
    });
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: 'owner_session_required' });
  });
});

test('Oracle archive service verifies content and returns only an opaque archive reference', async () => {
  let archived = 0;
  await withServer({
    serviceToken: 'a'.repeat(48),
    archiveFactory: ndus => {
      assert.equal(ndus, 'owner-session-cookie-value-long-enough');
      return { putEvidence: async input => {
        archived++;
        assert.equal(input.content.toString(), 'verified-cctv-clip');
        return { fsId: '987654321', size: input.content.length, md5: '0123456789abcdef0123456789abcdef' };
      } };
    },
  }, async base => {
    const response = await fetch(base + '/v1/archive', {
      method: 'POST',
      headers: {
        'x-melyqra-archive-token': 'a'.repeat(48),
        'x-melyqra-terabox-session': 'owner-session-cookie-value-long-enough',
        'content-type': 'application/json',
      },
      body: JSON.stringify(body('verified-cctv-clip')),
    });
    assert.equal(response.status, 201);
    assert.deepEqual(await response.json(), {
      status: 'archived',
      archiveRef: 'terabox-fsid:987654321',
      size: Buffer.byteLength('verified-cctv-clip'),
      md5: '0123456789abcdef0123456789abcdef',
    });
    assert.equal(archived, 1);
  });
});

test('Oracle archive service rejects a checksum mismatch before contacting TeraBox', async () => {
  let archived = 0;
  await withServer({
    serviceToken: 'a'.repeat(48),
    archiveFactory: () => ({ putEvidence: async () => { archived++; } }),
  }, async base => {
    const request = body('tampered');
    request.sha256 = '0'.repeat(64);
    const response = await fetch(base + '/v1/archive', {
      method: 'POST',
      headers: {
        'x-melyqra-archive-token': 'a'.repeat(48),
        'x-melyqra-terabox-session': 'owner-session-cookie-value-long-enough',
        'content-type': 'application/json',
      },
      body: JSON.stringify(request),
    });
    assert.equal(response.status, 422);
    assert.equal(archived, 0);
  });
});

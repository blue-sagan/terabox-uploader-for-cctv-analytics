import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TeraBoxCookieArchive, safeInternalTokenMatch } from '../src/terabox-cookie.js';

const hash = { file: 'a'.repeat(32), slice: 'a'.repeat(32), crc32: 1, chunks: ['a'.repeat(32)] };

function fakeApp() {
  const calls = [];
  const app = {
    calls,
    async checkLogin() { calls.push('checkLogin'); return { errno: 0 }; },
    async getRemoteDir(path) {
      calls.push(['getRemoteDir', path]);
      if (calls.filter(call => Array.isArray(call) && call[0] === 'getRemoteDir').length === 1) {
        return { errno: -9, list: [] };
      }
      return { errno: 0, list: [] };
    },
    async createDir(path) { calls.push(['createDir', path]); return { errno: 0 }; },
    async precreateFile(data) { calls.push(['precreateFile', data]); return { errno: 0, uploadid: 'upload-1', block_list: [0] }; },
    async createFile(data) { calls.push(['createFile', data]); return { errno: 0, path: data.remote_dir + '/' + data.file, fs_id: 123, size: data.size }; },
    async getFileMeta(paths) { calls.push(['getFileMeta', paths]); return { errno: 0, info: [{ fs_id: 123, size: 5, md5: hash.file }] }; },
  };
  return app;
}

test('requires a plausible owner NDUS cookie and rejects header injection', () => {
  assert.throws(() => new TeraBoxCookieArchive({ ndus: 'short' }), /NDUS/);
  assert.throws(() => new TeraBoxCookieArchive({ ndus: 'valid-session-value-123; admin=1' }), /NDUS/);
});

test('derives customer folder from verified Gmail and uses cloned TeraBox API flow', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'melyqra-test-'));
  const app = fakeApp();
  const archive = new TeraBoxCookieArchive({
    ndus: 'owner-session-cookie-value-123456',
    appFactory: () => app,
    hashFileImpl: async path => {
      const data = await readFile(path);
      assert.equal(data.toString(), 'hello');
      return hash;
    },
    uploadChunksImpl: async (client, data, path, concurrency, retries) => {
      assert.equal(data.remote_dir, '/evidence/customer@gmail.com');
      assert.equal(concurrency, 3);
      assert.equal(retries, 5);
      return { ok: true };
    },
    temporaryDirectory: dir,
  });
  try {
    const result = await archive.putEvidence({
      identity: { sub: 'google-subject-123', email: 'Customer@gmail.com', email_verified: true },
      objectName: 'camera-clip.mp4',
      content: Buffer.from('hello'),
    });
    assert.equal(result.fsId, '123');
    assert.equal(result.size, 5);
    assert.ok(app.calls.some(call => Array.isArray(call) && call[0] === 'createDir'));
    assert.ok(app.calls.some(call => Array.isArray(call) && call[0] === 'precreateFile'));
    assert.ok(app.calls.some(call => Array.isArray(call) && call[0] === 'createFile'));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('rejects expired owner session before attempting any upload', async () => {
  let uploadCalled = false;
  const archive = new TeraBoxCookieArchive({
    ndus: 'owner-session-cookie-value-123456',
    appFactory: () => ({ checkLogin: async () => ({ errno: -6 }) }),
    uploadChunksImpl: async () => { uploadCalled = true; return { ok: true }; },
  });
  await assert.rejects(archive.putEvidence({
    identity: { sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true },
    objectName: 'clip.mp4',
    content: Buffer.from('clip'),
  }), /invalid or expired/);
  assert.equal(uploadCalled, false);
});

test('does not overwrite an existing remote evidence file', async () => {
  const app = fakeApp();
  app.getRemoteDir = async () => ({ errno: 0, list: [{ server_filename: 'clip.mp4', size: 99 }] });
  const archive = new TeraBoxCookieArchive({
    ndus: 'owner-session-cookie-value-123456',
    appFactory: () => app,
    hashFileImpl: async () => hash,
    temporaryDirectory: tmpdir(),
  });
  await assert.rejects(archive.putEvidence({
    identity: { sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true },
    objectName: 'clip.mp4',
    content: Buffer.from('hello'),
  }), /refusing to overwrite/);
});


test('verifies the upstream weak ETag format for multipart files', async () => {
  const app = fakeApp();
  const multiHash = { ...hash, chunks: ['a'.repeat(32), 'b'.repeat(32)] };
  const weakEtag = createHash('md5').update(JSON.stringify(multiHash.chunks)).digest('hex');
  app.getFileMeta = async () => ({
    errno: 0,
    info: [{ fs_id: 456, size: 5, md5: weakEtag }],
  });
  const archive = new TeraBoxCookieArchive({
    ndus: 'owner-session-cookie-value-123456',
    appFactory: () => app,
    hashFileImpl: async () => multiHash,
    uploadChunksImpl: async () => ({ ok: true }),
    temporaryDirectory: tmpdir(),
  });
  const result = await archive.putEvidence({
    identity: { sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true },
    objectName: 'multipart-clip.mp4',
    content: Buffer.from('hello'),
  });
  assert.equal(result.fsId, '456');
  assert.equal(result.md5, weakEtag);
  assert.equal(result.fileMd5, multiHash.file);
});

test('compares internal service token in constant time and rejects malformed values', () => {
  const token = 'a'.repeat(48);
  assert.equal(safeInternalTokenMatch(token, token), true);
  assert.equal(safeInternalTokenMatch(token, 'b'.repeat(48)), false);
  assert.equal(safeInternalTokenMatch(token, 'short'), false);
  assert.equal(safeInternalTokenMatch(undefined, token), false);
});

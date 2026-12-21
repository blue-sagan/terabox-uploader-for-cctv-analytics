import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EncryptedTokenStore } from '../src/encrypted-token-store.js';

const key = Buffer.alloc(32, 7).toString('base64');

test('persists TeraBox tokens encrypted and reads them after store recreation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'melyqra-token-store-'));
  const filePath = join(directory, 'owner-tokens.enc');
  try {
    const first = new EncryptedTokenStore({ filePath, encryptionKey: key });
    const record = {
      accessToken: 'secret-access-token', refreshToken: 'secret-refresh-token',
      expiresAt: 1700000000000, refreshExpiresAt: 1702500000000, domainsFetchedAt: 1699999000000, apiDomain: 'www.terabox.com',
      uploadDomain: 'c-jp.terabox.com', userId: 'owner-123',
    };
    await first.set(record);
    const raw = await readFile(filePath, 'utf8');
    assert.equal(raw.includes(record.accessToken), false);
    assert.equal(raw.includes(record.refreshToken), false);
    const second = new EncryptedTokenStore({ filePath, encryptionKey: key });
    assert.deepEqual(await second.get(), record);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('rejects a wrong encryption key without exposing stored token data', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'melyqra-token-store-'));
  const filePath = join(directory, 'owner-tokens.enc');
  try {
    await new EncryptedTokenStore({ filePath, encryptionKey: key }).set({
      accessToken: 'private-value', refreshToken: 'private-refresh',
      expiresAt: 1000, refreshExpiresAt: 3000000000, domainsFetchedAt: 1000, apiDomain: 'www.terabox.com',
      uploadDomain: 'c-jp.terabox.com', userId: 'owner-123',
    });
    const wrong = new EncryptedTokenStore({
      filePath, encryptionKey: Buffer.alloc(32, 8).toString('base64'),
    });
    await assert.rejects(wrong.get(), /could not be decrypted/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('requires exactly 32 bytes of encryption key material', () => {
  assert.throws(() => new EncryptedTokenStore({
    filePath: '/tmp/tokens.enc', encryptionKey: Buffer.alloc(16).toString('base64'),
  }), /32-byte/);
});

import {
  createCipheriv, createDecipheriv, randomBytes,
} from 'node:crypto';
import {
  mkdir, readFile, rename, rm, writeFile,
} from 'node:fs/promises';
import { dirname, resolve } from 'node:path';

const VERSION = 1;

function validateRecord(record) {
  if (!record || typeof record.accessToken !== 'string' ||
      typeof record.refreshToken !== 'string' || typeof record.userId !== 'string' ||
      !Number.isFinite(record.expiresAt) || !Number.isFinite(record.refreshExpiresAt) ||
      !Number.isFinite(record.domainsFetchedAt) ||
      !/^(?:[a-z0-9-]+\\.)*terabox\\.com$/.test(record.apiDomain) ||
      !/^(?:[a-z0-9-]+\\.)*terabox\\.com$/.test(record.uploadDomain)) {
    throw new Error('Refusing to persist an invalid TeraBox owner token record');
  }
}
const ALGORITHM = 'aes-256-gcm';

function decodeKey(value) {
  if (typeof value !== 'string') throw new Error('A 32-byte token encryption key is required');
  const key = Buffer.from(value, 'base64');
  if (key.length !== 32 || key.toString('base64') !== value) {
    throw new Error('A canonical base64-encoded 32-byte token encryption key is required');
  }
  return key;
}

export class EncryptedTokenStore {
  constructor({ filePath, encryptionKey }) {
    if (typeof filePath !== 'string' || filePath.trim().length === 0) {
      throw new Error('A persistent token store file path is required');
    }
    this.filePath = resolve(filePath);
    this.key = decodeKey(encryptionKey);
  }

  async get() {
    let envelope;
    try {
      envelope = JSON.parse(await readFile(this.filePath, 'utf8'));
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw new Error('Encrypted TeraBox token store is unreadable');
    }
    if (!envelope || envelope.version !== VERSION ||
        typeof envelope.iv !== 'string' || typeof envelope.tag !== 'string' ||
        typeof envelope.ciphertext !== 'string') {
      throw new Error('Encrypted TeraBox token store has an invalid envelope');
    }
    try {
      const decipher = createDecipheriv(ALGORITHM, this.key, Buffer.from(envelope.iv, 'base64'));
      decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
      const clear = Buffer.concat([
        decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
        decipher.final(),
      ]);
      const record = JSON.parse(clear.toString('utf8'));
      validateRecord(record);
      return record;
    } catch {
      throw new Error('Encrypted TeraBox token store could not be decrypted');
    }
  }

  async set(record) {
    if (!record || typeof record.accessToken !== 'string' ||
        typeof record.refreshToken !== 'string' || typeof record.userId !== 'string' ||
        !Number.isFinite(record.expiresAt) ||
        !/^(?:[a-z0-9-]+\.)*terabox\.com$/.test(record.apiDomain) ||
        !/^(?:[a-z0-9-]+\.)*terabox\.com$/.test(record.uploadDomain)) {
      throw new Error('Refusing to persist an invalid TeraBox owner token record');
    }
    const iv = randomBytes(12);
    const cipher = createCipheriv(ALGORITHM, this.key, iv);
    const ciphertext = Buffer.concat([
      cipher.update(Buffer.from(JSON.stringify(record), 'utf8')),
      cipher.final(),
    ]);
    const envelope = JSON.stringify({
      version: VERSION,
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    });
    await mkdir(dirname(this.filePath), { recursive: true, mode: 0o700 });
    const temporaryPath = `${this.filePath}.${randomBytes(8).toString('hex')}.tmp`;
    try {
      await writeFile(temporaryPath, envelope, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
      await rename(temporaryPath, this.filePath);
    } catch (error) {
      await rm(temporaryPath, { force: true }).catch(() => {});
      throw new Error('Could not atomically persist encrypted TeraBox tokens');
    }
  }
}

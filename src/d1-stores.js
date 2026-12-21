import {
  createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID,
} from 'node:crypto';

const AES = 'aes-256-gcm';

function decodeKey(value) {
  if (typeof value !== 'string') throw new Error('A 32-byte token encryption key is required');
  const key = Buffer.from(value, 'base64');
  if (key.length !== 32 || key.toString('base64') !== value) {
    throw new Error('A canonical base64-encoded 32-byte token encryption key is required');
  }
  return key;
}

function validateTokenRecord(record) {
  if (!record || typeof record.accessToken !== 'string' ||
      typeof record.refreshToken !== 'string' || typeof record.userId !== 'string' ||
      !Number.isFinite(record.expiresAt) || !Number.isFinite(record.refreshExpiresAt) ||
      !Number.isFinite(record.domainsFetchedAt) ||
      !/^(?:[a-z0-9-]+\.)*terabox\.com$/.test(record.apiDomain) ||
      !/^(?:[a-z0-9-]+\.)*terabox\.com$/.test(record.uploadDomain)) {
    throw new Error('Refusing to persist an invalid TeraBox owner token record');
  }
}

function encryptRecord(record, key) {
  const iv = randomBytes(12);
  const cipher = createCipheriv(AES, key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(record), 'utf8')),
    cipher.final(),
  ]);
  return JSON.stringify({
    version: 1,
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  });
}

function decryptRecord(envelopeText, key) {
  let envelope;
  try { envelope = JSON.parse(envelopeText); }
  catch { throw new Error('Encrypted TeraBox token store has an invalid envelope'); }
  if (!envelope || envelope.version !== 1 ||
      typeof envelope.iv !== 'string' || typeof envelope.tag !== 'string' ||
      typeof envelope.ciphertext !== 'string') {
    throw new Error('Encrypted TeraBox token store has an invalid envelope');
  }
  try {
    const decipher = createDecipheriv(AES, key, Buffer.from(envelope.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    const clear = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
      decipher.final(),
    ]);
    const record = JSON.parse(clear.toString('utf8'));
    validateTokenRecord(record);
    return record;
  } catch {
    throw new Error('Encrypted TeraBox token store could not be decrypted');
  }
}

export class D1EncryptedTokenStore {
  constructor({ db, encryptionKey, lockTimeoutMs = 10000, leaseMs = 30000 }) {
    if (!db || typeof db.prepare !== 'function') throw new Error('A D1 database binding is required');
    this.db = db;
    this.key = decodeKey(encryptionKey);
    this.lockTimeoutMs = lockTimeoutMs;
    this.leaseMs = leaseMs;
  }

  async get() {
    const row = await this.db.prepare(
      'SELECT envelope FROM owner_tokens WHERE id = 1',
    ).bind().first();
    return row ? decryptRecord(row.envelope, this.key) : null;
  }

  async set(record) {
    validateTokenRecord(record);
    const envelope = encryptRecord(record, this.key);
    await this.db.prepare(
      'INSERT INTO owner_tokens (id, envelope, updated_at) VALUES (1, ?, ?) ' +
      'ON CONFLICT(id) DO UPDATE SET envelope = excluded.envelope, updated_at = excluded.updated_at',
    ).bind(envelope, Date.now()).run();
  }

  async withLock(callback) {
    const owner = randomUUID();
    const deadline = Date.now() + this.lockTimeoutMs;
    let acquired = false;
    while (!acquired) {
      const now = Date.now();
      const inserted = await this.db.prepare(
        'INSERT OR IGNORE INTO token_locks (id, owner, lease_until) VALUES (1, ?, ?)',
      ).bind(owner, now + this.leaseMs).run();
      acquired = Number(inserted.meta?.changes || 0) === 1;
      if (!acquired) {
        const updated = await this.db.prepare(
          'UPDATE token_locks SET owner = ?, lease_until = ? WHERE id = 1 AND lease_until <= ?',
        ).bind(owner, now + this.leaseMs, now).run();
        acquired = Number(updated.meta?.changes || 0) === 1;
      }
      if (acquired) break;
      if (Date.now() >= deadline) throw new Error('Timed out waiting for the TeraBox token refresh lock');
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    try {
      return await callback();
    } finally {
      await this.db.prepare(
        'DELETE FROM token_locks WHERE id = 1 AND owner = ?',
      ).bind(owner).run();
    }
  }
}

export class D1IdempotencyStore {
  constructor({ db, leaseMs = 60000, ttlMs = 24 * 60 * 60 * 1000 }) {
    if (!db || typeof db.prepare !== 'function') throw new Error('A D1 database binding is required');
    this.db = db;
    this.leaseMs = leaseMs;
    this.ttlMs = ttlMs;
  }

  async read(key) {
    return this.db.prepare(
      'SELECT sha256, object_name, status, archive_ref, owner_token, lease_until, expires_at ' +
      'FROM archive_idempotency WHERE idempotency_key = ?',
    ).bind(key).first();
  }

  async reserve(key, { sha256, objectName }, now = Date.now()) {
    await this.db.prepare(
      'DELETE FROM archive_idempotency WHERE expires_at <= ?',
    ).bind(now).run();
    const leaseUntil = now + this.leaseMs;
    const expiresAt = now + this.ttlMs;
    const ownerToken = randomUUID();
    const inserted = await this.db.prepare(
      'INSERT OR IGNORE INTO archive_idempotency ' +
      '(idempotency_key, sha256, object_name, status, archive_ref, owner_token, lease_until, expires_at, created_at, updated_at) ' +
      "VALUES (?, ?, ?, 'pending', NULL, ?, ?, ?, ?, ?)",
    ).bind(key, sha256, objectName, ownerToken, leaseUntil, expiresAt, now, now).run();
    if (Number(inserted.meta?.changes || 0) === 1) return { status: 'owner', ownerToken };

    let existing = await this.read(key);
    if (!existing) {
      const retry = await this.db.prepare(
        'INSERT OR IGNORE INTO archive_idempotency ' +
        '(idempotency_key, sha256, object_name, status, archive_ref, owner_token, lease_until, expires_at, created_at, updated_at) ' +
        "VALUES (?, ?, ?, 'pending', NULL, ?, ?, ?, ?, ?)",
      ).bind(key, sha256, objectName, ownerToken, leaseUntil, expiresAt, now, now).run();
      if (Number(retry.meta?.changes || 0) === 1) return { status: 'owner', ownerToken };
      existing = await this.read(key);
    }
    if (!existing) throw new Error('Could not resolve D1 idempotency reservation');
    if (existing.sha256 !== sha256 || existing.object_name !== objectName) {
      return { status: 'conflict' };
    }
    if (existing.status === 'completed') {
      return { status: 'completed', archiveRef: existing.archive_ref };
    }
    if (Number(existing.lease_until) > now) return { status: 'pending' };

    const reclaimed = await this.db.prepare(
      "UPDATE archive_idempotency SET owner_token = ?, lease_until = ?, expires_at = ?, updated_at = ? " +
      "WHERE idempotency_key = ? AND status = 'pending' AND lease_until <= ? " +
      'AND sha256 = ? AND object_name = ?',
    ).bind(ownerToken, leaseUntil, expiresAt, now, key, now, sha256, objectName).run();
    if (Number(reclaimed.meta?.changes || 0) === 1) return { status: 'owner', ownerToken };
    existing = await this.read(key);
    if (existing?.status === 'completed') {
      return { status: 'completed', archiveRef: existing.archive_ref };
    }
    return { status: 'pending' };
  }

  async renew(key, ownerToken, now = Date.now()) {
    if (typeof ownerToken !== 'string' || ownerToken.length < 16) {
      throw new Error('A valid idempotency lease owner token is required');
    }
    const result = await this.db.prepare(
      "UPDATE archive_idempotency SET lease_until = ?, expires_at = ?, updated_at = ? " +
      "WHERE idempotency_key = ? AND status = 'pending' AND owner_token = ?",
    ).bind(now + this.leaseMs, now + this.ttlMs, now, key, ownerToken).run();
    if (Number(result.meta?.changes || 0) !== 1) {
      throw new Error('D1 idempotency reservation was lost before renewal');
    }
  }

  async complete(key, archiveRef, now = Date.now(), ownerToken) {
    if (typeof ownerToken !== 'string' || ownerToken.length < 16) {
      throw new Error('A valid idempotency lease owner token is required');
    }
    const result = await this.db.prepare(
      "UPDATE archive_idempotency SET status = 'completed', archive_ref = ?, owner_token = NULL, " +
      'lease_until = 0, expires_at = ?, updated_at = ? ' +
      "WHERE idempotency_key = ? AND status = 'pending' AND owner_token = ?",
    ).bind(archiveRef, now + this.ttlMs, now, key, ownerToken).run();
    if (Number(result.meta?.changes || 0) !== 1) {
      throw new Error('D1 idempotency reservation was lost before completion');
    }
  }

  async release(key, ownerToken) {
    if (typeof ownerToken !== 'string' || ownerToken.length < 16) return;
    await this.db.prepare(
      "DELETE FROM archive_idempotency WHERE idempotency_key = ? AND status = 'pending' AND owner_token = ?",
    ).bind(key, ownerToken).run();
  }
}

export class D1AuditLog {
  constructor({ db, id = randomUUID }) {
    if (!db || typeof db.prepare !== 'function') throw new Error('A D1 database binding is required');
    this.db = db;
    this.id = id;
  }

  async write(event) {
    if (!event || typeof event.event !== 'string' || typeof event.at !== 'string') {
      throw new Error('Invalid audit event');
    }
    await this.db.prepare(
      'INSERT INTO audit_events ' +
      '(event_id, event_type, request_id, tenant_subject, object_name, sha256, occurred_at) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?)',
    ).bind(
      this.id(),
      event.event,
      event.requestId ?? null,
      event.tenantSubject ?? null,
      event.objectName ?? null,
      event.sha256 ?? null,
      event.at,
    ).run();
  }
}

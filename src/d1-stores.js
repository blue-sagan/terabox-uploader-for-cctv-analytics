import { randomUUID } from 'node:crypto';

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

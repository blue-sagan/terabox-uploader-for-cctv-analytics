import { randomUUID } from 'node:crypto';

export class MemoryIdempotencyStore {
  constructor({ leaseMs = 60000, ttlMs = 24 * 60 * 60 * 1000 } = {}) {
    this.records = new Map();
    this.leaseMs = leaseMs;
    this.ttlMs = ttlMs;
  }

  async reserve(key, { sha256, objectName }, now = Date.now()) {
    const existing = this.records.get(key);
    if (existing && existing.expiresAt <= now) this.records.delete(key);
    const current = this.records.get(key);
    if (current) {
      if (current.sha256 !== sha256 || current.objectName !== objectName) {
        return { status: 'conflict' };
      }
      if (current.status === 'completed') {
        return { status: 'completed', archiveRef: current.archiveRef };
      }
      if (current.leaseUntil > now) return { status: 'pending' };
    }
    const ownerToken = randomUUID();
    this.records.set(key, {
      sha256, objectName, status: 'pending', ownerToken,
      archiveRef: null, leaseUntil: now + this.leaseMs,
      expiresAt: now + this.ttlMs,
    });
    return { status: 'owner', ownerToken };
  }

  async renew(key, ownerToken, now = Date.now()) {
    const record = this.records.get(key);
    if (!record || record.status !== 'pending' || record.ownerToken !== ownerToken) {
      throw new Error('In-memory idempotency reservation was lost before renewal');
    }
    this.records.set(key, {
      ...record, leaseUntil: now + this.leaseMs,
      expiresAt: Math.max(record.expiresAt, now + this.ttlMs),
    });
  }

  async complete(key, archiveRef, now = Date.now(), ownerToken) {
    const record = this.records.get(key);
    if (!record || record.status !== 'pending' || record.ownerToken !== ownerToken) {
      throw new Error('In-memory idempotency reservation was lost before completion');
    }
    this.records.set(key, {
      ...record, status: 'completed', archiveRef,
      leaseUntil: 0, expiresAt: now + this.ttlMs,
    });
  }

  async release(key, ownerToken) {
    const record = this.records.get(key);
    if (record?.status === 'pending' && record.ownerToken === ownerToken) this.records.delete(key);
  }
}

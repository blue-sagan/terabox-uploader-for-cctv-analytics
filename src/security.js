import { createHash, timingSafeEqual } from 'node:crypto';

export function normalizeVerifiedGmail(identity) {
  if (!identity || identity.email_verified !== true) {
    throw new Error('A verified Google email is required');
  }
  if (typeof identity.email !== 'string' || identity.email.length > 254) {
    throw new Error('A valid Gmail address is required');
  }
  const email = identity.email.trim().toLowerCase();
  if (!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@gmail\.com$/.test(email) ||
      email.startsWith('.') || email.includes('..') || email.split('@')[0].endsWith('.')) {
    throw new Error('A valid Gmail address is required');
  }
  return email;
}

export function tenantEvidencePath(identity) {
  if (!identity || typeof identity.sub !== 'string' ||
      identity.sub.length < 8 || identity.sub.length > 255 ||
      !/^[A-Za-z0-9_-]+$/.test(identity.sub)) {
    throw new Error('A valid immutable Google subject is required');
  }
  const email = normalizeVerifiedGmail(identity);
  return `evidence/${email}/`;
}

export function safeObjectName(value) {
  if (typeof value !== 'string' || value.length < 1 || value.length > 180 ||
      value === '.' || value === '..' ||
      !/^[A-Za-z0-9][A-Za-z0-9._ -]*$/.test(value) ||
      value.endsWith('.') || value.endsWith(' ')) {
    throw Object.assign(new Error('Invalid evidence object name'), { status: 400 });
  }
  return value;
}

export function hashDeliveryToken(token) {
  if (typeof token !== 'string' || token.length < 32 || token.length > 512) {
    throw new Error('Invalid delivery token');
  }
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

export function isTokenActive(record, token, now = Date.now()) {
  if (!record || record.revokedAt != null ||
      !Number.isFinite(record.expiresAt) || record.expiresAt <= now) return false;
  let actual;
  try { actual = Buffer.from(hashDeliveryToken(token), 'hex'); } catch { return false; }
  if (typeof record.tokenHash !== 'string' || !/^[a-f0-9]{64}$/.test(record.tokenHash)) return false;
  const expected = Buffer.from(record.tokenHash, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

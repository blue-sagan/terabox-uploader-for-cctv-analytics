import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeVerifiedGmail,
  tenantEvidencePath,
  hashDeliveryToken,
  isTokenActive,
  safeObjectName,
} from '../src/security.js';

test('accepts a verified Gmail address and normalizes only its folder label', () => {
  assert.equal(normalizeVerifiedGmail({ email: 'Munyi.Test@gmail.com', email_verified: true }), 'munyi.test@gmail.com');
});

test('rejects unverified, non-Gmail, and malformed identities', () => {
  assert.throws(() => normalizeVerifiedGmail({ email: 'a@gmail.com', email_verified: false }), /verified/);
  assert.throws(() => normalizeVerifiedGmail({ email: 'a@example.com', email_verified: true }), /Gmail/);
  assert.throws(() => normalizeVerifiedGmail({ email: 'a@evil.com/../../x', email_verified: true }), /Gmail/);
});

test('derives a tenant path from immutable Google subject, never caller path', () => {
  const path = tenantEvidencePath({ sub: 'google-subject-123', email: 'a@gmail.com', email_verified: true });
  assert.equal(path, 'evidence/a@gmail.com/');
  assert.throws(() => tenantEvidencePath({ sub: '../other', email: 'a@gmail.com', email_verified: true }), /subject/);
});

test('delivery tokens are stored as hashes and expire deterministically', () => {
  const token = 'unguessable-demo-token-with-at-least-32-chars';
  const hash = hashDeliveryToken(token);
  assert.notEqual(hash, token);
  assert.equal(isTokenActive({ tokenHash: hash, expiresAt: 2000, revokedAt: null }, token, 1000), true);
  assert.equal(isTokenActive({ tokenHash: hash, expiresAt: 1000, revokedAt: null }, token, 1000), false);
  assert.equal(isTokenActive({ tokenHash: hash, expiresAt: 2000, revokedAt: 500 }, token, 1000), false);
  assert.equal(isTokenActive({ tokenHash: hash, expiresAt: 2000, revokedAt: null }, 'wrong', 1000), false);
});

test('object names reject traversal, separators, control characters and empty names', () => {
  assert.equal(safeObjectName('camera-01_2026-12-21.mp4'), 'camera-01_2026-12-21.mp4');
  for (const name of ['../secret', 'a/b', 'a\\b', '.', '..', '', 'x\u0000y']) {
    assert.throws(() => safeObjectName(name), /object name/);
  }
});

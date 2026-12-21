import test from 'node:test';
import assert from 'node:assert/strict';
import { extractNdusCookie } from '../scripts/owner-qr-setup.js';

test('extracts only the NDUS value from the owner cookie header', () => {
  assert.equal(
    extractNdusCookie('lang=en; other=abc; ndus=owner-session-cookie-value-123456; path=/'),
    'owner-session-cookie-value-123456',
  );
});

test('rejects missing, short, and header-injected NDUS values', () => {
  assert.throws(() => extractNdusCookie('lang=en; other=value'), /valid owner session/);
  assert.throws(() => extractNdusCookie('ndus=short'), /valid owner session/);
  assert.throws(() => extractNdusCookie('ndus=valid-owner-cookie-value-123456\r\nX-Test: bad'), /valid owner session/);
});

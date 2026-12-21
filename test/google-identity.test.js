import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createSign } from 'node:crypto';
import { verifyGoogleIdentityToken } from '../src/google-identity.js';

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = publicKey.export({ format: 'jwk' });
const fetchImpl = async () => ({
  ok: true,
  headers: { get: () => 'public, max-age=60' },
  json: async () => ({ keys: [{ ...jwk, kid: 'demo-key', kty: 'RSA', alg: 'RS256', use: 'sig' }] }),
});

function token(overrides = {}) {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'demo-key' })).toString('base64url');
  const claims = Buffer.from(JSON.stringify({
    iss: 'https://accounts.google.com',
    aud: 'melyqra-demo-client',
    sub: 'google-subject-123',
    email: 'demo@gmail.com',
    email_verified: true,
    iat: 1700000000,
    exp: 1700003600,
    ...overrides,
  })).toString('base64url');
  const input = `${header}.${claims}`;
  const signer = createSign('RSA-SHA256');
  signer.update(input);
  signer.end();
  return `${input}.${signer.sign(privateKey).toString('base64url')}`;
}

test('verifies a real RS256 signature and Google OIDC claims', async () => {
  const claims = await verifyGoogleIdentityToken(token(), 'melyqra-demo-client', {
    fetchImpl, now: () => 1700000100000,
  });
  assert.equal(claims.sub, 'google-subject-123');
  assert.equal(claims.email_verified, true);
});

test('rejects wrong audience, issuer, expiry and future not-before claims', async () => {
  for (const claims of [
    { aud: 'other-client' },
    { iss: 'https://attacker.example' },
    { exp: 1699999999 },
    { nbf: 1700000200 },
    { email_verified: false },
  ]) {
    await assert.rejects(
      verifyGoogleIdentityToken(token(claims), 'melyqra-demo-client', { fetchImpl, now: () => 1700000100000 }),
    );
  }
});

test('rejects a token whose signature was modified', async () => {
  const signed = token();
  const parts = signed.split('.');
  parts[1] = Buffer.from(JSON.stringify({
    iss: 'https://accounts.google.com', aud: 'melyqra-demo-client',
    sub: 'google-subject-123', email: 'attacker@gmail.com',
    email_verified: true, iat: 1700000000, exp: 1700003600,
  })).toString('base64url');
  await assert.rejects(
    verifyGoogleIdentityToken(parts.join('.'), 'melyqra-demo-client', { fetchImpl, now: () => 1700000100000 }),
  );
});

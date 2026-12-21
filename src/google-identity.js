import { createPublicKey, verify as verifySignature } from 'node:crypto';

const JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
let cachedKeys = null;
let cacheUntil = 0;

async function getGoogleKeys() {
  if (cachedKeys && Date.now() < cacheUntil) return cachedKeys;
  const response = await fetch(JWKS_URL, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw new Error('Google key service unavailable');
  const body = await response.json();
  if (!Array.isArray(body.keys)) throw new Error('Invalid Google JWKS');
  cachedKeys = body.keys;
  const maxAge = Number(response.headers.get('cache-control')?.match(/max-age=(\d+)/)?.[1] || 300);
  cacheUntil = Date.now() + Math.min(maxAge, 3600) * 1000;
  return cachedKeys;
}

export async function verifyGoogleIdentityToken(token, audience) {
  if (typeof token !== 'string' || token.length > 8192) throw new Error('Invalid identity token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed identity token');
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw new Error('Unsupported token');
  const key = (await getGoogleKeys()).find(item => item.kid === header.kid && item.kty === 'RSA');
  if (!key) throw new Error('Unknown signing key');
  const publicKey = createPublicKey({ key, format: 'jwk' });
  const valid = verifySignature(
    'RSA-SHA256',
    Buffer.from(`${parts[0]}.${parts[1]}`),
    publicKey,
    Buffer.from(parts[2], 'base64url'),
  );
  const now = Math.floor(Date.now() / 1000);
  if (!valid || !['https://accounts.google.com', 'accounts.google.com'].includes(claims.iss) ||
      claims.aud !== audience || !Number.isInteger(claims.exp) || claims.exp <= now ||
      (claims.iat && claims.iat > now + 60) || typeof claims.sub !== 'string' ||
      claims.email_verified !== true) {
    throw new Error('Identity token validation failed');
  }
  return claims;
}

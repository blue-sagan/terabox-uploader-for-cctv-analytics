import { createPublicKey, verify as verifySignature } from 'node:crypto';

const JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const keyCache = new WeakMap();

async function getGoogleKeys(fetchImpl, now) {
  const cached = keyCache.get(fetchImpl);
  if (cached && now() < cached.expiresAt) return cached.keys;
  const response = await fetchImpl(JWKS_URL, {
    headers: { accept: 'application/json' },
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error('Google key service unavailable');
  const body = await response.json();
  if (!Array.isArray(body.keys)) throw new Error('Invalid Google JWKS');
  const maxAge = Number(response.headers.get('cache-control')?.match(/max-age=(\d+)/)?.[1] || 300);
  keyCache.set(fetchImpl, {
    keys: body.keys,
    expiresAt: now() + Math.min(maxAge, 3600) * 1000,
  });
  return body.keys;
}

export async function verifyGoogleIdentityToken(token, audience, {
  fetchImpl = fetch,
  now = Date.now,
} = {}) {
  if (typeof token !== 'string' || token.length > 8192) throw new Error('Invalid identity token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed identity token');
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  if (header.alg !== 'RS256' || typeof header.kid !== 'string' ||
      header.crit !== undefined || header.jku !== undefined || header.x5u !== undefined) {
    throw new Error('Unsupported token');
  }
  const key = (await getGoogleKeys(fetchImpl, now)).find(item =>
    item.kid === header.kid && item.kty === 'RSA' && item.use === 'sig' && item.alg === 'RS256');
  if (!key) throw new Error('Unknown signing key');
  const publicKey = createPublicKey({ key, format: 'jwk' });
  const valid = verifySignature(
    'RSA-SHA256',
    Buffer.from(`${parts[0]}.${parts[1]}`),
    publicKey,
    Buffer.from(parts[2], 'base64url'),
  );
  const nowSeconds = Math.floor(now() / 1000);
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  const audienceValid = audiences.includes(audience) &&
    (audiences.length === 1 || claims.azp === audience);
  if (!valid || !['https://accounts.google.com', 'accounts.google.com'].includes(claims.iss) ||
      !audienceValid || !Number.isInteger(claims.exp) || claims.exp <= nowSeconds ||
      !Number.isInteger(claims.iat) || claims.iat > nowSeconds + 60 ||
      (claims.nbf !== undefined && (!Number.isInteger(claims.nbf) || claims.nbf > nowSeconds)) ||
      typeof claims.sub !== 'string' || !/^[A-Za-z0-9_-]{8,255}$/.test(claims.sub) ||
      claims.email_verified !== true || typeof claims.email !== 'string') {
    throw new Error('Identity token validation failed');
  }
  return claims;
}

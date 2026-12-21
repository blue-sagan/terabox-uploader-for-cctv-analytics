import test from 'node:test';
import assert from 'node:assert/strict';

test('Cloudflare Worker runtime responds securely over HTTP', {
  skip: !process.env.SMOKE_BASE_URL,
}, async () => {
  const base = process.env.SMOKE_BASE_URL.replace(/\/$/, '');
  const health = await fetch(base + '/healthz', { signal: AbortSignal.timeout(5000) });
  const healthText = await health.text();
  let healthBody;
  try { healthBody = JSON.parse(healthText); } catch { healthBody = healthText; }
  assert.equal(health.status, 200, `Worker health endpoint should be available; received ${health.status}: ${healthText}`);
  assert.deepEqual(healthBody, {
    ok: true,
    service: 'melyqra-terabox-gateway',
  });

  const unauthenticated = await fetch(base + '/v1/archive', {
    signal: AbortSignal.timeout(5000),
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({}),
  });
  assert.equal(unauthenticated.status, 401, 'archive endpoint must reject anonymous requests');
  const denied = await unauthenticated.json();
  assert.equal(denied.error, 'unauthorized');
  assert.ok(typeof denied.requestId === 'string' && denied.requestId.length > 10);

  const ownerSetup = await fetch(base + '/owner/terabox/connect', { signal: AbortSignal.timeout(5000) });
  assert.equal(ownerSetup.status, 404, 'owner connection page must remain disabled without owner secrets');
});

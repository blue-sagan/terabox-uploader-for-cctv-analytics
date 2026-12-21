import assert from 'node:assert/strict';

const base = (process.env.SMOKE_BASE_URL || 'http://127.0.0.1:8787').replace(/\/$/, '');
const health = await fetch(base + '/healthz');
assert.equal(health.status, 200, 'Worker health endpoint should be available');
assert.deepEqual(await health.json(), {
  ok: true,
  service: 'melyqra-terabox-gateway',
});

const unauthenticated = await fetch(base + '/v1/archive', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({}),
});
assert.equal(unauthenticated.status, 401, 'archive endpoint must reject anonymous requests');
const denied = await unauthenticated.json();
assert.equal(denied.error, 'unauthorized');
assert.ok(typeof denied.requestId === 'string' && denied.requestId.length > 10);

const ownerSetup = await fetch(base + '/owner/terabox/connect');
assert.equal(ownerSetup.status, 404, 'owner connection page must remain disabled without owner secrets');
console.log('Worker runtime smoke test passed: health, anonymous rejection, and disabled owner setup.');

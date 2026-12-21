import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import {
  D1EncryptedTokenStore,
  D1IdempotencyStore,
  D1AuditLog,
} from '../src/d1-stores.js';

async function createD1() {
  const database = new DatabaseSync(':memory:');
  const schema = await readFile(new URL('../migrations/0001_initial.sql', import.meta.url), 'utf8');
  const leaseMigration = await readFile(new URL('../migrations/0002_idempotency_lease_owner.sql', import.meta.url), 'utf8');
  database.exec(schema);
  database.exec(leaseMigration);
  return {
    database,
    prepare(sql) {
      return {
        bind(...params) {
          return {
            first: async () => database.prepare(sql).get(...params) ?? null,
            run: async () => {
              const result = database.prepare(sql).run(...params);
              return { meta: { changes: Number(result.changes) } };
            },
          };
        },
      };
    },
  };
}

const encryptionKey = Buffer.alloc(32, 11).toString('base64');
const ownerRecord = {
  accessToken: 'owner-access-private',
  refreshToken: 'owner-refresh-private',
  expiresAt: 1700000000000,
  refreshExpiresAt: 1702500000000,
  domainsFetchedAt: 1699999000000,
  apiDomain: 'www.terabox.com',
  uploadDomain: 'c-jp.terabox.com',
  userId: 'owner-123',
};

test('D1 owner token store encrypts secrets and survives a new store instance', async () => {
  const db = await createD1();
  const first = new D1EncryptedTokenStore({ db, encryptionKey });
  await first.set(ownerRecord);
  const raw = await db.prepare('SELECT envelope FROM owner_tokens WHERE id = 1').bind().first();
  assert.equal(raw.envelope.includes(ownerRecord.accessToken), false);
  assert.equal(raw.envelope.includes(ownerRecord.refreshToken), false);
  const second = new D1EncryptedTokenStore({ db, encryptionKey });
  assert.deepEqual(await second.get(), ownerRecord);
  db.database.close();
});

test('D1 owner token store rejects a wrong encryption key', async () => {
  const db = await createD1();
  await new D1EncryptedTokenStore({ db, encryptionKey }).set(ownerRecord);
  const wrong = new D1EncryptedTokenStore({
    db, encryptionKey: Buffer.alloc(32, 12).toString('base64'),
  });
  await assert.rejects(wrong.get(), /could not be decrypted/);
  db.database.close();
});

test('D1 idempotency store atomically reserves, completes and replays an archive', async () => {
  const db = await createD1();
  const store = new D1IdempotencyStore({ db, leaseMs: 1000, ttlMs: 10000 });
  const key = 'google-subject:key-000000000001';
  const input = { sha256: 'a'.repeat(64), objectName: 'clip.mp4' };
  const reservation = await store.reserve(key, input, 1000);
  assert.equal(reservation.status, 'owner');
  assert.equal((await store.reserve(key, input, 1001)).status, 'pending');
  await store.complete(key, 'terabox-fsid:123', 1002, reservation.ownerToken);
  const replay = await store.reserve(key, input, 1003);
  assert.deepEqual(replay, { status: 'completed', archiveRef: 'terabox-fsid:123' });
  assert.equal((await store.reserve(key, { ...input, sha256: 'b'.repeat(64) }, 1004)).status, 'conflict');
  db.database.close();
});

test('D1 idempotency store reclaims expired upload leases without allowing different evidence', async () => {
  const db = await createD1();
  const store = new D1IdempotencyStore({ db, leaseMs: 1000, ttlMs: 10000 });
  const key = 'google-subject:key-000000000002';
  const input = { sha256: 'c'.repeat(64), objectName: 'clip.mp4' };
  assert.equal((await store.reserve(key, input, 1000)).status, 'owner');
  assert.equal((await store.reserve(key, input, 2001)).status, 'owner');
  assert.equal((await store.reserve(key, { ...input, objectName: 'other.mp4' }, 2002)).status, 'conflict');
  db.database.close();
});

test('D1 audit log stores event metadata without archive content or raw URLs', async () => {
  const db = await createD1();
  const audit = new D1AuditLog({ db, id: () => 'audit-event-1' });
  await audit.write({
    event: 'evidence.archived',
    requestId: 'request-1',
    tenantSubject: 'google-subject-123',
    tenantPath: 'evidence/customer@gmail.com/',
    objectName: 'clip.mp4',
    sha256: 'd'.repeat(64),
    at: '2026-12-21T08:00:00.000Z',
    archiveUrl: 'https://private.terabox.com/raw',
  });
  const row = await db.prepare('SELECT * FROM audit_events WHERE event_id = ?').bind('audit-event-1').first();
  assert.equal(row.event_type, 'evidence.archived');
  assert.equal(row.tenant_subject, 'google-subject-123');
  assert.equal(row.object_name, 'clip.mp4');
  assert.equal(JSON.stringify(row).includes('customer@gmail.com'), false);
  assert.equal(JSON.stringify(row).includes('terabox.com'), false);
  db.database.close();
});


test('a stale D1 upload lease owner cannot complete or release a reclaimed reservation', async () => {
  const db = await createD1();
  const store = new D1IdempotencyStore({ db, leaseMs: 1000, ttlMs: 10000 });
  const key = 'google-subject:lease-fencing-000001';
  const input = { sha256: 'e'.repeat(64), objectName: 'clip.mp4' };
  const first = await store.reserve(key, input, 1000);
  const second = await store.reserve(key, input, 2001);
  assert.equal(first.status, 'owner');
  assert.equal(second.status, 'owner');
  assert.notEqual(first.ownerToken, second.ownerToken);
  await assert.rejects(store.complete(key, 'stale-ref', 2002, first.ownerToken), /reservation was lost/);
  await store.release(key, first.ownerToken);
  assert.equal((await store.reserve(key, input, 2003)).status, 'pending');
  await store.complete(key, 'fresh-ref', 2004, second.ownerToken);
  assert.deepEqual(await store.reserve(key, input, 2005), {
    status: 'completed', archiveRef: 'fresh-ref',
  });
  db.database.close();
});


test('D1 idempotency heartbeat extends the lease only for the current owner', async () => {
  const db = await createD1();
  const store = new D1IdempotencyStore({ db, leaseMs: 1000, ttlMs: 10000 });
  const key = 'google-subject:lease-heartbeat-0001';
  const input = { sha256: 'f'.repeat(64), objectName: 'clip.mp4' };
  const reservation = await store.reserve(key, input, 1000);
  await store.renew(key, reservation.ownerToken, 1900);
  assert.equal((await store.reserve(key, input, 2001)).status, 'pending');
  await assert.rejects(store.renew(key, 'not-the-owner-token', 2002), /reservation was lost/);
  assert.equal((await store.reserve(key, input, 2901)).status, 'owner');
  db.database.close();
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..');

process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { seedAccount, seedWorkspace } = require('./helpers/factory');
const { buildApp } = require('../src/server');
const { createSession } = require('../src/middleware/auth');

const now = new Date().toISOString();

async function request(app, session, url, payload, deviceId = 'device-a') {
  return app.inject({
    method: 'POST',
    url,
    headers: {
      authorization: `Bearer ${session}`,
      'content-type': 'application/json',
      'x-device-id': deviceId,
      'x-workspace-id': 'workspace-1',
    },
    payload,
  });
}

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
  await seedAccount('account-1');
  await seedWorkspace('workspace-1', 'account-1');
});

test.after(async () => {
  await close();
});

test('note-access cache keys distinguish comma-bearing ids from separate ids', () => {
  const { getNoteAccessCacheKey } = require('../src/routes/yjs-sync');
  const one = getNoteAccessCacheKey('u', 'w', ['a,b'], false);
  const two = getNoteAccessCacheKey('u', 'w', ['a', 'b'], false);
  assert.notEqual(one, two);
  assert.equal(
    getNoteAccessCacheKey('u', 'w', ['b', 'a'], false),
    getNoteAccessCacheKey('u', 'w', ['a', 'b'], false),
    'order must not affect the key'
  );
});

test('push accepts updates, then reports an identical retry as duplicate', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const payload = {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'note-1', updates: [{ key: 'note-1~~device-a~~10~~1.yjs.json', data: Buffer.from('one').toString('base64'), deviceId: 'device-a', sequence: 1, ts: 10 }] }],
  };

  const first = await request(app, session, '/yjs/push-batch', payload);
  const second = await request(app, session, '/yjs/push-batch', payload);

  assert.equal(first.statusCode, 201);
  assert.deepEqual(first.json(), { accepted: 1, duplicate: 0, sizeBytes: 3, checkpoint: { ts: 10, sequence: 1, deviceId: 'device-a' } });
  assert.equal(second.statusCode, 201);
  assert.deepEqual(second.json(), { accepted: 0, duplicate: 1, sizeBytes: 0, checkpoint: { ts: 10, sequence: 1, deviceId: 'device-a' } });
  assert.equal((await query('SELECT storage_used_bytes AS bytes FROM subscriptions WHERE account_id = $1', ['account-1'])).rows[0].bytes, 3);
});

test('REST pushed envelopes are stored as opaque encrypted journal rows', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const response = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'opaque-note', updates: [{
      key: 'opaque-note~~device-a~~20~~1.yjs.json',
      data: Buffer.from('opaque-envelope').toString('base64'),
      deviceId: 'device-a', sequence: 1, ts: 20,
    }] }],
  });

  assert.equal(response.statusCode, 201);
  const row = (await query(`
    SELECT update_encrypted FROM yjs_doc_updates
    WHERE workspace_id = $1 AND note_id = $2 AND device_id = $3 AND clock = $4
  `, ['workspace-1', 'opaque-note', 'device-a', 1])).rows[0];
  assert.equal(row.update_encrypted, 1);
});

test('duplicate-only retries are not rejected by quota or an untrusted workspace header', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const payload = {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'note-1', updates: [{ key: 'note-1~~device-a~~10~~1.yjs.json', data: Buffer.from('one').toString('base64'), deviceId: 'device-a', sequence: 1, ts: 10 }] }],
  };
  await query('UPDATE subscriptions SET storage_quota_bytes = 3, storage_used_bytes = 3 WHERE account_id = $1', ['account-1']);
  const response = await app.inject({
    method: 'POST',
    url: '/yjs/push-batch',
    headers: {
      authorization: `Bearer ${session}`,
      'content-type': 'application/json',
      'x-device-id': 'device-a',
      'x-workspace-id': 'outsider-workspace',
    },
    payload,
  });
  await query('UPDATE subscriptions SET storage_quota_bytes = 1000000 WHERE account_id = $1', ['account-1']);

  assert.equal(response.statusCode, 201);
  assert.deepEqual(response.json(), { accepted: 0, duplicate: 1, sizeBytes: 0, checkpoint: { ts: 10, sequence: 1, deviceId: 'device-a' } });
});

test('team and enterprise pushes charge workspace storage, including duplicate-only retries charging neither counter', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });

  for (const plan of ['team', 'enterprise']) {
    await query('UPDATE subscriptions SET plan = $1, storage_used_bytes = 0 WHERE account_id = $2', [plan, 'account-1']);
    await query('UPDATE workspaces SET storage_used_bytes = 0 WHERE id = $1', ['workspace-1']);
    const payload = {
      workspaceId: 'workspace-1',
      notes: [{ noteId: `workspace-quota-${plan}`, updates: [{ key: `workspace-quota-${plan}~~device-a~~30~~1.yjs.json`, data: 'eA==', deviceId: 'device-a', sequence: 1, ts: 30 }] }],
    };

    const first = await request(app, session, '/yjs/push-batch', payload);
    const retry = await request(app, session, '/yjs/push-batch', payload);

    assert.equal(first.statusCode, 201);
    assert.equal(retry.statusCode, 201);
    assert.equal((await query('SELECT storage_used_bytes AS bytes FROM workspaces WHERE id = $1', ['workspace-1'])).rows[0].bytes, 1);
    assert.equal((await query('SELECT storage_used_bytes AS bytes FROM subscriptions WHERE account_id = $1', ['account-1'])).rows[0].bytes, 0);
  }

  await query('UPDATE subscriptions SET plan = $1, storage_used_bytes = 3 WHERE account_id = $2', ['pro', 'account-1']);
  await query('UPDATE workspaces SET storage_used_bytes = 0 WHERE id = $1', ['workspace-1']);
});

test('rolls back prepared notes and quota when persistence fails mid-transaction', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  await query('UPDATE subscriptions SET plan = $1, storage_used_bytes = 3 WHERE account_id = $2', ['team', 'account-1']);
  await query('UPDATE workspaces SET storage_used_bytes = 7 WHERE id = $1', ['workspace-1']);
  await query(`CREATE OR REPLACE FUNCTION force_yjs_transaction_failure() RETURNS trigger AS $$
    BEGIN
      IF NEW.note_id = 'transaction-failure-note-b' THEN
        RAISE EXCEPTION 'forced yjs transaction failure';
      END IF;
      RETURN NEW;
    END; $$ LANGUAGE plpgsql`);
  await query(`CREATE TRIGGER force_yjs_transaction_failure
    BEFORE INSERT ON yjs_doc_updates
    FOR EACH ROW EXECUTE FUNCTION force_yjs_transaction_failure()`);

  const response = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [
      { noteId: 'transaction-failure-note-a', updates: [{ key: 'transaction-failure-note-a~~device-a~~40~~1.yjs.json', data: 'YWJj', deviceId: 'device-a', sequence: 1, ts: 40 }] },
      { noteId: 'transaction-failure-note-b', updates: [{ key: 'transaction-failure-note-b~~device-a~~41~~2.yjs.json', data: 'ZGVm', deviceId: 'device-a', sequence: 2, ts: 41 }] },
    ],
  });

  await query('DROP TRIGGER IF EXISTS force_yjs_transaction_failure ON yjs_doc_updates');
  await query('DROP FUNCTION IF EXISTS force_yjs_transaction_failure()');
  assert.equal(response.statusCode, 500);
  assert.equal((await query('SELECT COUNT(*)::int AS count FROM yjs_doc_updates WHERE workspace_id = $1 AND note_id LIKE $2', ['workspace-1', 'transaction-failure-note-%'])).rows[0].count, 0);
  assert.equal((await query('SELECT storage_used_bytes AS bytes FROM workspaces WHERE id = $1', ['workspace-1'])).rows[0].bytes, 7);
  assert.equal((await query('SELECT storage_used_bytes AS bytes FROM subscriptions WHERE account_id = $1', ['account-1'])).rows[0].bytes, 3);
  await query('UPDATE subscriptions SET plan = $1 WHERE account_id = $2', ['pro', 'account-1']);
  await query('UPDATE workspaces SET storage_used_bytes = 0 WHERE id = $1', ['workspace-1']);
});

test('rejects a device identity that does not match the request header', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const response = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'note-2', updates: [{ key: 'note-2~~device-b~~10~~1.yjs.json', data: 'eA==', deviceId: 'device-b', sequence: 1, ts: 10 }] }],
  });

  assert.equal(response.statusCode, 400);
  assert.equal(response.json().error, 'device_id_mismatch');
});

test('requires membership for reads and rejects viewer writes', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await seedAccount('account-2');
  const outsiderSession = await createSession('account-2', { headers: {} });
  const outsider = await request(app, outsiderSession, '/yjs/pull-batch', { workspaceId: 'workspace-1', notes: [{ noteId: 'note-1', checkpoint: null, limit: 10 }] });
  assert.equal(outsider.statusCode, 403);
  await query('INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)', ['account-2-sub', 'account-2', 'pro', 'active', 1000000, 0, now]);
  const outsiderWrite = await request(app, outsiderSession, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'outsider-note', updates: [{ key: 'outsider-note~~device-a~~1~~1.yjs.json', data: 'eA==', deviceId: 'device-a', sequence: 1, ts: 1 }] }],
  });
  assert.equal(outsiderWrite.statusCode, 403);

  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', ['workspace-1', 'account-2', 'viewer', now]);
  const viewer = await request(app, outsiderSession, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'note-1', updates: [{ key: 'note-1~~device-a~~11~~2.yjs.json', data: 'eA==', deviceId: 'device-a', sequence: 2, ts: 11 }] }],
  });
  assert.equal(viewer.statusCode, 403);
});

test('validates every note before storing any note', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const response = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [
      { noteId: 'rollback-note-a', updates: [{ key: 'rollback-note-a~~device-a~~20~~1.yjs.json', data: 'eA==', deviceId: 'device-a', sequence: 1, ts: 20 }] },
      { noteId: 'rollback-note-b', updates: [{ key: 'rollback-note-b~~device-a~~21~~2.yjs.json', data: 'not-base64!', deviceId: 'device-a', sequence: 2, ts: 21 }] },
    ],
  });

  assert.equal(response.statusCode, 400);
  assert.equal(await require('../src/persistence/yjs').getUpdateCount('workspace-1', 'rollback-note-a'), 0);
  assert.equal((await query('SELECT storage_used_bytes AS bytes FROM subscriptions WHERE account_id = $1', ['account-1'])).rows[0].bytes, 3);
});

test('rejects malformed keys and unsafe numeric fields', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const malformedKey = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'note-invalid', updates: [{ key: 'wrong-key', data: 'eA==', deviceId: 'device-a', sequence: 1, ts: 1 }] }],
  });
  assert.equal(malformedKey.statusCode, 400);
  assert.equal(malformedKey.json().error, 'malformed_update_key');

  const unsafeNumber = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'note-invalid', updates: [{ key: `note-invalid~~device-a~~${Number.MAX_SAFE_INTEGER + 1}~~1.yjs.json`, data: 'eA==', deviceId: 'device-a', sequence: 1, ts: Number.MAX_SAFE_INTEGER + 1 }] }],
  });
  assert.equal(unsafeNumber.statusCode, 400);
});

test('pull returns bounded pages and a retry of the checkpoint is stable', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  // Recent epoch-ms: pull cursors older than 24h are treated as stale.
  const base = Date.now() - 60_000;
  const push = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'note-pages', updates: [1, 2, 3].map((sequence) => ({ key: `note-pages~~device-a~~${base + sequence}~~${sequence}.yjs.json`, data: 'eA==', deviceId: 'device-a', sequence, ts: base + sequence })) }],
  });
  assert.equal(push.statusCode, 201);

  const first = await request(app, session, '/yjs/pull-batch', { workspaceId: 'workspace-1', notes: [{ noteId: 'note-pages', checkpoint: null, limit: 2 }] });
  assert.equal(first.statusCode, 200);
  const page = first.json().notes['note-pages'];
  assert.equal(page.updates.length, 2);
  assert.equal(page.hasMore, true);
  assert.deepEqual(page.nextCheckpoint, { 'device-a': { ts: base + 2, sequence: 2 } });

  const retry = await request(app, session, '/yjs/pull-batch', { workspaceId: 'workspace-1', notes: [{ noteId: 'note-pages', checkpoint: page.nextCheckpoint, limit: 2 }] });
  assert.deepEqual(retry.json().notes['note-pages'].updates.map((update) => update.key), [`note-pages~~device-a~~${base + 3}~~3.yjs.json`]);
});

test('pull filters each device independently when timestamps are interleaved', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: { 'x-device-id': 'device-a' } });
  // Recent epoch-ms, device-a ahead of device-b (interleaved order).
  const tsA = Date.now() - 60_000;
  const tsB = tsA - 1_000;
  const payload = {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'interleaved', updates: [
      { key: `interleaved~~device-a~~${tsA}~~1.yjs.json`, data: 'YQ==', deviceId: 'device-a', sequence: 1, ts: tsA },
      { key: `interleaved~~device-b~~${tsB}~~1.yjs.json`, data: 'Yg==', deviceId: 'device-b', sequence: 1, ts: tsB },
    ] }],
  };
  assert.equal((await request(app, session, '/yjs/push-batch', payload, 'device-a')).statusCode, 400);
  const deviceBSession = await createSession('account-1', { headers: { 'x-device-id': 'device-b' } });
  assert.equal((await request(app, deviceBSession, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'interleaved', updates: [payload.notes[0].updates[1]] }],
  }, 'device-b')).statusCode, 201);
  const first = await request(app, session, '/yjs/pull-batch', {
    workspaceId: 'workspace-1', notes: [{ noteId: 'interleaved', checkpoint: {
      'device-a': { ts: tsA, sequence: 1 },
    }, limit: 10 }],
  }, 'device-a');
  assert.deepEqual(first.json().notes.interleaved.updates.map((update) => update.key), [`interleaved~~device-b~~${tsB}~~1.yjs.json`]);
});

test('reserves quota atomically when concurrent pushes race for the last byte', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const proQuota = 50 * 1024 ** 3;
  await query('UPDATE subscriptions SET plan = $1, storage_quota_bytes = $2, storage_used_bytes = $3 WHERE account_id = $4', ['pro', proQuota, proQuota - 1, 'account-1']);
  const session = await createSession('account-1', { headers: { 'x-device-id': 'device-a' } });
  const makePayload = (noteId) => ({ workspaceId: 'workspace-1', notes: [{ noteId, updates: [{ key: `${noteId}~~device-a~~${noteId === 'quota-a' ? 60 : 61}~~1.yjs.json`, data: 'eA==', deviceId: 'device-a', sequence: 1, ts: noteId === 'quota-a' ? 60 : 61 }] }] });
  const responses = await Promise.all([
    request(app, session, '/yjs/push-batch', makePayload('quota-a')),
    request(app, session, '/yjs/push-batch', makePayload('quota-b')),
  ]);
  assert.deepEqual(responses.map((response) => response.statusCode).sort(), [201, 507]);
  assert.equal((await query('SELECT storage_used_bytes AS bytes FROM subscriptions WHERE account_id = $1', ['account-1'])).rows[0].bytes, proQuota);
  assert.equal((await query('SELECT COUNT(*)::int AS count FROM yjs_doc_updates WHERE note_id LIKE $1', ['quota-%'])).rows[0].count, 1);
  await query('UPDATE subscriptions SET storage_quota_bytes = 1000000, storage_used_bytes = 0 WHERE account_id = $1', ['account-1']);
});

test('binds a device header to its session and allows unlimited devices', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await query('UPDATE subscriptions SET plan = $1, storage_quota_bytes = 1000000 WHERE account_id = $2', ['starter', 'account-1']);
  const boundSession = await createSession('account-1', { headers: { 'x-device-id': 'bound-device' } });
  const mismatch = await request(app, boundSession, '/yjs/push-batch', {
    workspaceId: 'workspace-1', notes: [{ noteId: 'device-mismatch', updates: [{ key: 'device-mismatch~~other-device~~70~~1.yjs.json', data: 'eA==', deviceId: 'other-device', sequence: 1, ts: 70 }] }],
  }, 'other-device');
  assert.equal(mismatch.statusCode, 403);
  await query('DELETE FROM devices WHERE account_id = $1', ['account-1']);
  for (let i = 0; i < 5; i++) await query('INSERT INTO devices (id, account_id, device_id, label, last_seen, created_at) VALUES ($1, $2, $3, $4, $5, $6)', [`device-limit-${i}`, 'account-1', `existing-${i}`, 'test', now, now]);
  const limitedSession = await createSession('account-1', { headers: { 'x-device-id': 'new-device' } });
  const limited = await request(app, limitedSession, '/yjs/push-batch', {
    workspaceId: 'workspace-1', notes: [{ noteId: 'device-limit', updates: [{ key: 'device-limit~~new-device~~71~~1.yjs.json', data: 'eA==', deviceId: 'new-device', sequence: 1, ts: 71 }] }],
  }, 'new-device');
  assert.equal(limited.statusCode, 201);
  await query('DELETE FROM devices WHERE account_id = $1', ['account-1']);
  await query('UPDATE subscriptions SET plan = $1, storage_used_bytes = 0 WHERE account_id = $2', ['pro', 'account-1']);
});

test('sparse sequence gaps are stored exactly, not collapsed by max clock', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const base = Date.now();
  // device-a pushes sparse clocks 1, 50, 1000 — gaps must not be treated as duplicates
  const sparse = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'sparse-clock-note', updates: [
      { key: `sparse-clock-note~~device-a~~${base}~~1.yjs.json`, data: 'YQ==', deviceId: 'device-a', sequence: 1, ts: base },
      { key: `sparse-clock-note~~device-a~~${base + 1}~~50.yjs.json`, data: 'Yg==', deviceId: 'device-a', sequence: 50, ts: base + 1 },
      { key: `sparse-clock-note~~device-a~~${base + 2}~~1000.yjs.json`, data: 'Yw==', deviceId: 'device-a', sequence: 1000, ts: base + 2 },
    ] }],
  });
  assert.equal(sparse.statusCode, 201);
  assert.equal(sparse.json().accepted, 3);
  assert.equal(sparse.json().duplicate, 0);
  // pull without checkpoint must return all 3, ordered by ts/clock
  const pulled = await request(app, session, '/yjs/pull-batch', { workspaceId: 'workspace-1', notes: [{ noteId: 'sparse-clock-note', checkpoint: null, limit: 10 }] });
  assert.equal(pulled.statusCode, 200);
  const keys = pulled.json().notes['sparse-clock-note'].updates.map((u) => u.key);
  assert.deepEqual(keys, [
    `sparse-clock-note~~device-a~~${base}~~1.yjs.json`,
    `sparse-clock-note~~device-a~~${base + 1}~~50.yjs.json`,
    `sparse-clock-note~~device-a~~${base + 2}~~1000.yjs.json`,
  ]);
  // gap fill: inserting clock 2 after sparse max must not collide with max
  const gapFill = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'sparse-clock-note', updates: [{ key: `sparse-clock-note~~device-a~~${base + 3}~~2.yjs.json`, data: 'ZA==', deviceId: 'device-a', sequence: 2, ts: base + 3 }] }],
  });
  assert.equal(gapFill.statusCode, 201);
  assert.equal(gapFill.json().accepted, 1);
  const count = (await query('SELECT COUNT(*)::int c FROM yjs_doc_updates WHERE workspace_id=$1 AND note_id=$2', ['workspace-1', 'sparse-clock-note'])).rows[0].c;
  assert.equal(count, 4);
});

test('DELETE /yjs/updates removes only the requested keys, not the whole note journal', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const base = Date.now();
  const keyA = `delete-keys-note~~device-a~~${base}~~1.yjs.json`;
  const keyB = `delete-keys-note~~device-b~~${base + 1}~~1.yjs.json`;

  await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'delete-keys-note', updates: [{ key: keyA, data: 'YQ==', deviceId: 'device-a', sequence: 1, ts: base }] }],
  }, 'device-a');
  await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'delete-keys-note', updates: [{ key: keyB, data: 'Yg==', deviceId: 'device-b', sequence: 1, ts: base + 1 }] }],
  }, 'device-b');

  const del = await app.inject({
    method: 'DELETE',
    url: '/yjs/updates',
    headers: { authorization: `Bearer ${session}`, 'content-type': 'application/json', 'x-device-id': 'device-a' },
    payload: { workspaceId: 'workspace-1', noteId: 'delete-keys-note', keys: [keyA] },
  });
  assert.equal(del.statusCode, 200);
  assert.equal(del.json().deletedKeys, 1);

  const rows = (await query('SELECT device_id FROM yjs_doc_updates WHERE workspace_id=$1 AND note_id=$2 ORDER BY device_id', ['workspace-1', 'delete-keys-note'])).rows;
  assert.deepEqual(rows.map((r) => r.device_id), ['device-b']);

  const wrongNote = await app.inject({
    method: 'DELETE',
    url: '/yjs/updates',
    headers: { authorization: `Bearer ${session}`, 'content-type': 'application/json', 'x-device-id': 'device-b' },
    payload: { workspaceId: 'workspace-1', noteId: 'other-note', keys: [keyA] },
  });
  assert.equal(wrongNote.statusCode, 400);
  assert.equal(wrongNote.json().error, 'malformed_delete_key');
});

// SC-3-08: the device header is mandatory — omitting it must not authorize
// deleting another device's unsnapshotted journal rows.
test('DELETE /yjs/updates without an X-Device-Id header is refused', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const base = Date.now();
  const keyA = `no-header-note~~device-a~~${base}~~1.yjs.json`;

  await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'no-header-note', updates: [{ key: keyA, data: 'YQ==', deviceId: 'device-a', sequence: 1, ts: base }] }],
  }, 'device-a');

  const del = await app.inject({
    method: 'DELETE',
    url: '/yjs/updates',
    headers: { authorization: `Bearer ${session}`, 'content-type': 'application/json' },
    payload: { workspaceId: 'workspace-1', noteId: 'no-header-note', keys: [keyA] },
  });
  assert.equal(del.statusCode, 400);
  assert.equal(del.json().error, 'device_id_required');

  const rows = (await query('SELECT device_id FROM yjs_doc_updates WHERE workspace_id=$1 AND note_id=$2', ['workspace-1', 'no-header-note'])).rows;
  assert.equal(rows.length, 1, 'nothing was deleted');
});

// Regression: requireWorkspaceWriter returned the truthy reply object on the
// role branch, so `if (!await ...) return;` fell through on a 403 and the
// handler deleted journal rows anyway — a viewer caused silent data loss while
// seeing a 403.
test('DELETE /yjs/updates is refused for a viewer and deletes nothing', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await seedAccount('viewer-1');
  const viewer = await createSession('viewer-1', { headers: { 'x-device-id': 'device-v' } });
  const base = Date.now();
  const keyV = `viewer-delete-note~~device-a~~${base}~~1.yjs.json`;

  await request(app, await createSession('account-1', { headers: {} }), '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'viewer-delete-note', updates: [{ key: keyV, data: 'YQ==', deviceId: 'device-a', sequence: 1, ts: base }] }],
  }, 'device-a');
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', ['workspace-1', 'viewer-1', 'viewer', now]);

  const del = await app.inject({
    method: 'DELETE',
    url: '/yjs/updates',
    // device-a is the header the key's device matches: a viewer who knows the
    // key format clears the device_id_mismatch check at yjs-sync.js:356, so the
    // membership/role gate is the only thing standing between them and a delete.
    headers: { authorization: `Bearer ${viewer}`, 'content-type': 'application/json', 'x-device-id': 'device-a' },
    payload: { workspaceId: 'workspace-1', noteId: 'viewer-delete-note', keys: [keyV] },
  });
  assert.equal(del.statusCode, 403);
  assert.equal(del.json().error, 'workspace_write_forbidden');

  const rows = (await query('SELECT device_id FROM yjs_doc_updates WHERE workspace_id=$1 AND note_id=$2', ['workspace-1', 'viewer-delete-note'])).rows;
  assert.deepEqual(rows.map((r) => r.device_id), ['device-a']);
});

// Same truthy-reply trap on the membership branch: a non-member must not reach
// the note-ids query.
// Every mutating route in the group must answer with the same 403 body shape:
// /push-batch via requireNoteAccess(write:true), DELETE /updates via
// requireWorkspaceWriter.
test('push-batch accepts an editor and refuses viewers and non-members by error shape', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const base = Date.now();
  const pushFor = (noteId) => ({
    workspaceId: 'workspace-1',
    notes: [{ noteId, updates: [{ key: `${noteId}~~device-a~~${base}~~1.yjs.json`, data: 'YQ==', deviceId: 'device-a', sequence: 1, ts: base }] }],
  });

  await seedAccount('editor-2');
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', ['workspace-1', 'editor-2', 'editor', now]);
  await query('INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)', ['editor-2-sub', 'editor-2', 'pro', 'active', 1000000, 0, now]);
  const editor = await request(app, await createSession('editor-2', { headers: {} }), '/yjs/push-batch', pushFor('editor-role-note'));
  assert.equal(editor.statusCode, 201);
  assert.equal((await query('SELECT COUNT(*)::int AS count FROM yjs_doc_updates WHERE workspace_id=$1 AND note_id=$2', ['workspace-1', 'editor-role-note'])).rows[0].count, 1);

  await seedAccount('viewer-2');
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', ['workspace-1', 'viewer-2', 'viewer', now]);
  const viewer = await request(app, await createSession('viewer-2', { headers: {} }), '/yjs/push-batch', pushFor('viewer-role-note'));
  assert.equal(viewer.statusCode, 403);
  assert.equal(viewer.json().error, 'workspace_write_forbidden');
  assert.equal((await query('SELECT COUNT(*)::int AS count FROM yjs_doc_updates WHERE workspace_id=$1 AND note_id=$2', ['workspace-1', 'viewer-role-note'])).rows[0].count, 0);

  await seedAccount('outsider-2');
  const outsider = await request(app, await createSession('outsider-2', { headers: {} }), '/yjs/push-batch', pushFor('outsider-role-note'));
  assert.equal(outsider.statusCode, 403);
  assert.equal(outsider.json().error, 'not_workspace_member');
  assert.equal((await query('SELECT COUNT(*)::int AS count FROM yjs_doc_updates WHERE workspace_id=$1 AND note_id=$2', ['workspace-1', 'outsider-role-note'])).rows[0].count, 0);
});

test('GET /yjs/note-ids is refused for a non-member and returns nothing', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await seedAccount('outsider-1');
  const outsider = await createSession('outsider-1', { headers: {} });

  const res = await app.inject({
    method: 'GET',
    url: '/yjs/note-ids?workspaceId=workspace-1',
    headers: { authorization: `Bearer ${outsider}` },
  });
  assert.equal(res.statusCode, 403);
  assert.equal(res.json().error, 'not_workspace_member');
  assert.equal(res.json().noteIds, undefined);
});

// Chunked-document slots (Beaver-Notes item 7): `<noteId>_c<N>` and
// `<noteId>_manifest` are access-shadows of their base note. Invitations,
// workspace binding and write roles resolve against the base id, and a slot
// can never bind a workspace its base does not live in.

function slotUpdate(noteId, ts, sequence = 1) {
  return { key: `${noteId}~~device-a~~${ts}~~${sequence}.yjs.json`, data: 'eA==', deviceId: 'device-a', sequence, ts };
}

test('chunk slots inherit the base note invitation for push and pull', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const models = require('../src/models');
  await seedAccount('slot-invitee');
  await models.NoteInvitation.create({
    noteId: 'slot-note', userId: 'slot-invitee', invitedBy: 'account-1', role: 'editor', createdAt: new Date(),
  });

  const owner = await createSession('account-1', { headers: {} });
  const bind = await request(app, owner, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'slot-note', updates: [slotUpdate('slot-note', 10)] }],
  });
  assert.equal(bind.statusCode, 201);

  // Invited editor (not a workspace member) pushes the base note and its
  // chunk + manifest slots in one batch. The base update carries a fresh
  // device sequence: (device, clock) uniqueness would otherwise report it as
  // a duplicate of the owner's row.
  const editor = await createSession('slot-invitee', { headers: {} });
  const push = await request(app, editor, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [
      { noteId: 'slot-note', updates: [slotUpdate('slot-note', 11, 2)] },
      { noteId: 'slot-note_c0', updates: [slotUpdate('slot-note_c0', 12)] },
      { noteId: 'slot-note_manifest', updates: [slotUpdate('slot-note_manifest', 13)] },
    ],
  });
  assert.equal(push.statusCode, 201);
  assert.deepEqual(push.json(), {
    accepted: 3,
    duplicate: 0,
    sizeBytes: 3,
    checkpoint: { ts: 13, sequence: 1, deviceId: 'device-a' },
    checkpoints: {
      'slot-note': { ts: 11, sequence: 2, deviceId: 'device-a' },
      'slot-note_c0': { ts: 12, sequence: 1, deviceId: 'device-a' },
      'slot-note_manifest': { ts: 13, sequence: 1, deviceId: 'device-a' },
    },
  });

  const pull = await request(app, editor, '/yjs/pull-batch', {
    workspaceId: 'workspace-1',
    notes: [
      { noteId: 'slot-note_c0', checkpoint: null, limit: 10 },
      { noteId: 'slot-note_manifest', checkpoint: null, limit: 10 },
    ],
  });
  assert.equal(pull.statusCode, 200);
  assert.equal(pull.json().notes['slot-note_c0'].updates.length, 1);
  assert.equal(pull.json().notes['slot-note_manifest'].updates.length, 1);
});

test('prefixed c_ chunk slots inherit the base note invitation', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const models = require('../src/models');
  await seedAccount('prefixed-invitee');
  await models.NoteInvitation.create({
    noteId: 'prefixed-note', userId: 'prefixed-invitee', invitedBy: 'account-1', role: 'editor', createdAt: new Date(),
  });
  const owner = await createSession('account-1', { headers: {} });
  const bind = await request(app, owner, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'prefixed-note', updates: [slotUpdate('prefixed-note', 40)] }],
  });
  assert.equal(bind.statusCode, 201);

  const editor = await createSession('prefixed-invitee', { headers: {} });
  const push = await request(app, editor, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [
      { noteId: 'c_prefixed-note_c0', updates: [slotUpdate('c_prefixed-note_c0', 41)] },
      { noteId: 'c_prefixed-note_manifest', updates: [slotUpdate('c_prefixed-note_manifest', 42)] },
    ],
  });
  assert.equal(push.statusCode, 201);
  assert.equal(push.json().accepted, 2);

  const pull = await request(app, editor, '/yjs/pull-batch', {
    workspaceId: 'workspace-1',
    notes: [
      { noteId: 'c_prefixed-note_c0', checkpoint: null, limit: 10 },
      { noteId: 'c_prefixed-note_manifest', checkpoint: null, limit: 10 },
    ],
  });
  assert.equal(pull.statusCode, 200);
  assert.equal(pull.json().notes['c_prefixed-note_c0'].updates.length, 1);
  assert.equal(pull.json().notes['c_prefixed-note_manifest'].updates.length, 1);
});

test('chunk slots are refused for a user not invited to the base note', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await seedAccount('slot-outsider');
  const outsider = await createSession('slot-outsider', { headers: {} });

  const res = await request(app, outsider, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'slot-note_c0', updates: [slotUpdate('slot-note_c0', 20)] }],
  });

  assert.equal(res.statusCode, 403);
  assert.equal(res.json().error, 'not_workspace_member');
});

test('a chunk slot for a note bound to another workspace is dropped, not stored', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  // Minimal second workspace for account-1 (the factory would insert a
  // duplicate `account-1-sub` subscription row).
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1, $2, $3, $4)', ['workspace-2', 'name', 'account-1', now]);
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', ['workspace-2', 'account-1', 'owner', now]);
  await query("INSERT INTO sync_workspace_state (workspace_id, status, generation, updated_at) VALUES ($1,'initialized',1,$2)", ['workspace-2', now]);
  const owner = await createSession('account-1', { headers: {} });

  // slot-note already lives in workspace-1 (bound by the earlier test).
  const res = await request(app, owner, '/yjs/push-batch', {
    workspaceId: 'workspace-2',
    notes: [{ noteId: 'slot-note_c0', updates: [slotUpdate('slot-note_c0', 30)] }],
  });

  assert.equal(res.statusCode, 201);
  assert.equal(res.json().accepted, 0);
  // The client is told which note was refused and where it really lives, so it
  // can record the binding and stop re-sealing/re-pushing it every tick.
  assert.deepEqual(res.json().dropped, [
    { noteId: 'slot-note_c0', reason: 'workspace_bound_elsewhere', workspaceId: 'workspace-1' },
  ]);
  const { rows } = await query("SELECT COUNT(*)::int AS count FROM yjs_doc_updates WHERE note_id = 'slot-note_c0' AND workspace_id = 'workspace-2'");
  assert.equal(rows[0].count, 0);
});



test('a snapshot-only note cannot be rebound by a push from another workspace', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const foreignWorkspaceId = 'snapshot-binding-workspace';
  const noteId = 'snapshot-only-bound-note';
  const inconsistentNoteId = 'multi-workspace-bound-note';
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1, $2, $3, $4)', [foreignWorkspaceId, 'name', 'account-1', now]);
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', [foreignWorkspaceId, 'account-1', 'owner', now]);
  await query("INSERT INTO sync_workspace_state (workspace_id, status, generation, updated_at) VALUES ($1,'initialized',1,$2)", [foreignWorkspaceId, now]);
  await query(`INSERT INTO sync_document_state
    (workspace_id, note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, updated_at)
    VALUES ($1, $2, 1, 'snapshot-key', 10, 1, $3)`, ['workspace-1', noteId, now]);
  // Treat inconsistent legacy state as ambiguous: do not accept a write into
  // either workspace when both persistence tables claim the same note.
  await query(`INSERT INTO sync_document_state
    (workspace_id, note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, updated_at)
    VALUES ($1, $2, 1, 'snapshot-key', 10, 1, $3)`, ['workspace-1', inconsistentNoteId, now]);
  await query(`INSERT INTO sync_document_state
    (workspace_id, note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, updated_at)
    VALUES ($1, $2, 1, 'snapshot-key', 10, 1, $3)`, [foreignWorkspaceId, inconsistentNoteId, now]);

  const owner = await createSession('account-1', { headers: {} });
  const response = await request(app, owner, '/yjs/push-batch', {
    workspaceId: foreignWorkspaceId,
    notes: [{ noteId, updates: [slotUpdate(noteId, 20)] }],
  });

  assert.equal(response.statusCode, 201);
  assert.equal(response.json().accepted, 0);
  assert.equal((await query('SELECT COUNT(*)::int AS count FROM yjs_doc_updates WHERE workspace_id = $1 AND note_id = $2', [foreignWorkspaceId, noteId])).rows[0].count, 0);
  assert.equal((await query('SELECT COUNT(*)::int AS count FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2', ['workspace-1', noteId])).rows[0].count, 1);

  const ambiguous = await request(app, owner, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: inconsistentNoteId, updates: [slotUpdate(inconsistentNoteId, 21)] }],
  });
  assert.equal(ambiguous.statusCode, 201);
  assert.equal(ambiguous.json().accepted, 0, 'conflicting ownership must not be resolved by arbitrary row order');
  assert.equal((await query('SELECT COUNT(*)::int AS count FROM yjs_doc_updates WHERE note_id = $1', [inconsistentNoteId])).rows[0].count, 0);
});



test('concurrent first pushes cannot bind the same note to different workspaces', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const foreignWorkspaceId = 'binding-race-workspace';
  const noteId = 'binding-race-note';
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1, $2, $3, $4)',
    [foreignWorkspaceId, 'name', 'account-1', now]
  );
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
    [foreignWorkspaceId, 'account-1', 'owner', now]
  );
  await query(
    "INSERT INTO sync_workspace_state (workspace_id, status, generation, updated_at) VALUES ($1,'initialized',1,$2)",
    [foreignWorkspaceId, now]
  );
  await query(`CREATE OR REPLACE FUNCTION delay_binding_race_insert() RETURNS trigger AS $$
    BEGIN
      IF NEW.note_id = 'binding-race-note' THEN
        PERFORM pg_sleep(0.3);
      END IF;
      RETURN NEW;
    END; $$ LANGUAGE plpgsql`);
  await query(`CREATE TRIGGER delay_binding_race_insert
    BEFORE INSERT ON yjs_doc_updates
    FOR EACH ROW EXECUTE FUNCTION delay_binding_race_insert()`);

  try {
    const session = await createSession('account-1', { headers: {} });
    const push = (workspaceId, ts) => request(app, session, '/yjs/push-batch', {
      workspaceId,
      notes: [{ noteId, updates: [slotUpdate(noteId, ts)] }],
    });
    const responses = await Promise.all([
      push('workspace-1', 100),
      push(foreignWorkspaceId, 101),
    ]);
    assert.deepEqual(responses.map((response) => response.statusCode), [201, 201]);
    assert.equal(responses.reduce((sum, response) => sum + response.json().accepted, 0), 1);
  } finally {
    await query('DROP TRIGGER IF EXISTS delay_binding_race_insert ON yjs_doc_updates');
    await query('DROP FUNCTION IF EXISTS delay_binding_race_insert()');
  }

  const bindings = await query(
    'SELECT DISTINCT workspace_id FROM yjs_doc_updates WHERE note_id = $1',
    [noteId]
  );
  assert.equal(bindings.rows.length, 1, 'only one workspace may win the first-write binding');

});

// A cursor older than the advisory window must still be served: withholding the
// page made a device that slept past it receive nothing at all until it cleared
// its own state. The flag tells the client to replace the cursor, not to panic.
test('an expired pull cursor is advisory: the page is still served and flagged stale', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const noteId = 'stale-cursor-note';
  // Cursor age is measured against the checkpoint's own `ts`, which is epoch ms
  // like the journal rows, so the row has to carry a current timestamp too.
  const pushedAt = Date.now() - 1000;

  const push = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId, updates: [slotUpdate(noteId, pushedAt)] }],
  });
  assert.equal(push.statusCode, 201, push.body);

  // A recent cursor that does not cover the row: normal page, no stale flag.
  const fresh = await request(app, session, '/yjs/pull-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId, checkpoint: { 'device-a': { ts: pushedAt - 1000, sequence: 0 } }, limit: 10 }],
  });
  assert.equal(fresh.statusCode, 200, fresh.body);
  assert.equal(fresh.json().notes[noteId].updates.length, 1);
  assert.notEqual(fresh.json().notes[noteId].stale, true);

  // A cursor older than the advisory window (30 days): still served, flagged.
  const ancient = Date.now() - 31 * 24 * 60 * 60 * 1000;
  const expired = await request(app, session, '/yjs/pull-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId, checkpoint: { 'device-a': { ts: ancient, sequence: 0 } }, limit: 10 }],
  });
  assert.equal(expired.statusCode, 200, expired.body);
  const page = expired.json().notes[noteId];
  assert.equal(page.stale, true, 'an expired cursor must be reported');
  assert.equal(page.updates.length, 1, 'an expired cursor must still receive the journal');
});

// Note ids are nanoids, whose alphabet includes `_`, so an id ending in `_c5` /
// `_manifest` may be a real note. Binding is literal-first: an id that already
// has rows is a note, and only an id without rows is a chunk slot of its base
// (`persistence/note-binding.js`). Without that, a real note `x_c5` inherited
// note `x`'s workspace and invitations — the wrong note's access.
test('a note whose id ends in a chunk-slot suffix binds literally once it has rows', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1, $2, $3, $4)', ['workspace-4', 'name', 'account-1', now]);
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', ['workspace-4', 'account-1', 'owner', now]);
  await query("INSERT INTO sync_workspace_state (workspace_id, status, generation, updated_at) VALUES ($1,'initialized',1,$2)", ['workspace-4', now]);
  const owner = await createSession('account-1', { headers: {} });
  const push = (noteId, workspaceId, ts) => request(app, owner, '/yjs/push-batch', {
    workspaceId,
    notes: [{ noteId, updates: [slotUpdate(noteId, ts)] }],
  });

  // A real note id that looks like a slot, first push into this workspace.
  const literal = 'nanonote_c5';
  const first = await push(literal, 'workspace-1', 60);
  assert.equal(first.statusCode, 201, first.body);
  assert.equal(first.json().accepted, 1);
  assert.equal(
    (await query('SELECT COUNT(*)::int AS count FROM yjs_doc_updates WHERE note_id = $1 AND workspace_id = $2', [literal, 'workspace-1'])).rows[0].count,
    1,
    'rows are stored under the literal id'
  );

  // Now that it has rows it is its own note: a push into another workspace is
  // refused for *that* binding, and the refusal names where it really lives.
  const elsewhere = await push(literal, 'workspace-4', 61);
  assert.equal(elsewhere.statusCode, 201, elsewhere.body);
  assert.equal(elsewhere.json().accepted, 0);
  assert.deepEqual(elsewhere.json().dropped, [
    { noteId: literal, reason: 'workspace_bound_elsewhere', workspaceId: 'workspace-1' },
  ]);

  // A *different* id with no rows of its own is still read as a slot of its
  // base, which is what keeps a big note's chunk slots in the base's workspace.
  // Documented residual: a note whose id ends in `_c5`/`_manifest` cannot be
  // created while such rows exist under the same prefix (see the audit report).
  const slot = 'nanonote_manifest';
  const asSlot = await push(slot, 'workspace-4', 62);
  assert.equal(asSlot.statusCode, 201, asSlot.body);
  assert.equal(asSlot.json().accepted, 0);
  assert.deepEqual(asSlot.json().dropped, [
    { noteId: slot, reason: 'workspace_bound_elsewhere', workspaceId: 'workspace-1' },
  ]);
});

// Database row documents travel the same note-id paths as notes (durable push,
// pull, ws-ticket, relay room). They are ids like `db-rows-<nanoid>`: 18+ chars,
// `[A-Za-z0-9_-]` only, no `:`. They belong to the workspace that owns the
// database, so workspace role governs them exactly like a note.
const ROW_DOC = 'db-rows-ModI4fP9YS';

test('database row docs sync under workspace role: editor allowed, viewer and outsider denied', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const base = Date.now() - 60_000;
  const pushFor = (noteId) => ({
    workspaceId: 'workspace-1',
    notes: [{ noteId, updates: [slotUpdate(noteId, base)] }],
  });

  await seedAccount('row-editor');
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', ['workspace-1', 'row-editor', 'editor', now]);
  await query('INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)', ['row-editor-sub', 'row-editor', 'pro', 'active', 1000000, 0, now]);
  const editor = await createSession('row-editor', { headers: {} });
  const pushed = await request(app, editor, '/yjs/push-batch', pushFor(ROW_DOC));
  assert.equal(pushed.statusCode, 201, pushed.body);
  assert.equal(pushed.json().accepted, 1, 'a row doc id must not be rejected as malformed');

  const pulled = await request(app, editor, '/yjs/pull-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: ROW_DOC, checkpoint: null, limit: 10 }],
  });
  assert.equal(pulled.statusCode, 200);
  assert.equal(pulled.json().notes[ROW_DOC].updates.length, 1);

  const ticket = await app.inject({
    method: 'POST',
    url: '/auth/ws-ticket',
    headers: { authorization: `Bearer ${editor}`, 'content-type': 'application/json' },
    payload: { workspaceId: 'workspace-1', noteId: ROW_DOC },
  });
  assert.equal(ticket.statusCode, 200, ticket.body);

  await seedAccount('row-viewer');
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', ['workspace-1', 'row-viewer', 'viewer', now]);
  const viewer = await createSession('row-viewer', { headers: {} });
  const viewerPush = await request(app, viewer, '/yjs/push-batch', pushFor(`${ROW_DOC}-viewer`));
  assert.equal(viewerPush.statusCode, 403);
  assert.equal(viewerPush.json().error, 'workspace_write_forbidden');

  await seedAccount('row-outsider');
  const outsider = await createSession('row-outsider', { headers: {} });
  const outsiderPush = await request(app, outsider, '/yjs/push-batch', pushFor(`${ROW_DOC}-outsider`));
  assert.equal(outsiderPush.statusCode, 403);
  assert.equal(outsiderPush.json().error, 'not_workspace_member');
});

test('push accepts a multi-MB update (base64 regex stack overflowed at this size)', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  // 6MB of bytes -> 8M base64 chars. The old
  // `/^(?:[A-Za-z0-9+/]{4})*(?:...)?$/` guard recursed per 4-char group and
  // threw RangeError (500) at this size; the round-trip check replaces it.
  const data = Buffer.alloc(6_000_000, 7).toString('base64');
  const response = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId: 'large-push-note', updates: [{ key: 'large-push-note~~device-a~~30~~1.yjs.json', data, deviceId: 'device-a', sequence: 1, ts: 30 }] }],
  });

  assert.equal(response.statusCode, 201, response.body);
  assert.equal(response.json().accepted, 1);
});

test('push accepts a schema-boundary key (256-char noteId segment)', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const noteId = 'n'.repeat(256);
  const response = await request(app, session, '/yjs/push-batch', {
    workspaceId: 'workspace-1',
    notes: [{ noteId, updates: [{ key: `${noteId}~~device-a~~40~~1.yjs.json`, data: Buffer.from('boundary').toString('base64'), deviceId: 'device-a', sequence: 1, ts: 40 }] }],
  });

  assert.equal(response.statusCode, 201, response.body);
  assert.equal(response.json().accepted, 1);
});

test('push is refused until the workspace is initialized', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await seedAccount('preinit-owner');
  await seedWorkspace('preinit-workspace', 'preinit-owner');
  // seedWorkspace provisions `initialized`; drop back to pre-seed for the test.
  await query(
    "UPDATE sync_workspace_state SET status = 'empty', generation = 0 WHERE workspace_id = $1",
    ['preinit-workspace']
  );
  const session = await createSession('preinit-owner', { headers: {} });
  const push = () => app.inject({
    method: 'POST',
    url: '/yjs/push-batch',
    headers: {
      authorization: `Bearer ${session}`,
      'content-type': 'application/json',
      'x-device-id': 'device-a',
      'x-workspace-id': 'preinit-workspace',
      'x-sync-init-gate': '1',
    },
    payload: {
      workspaceId: 'preinit-workspace',
      notes: [{ noteId: 'preinit-note', updates: [{ key: 'preinit-note~~device-a~~50~~1.yjs.json', data: Buffer.from('x').toString('base64'), deviceId: 'device-a', sequence: 1, ts: 50 }] }],
    },
  });

  const refused = await push();
  assert.equal(refused.statusCode, 503, refused.body);
  assert.equal(refused.json().error, 'sync_not_initialized');
  assert.equal(refused.json().status, 'empty');

  await query("UPDATE sync_workspace_state SET status = 'initialized' WHERE workspace_id = $1", ['preinit-workspace']);
  const accepted = await push();
  assert.equal(accepted.statusCode, 201, accepted.body);
  assert.equal(accepted.json().accepted, 1);
});

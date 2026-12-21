'use strict';

// Server half of client-driven workspace-key rotation:
//  - only a key-holding owner/admin/editor member may rotate;
//  - every recipient must be a current member;
//  - a rotation that would leave a current member without an envelope is
//    refused and changes nothing;
//  - a vault-wrapped workspace requires the new vault envelope;
//  - one transaction replaces every envelope under a new generation and
//    clears the rotation marker, and concurrent callers cannot both win;
//  - removing a member drops their note grants and flags the workspace.
//
// The server stores envelopes opaquely and never sees key material.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-chars-long';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';

const { query } = require('../src/db');
const { getPool } = require('../src/db/postgres');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { makeAccount, authHeaders, seedWorkspace } = require('./helpers/factory');
const { buildApp } = require('../src/server');

const now = () => new Date().toISOString();

async function addMember(workspaceId, accountId, role = 'editor') {
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
    [workspaceId, accountId, role, now()]
  );
}

async function addEnvelope(workspaceId, userId, deviceId, wrappedKey, generation = 0) {
  await query(
    `INSERT INTO workspace_keys (workspace_id, user_id, device_id, wrapped_key, generation, created_at)
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [workspaceId, userId, deviceId, wrappedKey, generation, now()]
  );
}

function rotatePayload(tag, recipients) {
  return {
    nameEncrypted: `name-${tag}`,
    recipients,
  };
}

// Both rotate requests must be queued on the workspace row lock before the
// holder releases it, otherwise one could read the winner's generation and
// legitimately rotate again. pg_stat_activity is the observable lock queue.
async function waitForLockWaiters(expected, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const { rows } = await query(
      "SELECT COUNT(*)::int AS c FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()"
    );
    if (rows[0].c >= expected) return;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`timed out waiting for ${expected} lock waiters`);
}

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
});

test.after(async () => {
  await cleanTestDb();
});

test('rotation replaces every envelope, increments generation and clears the marker', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('rot-owner');
  const editorId = await makeAccount('rot-editor');
  const removedId = await makeAccount('rot-removed');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, editorId);
  await addEnvelope(wsId, ownerId, 'default', 'old-owner');
  await addEnvelope(wsId, editorId, 'dev-a', 'old-editor');
  await addEnvelope(wsId, removedId, 'default', 'old-removed');
  await query('UPDATE workspaces SET key_rotation_needed = TRUE WHERE id = $1', [wsId]);

  const headers = await authHeaders(ownerId);
  const res = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/keys/rotate`,
    headers,
    payload: rotatePayload('new', [
      { userId: ownerId, deviceId: 'default', wrappedKey: 'new-owner' },
      { userId: editorId, deviceId: 'dev-a', wrappedKey: 'new-editor' },
    ]),
  });
  assert.equal(res.statusCode, 200, res.body);
  assert.deepEqual(res.json(), { stored: 2, generation: 1 });

  const { rows } = await query(
    'SELECT user_id, device_id, wrapped_key, generation FROM workspace_keys WHERE workspace_id = $1 ORDER BY user_id',
    [wsId]
  );
  assert.equal(rows.length, 2);
  assert.deepEqual(new Set(rows.map((r) => r.user_id)), new Set([ownerId, editorId]));
  assert.ok(rows.every((r) => Number(r.generation) === 1));
  assert.ok(!rows.some((r) => r.user_id === removedId), 'removed user must not keep an envelope');

  const ws = (await query('SELECT name_encrypted, key_rotation_needed FROM workspaces WHERE id = $1', [wsId])).rows[0];
  assert.equal(ws.name_encrypted, 'name-new');
  assert.equal(ws.key_rotation_needed, false);
});

test('a member without an envelope cannot rotate', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('nh-owner');
  const editorId = await makeAccount('nh-editor');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, editorId);
  await addEnvelope(wsId, ownerId, 'default', 'owner-envelope');

  const res = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/keys/rotate`,
    headers: await authHeaders(editorId),
    payload: rotatePayload('nh', [
      { userId: ownerId, deviceId: 'default', wrappedKey: 'x-owner' },
      { userId: editorId, deviceId: 'default', wrappedKey: 'x-editor' },
    ]),
  });
  assert.equal(res.statusCode, 403, res.body);
  assert.equal(res.json().error, 'forbidden');

  const { rows } = await query('SELECT wrapped_key, generation FROM workspace_keys WHERE workspace_id = $1', [wsId]);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].wrapped_key, 'owner-envelope');
  assert.equal(Number(rows[0].generation), 0);
});

test('a recipient who is not a workspace member is rejected', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('nm-owner');
  const editorId = await makeAccount('nm-editor');
  const outsiderId = await makeAccount('nm-outsider');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, editorId);
  await addEnvelope(wsId, ownerId, 'default', 'owner-envelope');

  const res = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/keys/rotate`,
    headers: await authHeaders(ownerId),
    payload: rotatePayload('nm', [
      { userId: ownerId, deviceId: 'default', wrappedKey: 'x-owner' },
      { userId: editorId, deviceId: 'default', wrappedKey: 'x-editor' },
      { userId: outsiderId, deviceId: 'default', wrappedKey: 'x-outsider' },
    ]),
  });
  assert.equal(res.statusCode, 404, res.body);

  const { rows } = await query('SELECT wrapped_key FROM workspace_keys WHERE workspace_id = $1', [wsId]);
  assert.deepEqual(rows.map((r) => r.wrapped_key), ['owner-envelope']);
});

test('incomplete coverage is refused with missingUserIds and changes nothing', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('inc-owner');
  const editorId = await makeAccount('inc-editor');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, editorId);
  await addEnvelope(wsId, ownerId, 'default', 'owner-envelope');

  const res = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/keys/rotate`,
    headers: await authHeaders(ownerId),
    payload: rotatePayload('inc', [
      { userId: ownerId, deviceId: 'default', wrappedKey: 'x-owner' },
    ]),
  });
  assert.equal(res.statusCode, 409, res.body);
  assert.equal(res.json().error, 'rotation_incomplete');
  assert.deepEqual(res.json().missingUserIds, [editorId]);

  const { rows } = await query('SELECT wrapped_key, generation FROM workspace_keys WHERE workspace_id = $1', [wsId]);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].wrapped_key, 'owner-envelope');
  assert.equal(Number(rows[0].generation), 0);
  const ws = (await query('SELECT name_encrypted FROM workspaces WHERE id = $1', [wsId])).rows[0];
  assert.equal(ws.name_encrypted, 'name', 'nothing may be renamed on a refused rotation');
});

test('a workspace with a vault-wrapped key requires the new vault envelope', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('vk-owner');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await query('UPDATE workspaces SET vault_wrapped_keys = $1 WHERE id = $2', ['vault-old', wsId]);
  await addEnvelope(wsId, ownerId, 'default', 'owner-envelope');

  const headers = await authHeaders(ownerId);
  const recipients = [{ userId: ownerId, deviceId: 'default', wrappedKey: 'x-owner' }];

  const missing = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/keys/rotate`,
    headers,
    payload: rotatePayload('vk', recipients),
  });
  assert.equal(missing.statusCode, 400, missing.body);
  assert.equal(missing.json().error, 'vault_key_required');
  assert.equal((await query('SELECT vault_wrapped_keys FROM workspaces WHERE id = $1', [wsId])).rows[0].vault_wrapped_keys, 'vault-old');

  const ok = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/keys/rotate`,
    headers,
    payload: { ...rotatePayload('vk', recipients), vaultWrappedKeys: 'vault-new' },
  });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.equal((await query('SELECT vault_wrapped_keys FROM workspaces WHERE id = $1', [wsId])).rows[0].vault_wrapped_keys, 'vault-new');
});

test('member removal flags rotation (and cleans note grants); rotation clears it', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('flag-owner');
  const editorId = await makeAccount('flag-editor');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, editorId);
  await addEnvelope(wsId, ownerId, 'default', 'owner-envelope');
  await addEnvelope(wsId, editorId, 'default', 'editor-envelope');

  const headers = await authHeaders(ownerId);
  const removed = await app.inject({
    method: 'DELETE',
    url: `/workspaces/${wsId}/members/${editorId}`,
    headers,
  });
  assert.equal(removed.statusCode, 200, removed.body);
  let ws = (await query('SELECT key_rotation_needed FROM workspaces WHERE id = $1', [wsId])).rows[0];
  assert.equal(ws.key_rotation_needed, true);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM workspace_keys WHERE workspace_id = $1 AND user_id = $2', [wsId, editorId])).rows[0].c, 0);

  const rotated = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/keys/rotate`,
    headers,
    payload: rotatePayload('flag', [{ userId: ownerId, deviceId: 'default', wrappedKey: 'rotated-owner' }]),
  });
  assert.equal(rotated.statusCode, 200, rotated.body);
  ws = (await query('SELECT key_rotation_needed FROM workspaces WHERE id = $1', [wsId])).rows[0];
  assert.equal(ws.key_rotation_needed, false);
});

test('concurrent rotations serialize: exactly one wins the observed generation', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('cc-owner');
  const editorId = await makeAccount('cc-editor');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, editorId);
  await addEnvelope(wsId, ownerId, 'default', 'old-owner');
  await addEnvelope(wsId, editorId, 'default', 'old-editor');
  const headers = await authHeaders(ownerId);

  // Hold the workspace row lock: both requests read generation 0, then queue.
  const holder = await getPool().connect();
  await holder.query('BEGIN');
  await holder.query('SELECT id FROM workspaces WHERE id = $1 FOR UPDATE', [wsId]);
  try {
    const payload = (tag) => rotatePayload(tag, [
      { userId: ownerId, deviceId: 'default', wrappedKey: `${tag}-owner` },
      { userId: editorId, deviceId: 'default', wrappedKey: `${tag}-editor` },
    ]);
    const first = app.inject({ method: 'POST', url: `/workspaces/${wsId}/keys/rotate`, headers, payload: payload('first') });
    const second = app.inject({ method: 'POST', url: `/workspaces/${wsId}/keys/rotate`, headers, payload: payload('second') });

    await waitForLockWaiters(2);
    await holder.query('COMMIT');
    const results = await Promise.all([first, second]);
    const statuses = results.map((r) => r.statusCode).sort();
    assert.deepEqual(statuses, [200, 409], results.map((r) => r.body).join('\n'));
    const winner = results.find((r) => r.statusCode === 200);
    assert.equal(winner.json().generation, 1);
    const loser = results.find((r) => r.statusCode === 409);
    assert.equal(loser.json().error, 'rotation_conflict');
  } finally {
    holder.release();
  }

  const { rows } = await query('SELECT wrapped_key, generation FROM workspace_keys WHERE workspace_id = $1', [wsId]);
  assert.equal(rows.length, 2);
  assert.deepEqual([...new Set(rows.map((r) => Number(r.generation)))], [1]);
  const tag = rows[0].wrapped_key.split('-')[0];
  assert.ok(rows.every((r) => r.wrapped_key.startsWith(`${tag}-`)), 'one envelope set must win wholesale');
});

test('member removal drops note_keys and note_invitations for workspace notes only', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('note-owner');
  const editorId = await makeAccount('note-editor');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, editorId);

  const noteInWs = `note-${crypto.randomUUID()}`;
  // Shared in the workspace but never pushed, so only its invitation maps it.
  const noteInWsInviteOnly = `note-${crypto.randomUUID()}`;
  const noteOutside = `note-${crypto.randomUUID()}`;
  await query(
    `INSERT INTO yjs_doc_updates (id, workspace_id, note_id, update_data, update_encrypted, device_id, clock, ts, created_at)
     VALUES ($1,$2,$3,$4,0,$5,$6,$7,$8)`,
    [crypto.randomUUID(), wsId, noteInWs, Buffer.from('x'), 'dev-a', 1, Date.now(), now()]
  );
  for (const [noteId, userId] of [[noteInWs, editorId], [noteInWs, ownerId], [noteInWsInviteOnly, editorId], [noteOutside, editorId]]) {
    await query(
      'INSERT INTO note_keys (note_id, user_id, device_id, wrapped_key, created_at) VALUES ($1,$2,$3,$4,$5)',
      [noteId, userId, 'default', `nk-${userId}`, now()]
    );
  }
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, workspace_id, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    [noteInWs, editorId, ownerId, 'editor', wsId, now()]
  );
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, workspace_id, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    [noteInWsInviteOnly, editorId, ownerId, 'editor', wsId, now()]
  );
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, workspace_id, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    [noteOutside, editorId, ownerId, 'editor', null, now()]
  );

  const res = await app.inject({
    method: 'DELETE',
    url: `/workspaces/${wsId}/members/${editorId}`,
    headers: await authHeaders(ownerId),
  });
  assert.equal(res.statusCode, 200, res.body);

  const editorKeys = await query('SELECT note_id FROM note_keys WHERE user_id = $1 ORDER BY note_id', [editorId]);
  assert.deepEqual(editorKeys.rows.map((r) => r.note_id), [noteOutside], 'only workspace notes lose the removed member\'s key');
  const ownerKeys = await query('SELECT COUNT(*)::int AS c FROM note_keys WHERE user_id = $1', [ownerId]);
  assert.equal(ownerKeys.rows[0].c, 1, 'remaining members keep their keys');
  const invites = await query('SELECT note_id FROM note_invitations WHERE user_id = $1', [editorId]);
  assert.deepEqual(invites.rows.map((r) => r.note_id), [noteOutside], 'workspace note invitation is dropped');
  const ws = (await query('SELECT key_rotation_needed FROM workspaces WHERE id = $1', [wsId])).rows[0];
  assert.equal(ws.key_rotation_needed, true);
});

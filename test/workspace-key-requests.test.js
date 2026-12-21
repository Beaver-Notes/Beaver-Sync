'use strict';

// Forever-behaviour guards for the workspace key request queue:
//  - a member without an envelope can ask for one, idempotently;
//  - a member who already holds one is never queued;
//  - only a key-holding member with a writable role can list or delete;
//  - listing exposes a username, never an email or key material;
//  - fulfilling, removing or rotating clears the matching requests.
//
// The server stores only who / which device / when; it never holds key material.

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
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { makeAccount, authHeaders, seedWorkspace } = require('./helpers/factory');
const { buildApp } = require('../src/server');

async function addMember(workspaceId, accountId, role) {
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
    [workspaceId, accountId, role, new Date().toISOString()]
  );
}

async function addEnvelope(workspaceId, accountId, deviceId = 'default', wrappedKey = 'wk-test') {
  await query(
    'INSERT INTO workspace_keys (workspace_id, user_id, device_id, wrapped_key, created_at) VALUES ($1,$2,$3,$4,$5)',
    [workspaceId, accountId, deviceId, wrappedKey, new Date().toISOString()]
  );
}

async function requestRows(workspaceId, accountId) {
  const { rows } = await query(
    'SELECT device_id FROM workspace_key_requests WHERE workspace_id = $1 AND account_id = $2 ORDER BY device_id',
    [workspaceId, accountId]
  );
  return rows.map((r) => r.device_id);
}

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
});

test.after(async () => {
  await cleanTestDb();
});

test('a member can queue a request; a duplicate does not add a row; device defaults to the session/default', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('req-owner');
  const memberId = await makeAccount('req-member');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, memberId, 'editor');
  const headers = await authHeaders(memberId);

  const first = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/key-requests`,
    headers,
    payload: { deviceId: 'dev-a' },
  });
  assert.equal(first.statusCode, 200, first.body);
  assert.deepEqual(first.json(), { requested: true, deviceId: 'dev-a' });

  const duplicate = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/key-requests`,
    headers,
    payload: { deviceId: 'dev-a' },
  });
  assert.equal(duplicate.statusCode, 200, duplicate.body);
  assert.deepEqual(duplicate.json(), { requested: true, deviceId: 'dev-a' });
  assert.deepEqual(await requestRows(wsId, memberId), ['dev-a'], 'duplicate must not add a second row');

  // No body and no session device id: the 'default' device is queued.
  const fallback = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/key-requests`,
    headers,
    payload: {},
  });
  assert.equal(fallback.statusCode, 200, fallback.body);
  assert.deepEqual(fallback.json(), { requested: true, deviceId: 'default' });
  assert.deepEqual(await requestRows(wsId, memberId), ['default', 'dev-a']);
});

test('a member who already holds an envelope is not queued', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('held-owner');
  const memberId = await makeAccount('held-member');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, memberId, 'editor');
  await addEnvelope(wsId, memberId, 'default');
  const headers = await authHeaders(memberId);

  const res = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/key-requests`,
    headers,
    payload: { deviceId: 'default' },
  });
  assert.equal(res.statusCode, 200, res.body);
  assert.deepEqual(res.json(), { requested: false, alreadyHasKey: true });
  assert.deepEqual(await requestRows(wsId, memberId), [], 'a key holder must not be queued');

  // A different device of the same member still needs its own envelope.
  const otherDevice = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/key-requests`,
    headers,
    payload: { deviceId: 'dev-b' },
  });
  assert.deepEqual(otherDevice.json(), { requested: true, deviceId: 'dev-b' });
});

test('a key holder lists requests oldest first with username and no email; delete is one-shot', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('list-owner');
  const firstMember = await makeAccount('list-first');
  const secondMember = await makeAccount('list-second');
  await query('UPDATE accounts SET username = $1 WHERE id = $2', ['first-requester', firstMember]);
  await query('UPDATE accounts SET username = $1 WHERE id = $2', ['second-requester', secondMember]);
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, firstMember, 'editor');
  await addMember(wsId, secondMember, 'viewer');
  await addEnvelope(wsId, ownerId, 'default');

  const ownerHeaders = await authHeaders(ownerId);
  for (const memberId of [firstMember, secondMember]) {
    const res = await app.inject({
      method: 'POST',
      url: `/workspaces/${wsId}/key-requests`,
      headers: await authHeaders(memberId),
      payload: {},
    });
    assert.equal(res.statusCode, 200, res.body);
  }
  // Pin the timestamps so the oldest-first assertion cannot depend on clock ties.
  await query(
    "UPDATE workspace_key_requests SET requested_at = requested_at - INTERVAL '1 minute' WHERE account_id = $1",
    [secondMember]
  );

  const list = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/key-requests`, headers: ownerHeaders });
  assert.equal(list.statusCode, 200, list.body);
  const requests = list.json().requests;
  assert.deepEqual(requests.map((r) => r.accountId), [secondMember, firstMember], 'oldest first');
  assert.deepEqual(requests.map((r) => r.username), ['second-requester', 'first-requester']);
  assert.equal(requests[0].deviceId, 'default');
  assert.ok(requests[0].requestedAt);
  for (const r of requests) {
    assert.deepEqual(Object.keys(r).sort(), ['accountId', 'deviceId', 'requestedAt', 'username']);
    assert.equal(r.wrappedKey, undefined, 'no key material');
  }
  assert.ok(!list.body.includes('acct-hmac-'), 'never expose an email/hmac');

  const del = await app.inject({
    method: 'DELETE',
    url: `/workspaces/${wsId}/key-requests/${firstMember}/default`,
    headers: ownerHeaders,
  });
  assert.equal(del.statusCode, 200, del.body);
  assert.deepEqual(del.json(), { deleted: true });
  assert.deepEqual(await requestRows(wsId, firstMember), []);

  const again = await app.inject({
    method: 'DELETE',
    url: `/workspaces/${wsId}/key-requests/${firstMember}/default`,
    headers: ownerHeaders,
  });
  assert.equal(again.statusCode, 404, again.body);
});

test('a non-member can neither request nor list', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('out-owner');
  const outsiderId = await makeAccount('out-sider');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addEnvelope(wsId, ownerId, 'default');
  const headers = await authHeaders(outsiderId);

  const post = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/key-requests`,
    headers,
    payload: {},
  });
  assert.equal(post.statusCode, 403, post.body);

  const list = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/key-requests`, headers });
  assert.equal(list.statusCode, 403, list.body);

  const del = await app.inject({
    method: 'DELETE',
    url: `/workspaces/${wsId}/key-requests/${ownerId}/default`,
    headers,
  });
  assert.equal(del.statusCode, 403, del.body);
});

test('a viewer cannot list requests even with an envelope', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('view-owner');
  const viewerId = await makeAccount('view-viewer');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, viewerId, 'viewer');
  await addEnvelope(wsId, viewerId, 'default');

  const res = await app.inject({
    method: 'GET',
    url: `/workspaces/${wsId}/key-requests`,
    headers: await authHeaders(viewerId),
  });
  assert.equal(res.statusCode, 403, res.body);
});

test('provisioning an envelope clears only the fulfilled request pairs', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('prov-owner');
  const memberId = await makeAccount('prov-member');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, memberId, 'editor');
  await addEnvelope(wsId, ownerId, 'default');

  const memberHeaders = await authHeaders(memberId);
  for (const deviceId of ['default', 'dev-a']) {
    const res = await app.inject({
      method: 'POST',
      url: `/workspaces/${wsId}/key-requests`,
      headers: memberHeaders,
      payload: { deviceId },
    });
    assert.equal(res.statusCode, 200, res.body);
  }
  assert.deepEqual(await requestRows(wsId, memberId), ['default', 'dev-a']);

  const provision = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/keys`,
    headers: await authHeaders(ownerId),
    payload: { recipients: [{ userId: memberId, deviceId: 'default', wrappedKey: 'wk-member' }] },
  });
  assert.equal(provision.statusCode, 201, provision.body);
  assert.deepEqual(await requestRows(wsId, memberId), ['dev-a'], 'only the fulfilled pair is cleared');
});

test('removing a member clears their requests', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('rmreq-owner');
  const memberId = await makeAccount('rmreq-member');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, memberId, 'editor');

  const post = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/key-requests`,
    headers: await authHeaders(memberId),
    payload: {},
  });
  assert.equal(post.statusCode, 200, post.body);

  const rm = await app.inject({
    method: 'DELETE',
    url: `/workspaces/${wsId}/members/${memberId}`,
    headers: await authHeaders(ownerId),
  });
  assert.equal(rm.statusCode, 200, rm.body);
  assert.deepEqual(await requestRows(wsId, memberId), []);
});

test('rotation clears every request for the workspace', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('rotreq-owner');
  const memberId = await makeAccount('rotreq-member');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, memberId, 'editor');
  await addEnvelope(wsId, ownerId, 'default');
  await addEnvelope(wsId, memberId, 'default');

  const post = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/key-requests`,
    headers: await authHeaders(memberId),
    payload: { deviceId: 'dev-a' },
  });
  assert.equal(post.statusCode, 200, post.body);
  assert.deepEqual(await requestRows(wsId, memberId), ['dev-a']);

  const rotate = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/keys/rotate`,
    headers: await authHeaders(ownerId),
    payload: {
      nameEncrypted: 'rotated-name',
      recipients: [
        { userId: ownerId, deviceId: 'default', wrappedKey: 'wk-owner-new' },
        { userId: memberId, deviceId: 'default', wrappedKey: 'wk-member-new' },
      ],
    },
  });
  assert.equal(rotate.statusCode, 200, rotate.body);
  assert.deepEqual(await requestRows(wsId, memberId), []);
});

test('an invalid device id is rejected', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const ownerId = await makeAccount('baddev-owner');
  const memberId = await makeAccount('baddev-member');
  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, ownerId);
  await addMember(wsId, memberId, 'editor');
  const headers = await authHeaders(memberId);

  for (const deviceId of ['has space', 'x'.repeat(129), 42]) {
    const res = await app.inject({
      method: 'POST',
      url: `/workspaces/${wsId}/key-requests`,
      headers,
      payload: { deviceId },
    });
    assert.equal(res.statusCode, 400, `${JSON.stringify(deviceId)} must be rejected: ${res.body}`);
    assert.equal(res.json().error, 'validation_error');
  }
  assert.deepEqual(await requestRows(wsId, memberId), []);
});

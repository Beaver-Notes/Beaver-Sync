'use strict';

// TDD test for Task 1: account-level deviceKeys[] with append-only keypair.
//
// NOTE: The upstream brief assumed a `vitest` runner plus `test/helpers.js`
// and `test/fixtures.js` (makeAccount/authHeaders/randomKem) and a
// `GET /account` shape of `{ profile: {...} }`. This repo does NOT use vitest
// (its runner is `node --test`) and has no such helpers, and `GET /account`
// returns `{ user: {...} }`. This test uses the real harness (`buildApp`,
// `setupTestDb`, `createSession`) and the real response shape, while
// preserving every behavioral assertion from the brief:
//   1. POST /keypair appends a device key instead of clobbering others,
//   2. deviceKeys length === 2 for two distinct deviceIds,
//   3. kemPublicKey (legacy primary / first key) is preserved (=== k1).

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-chars-long';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';

const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { makeAccount, authHeaders } = require('./helpers/factory');
const { buildApp } = require('../src/server');

// ML-KEM-768 public keys are 1184 bytes => 2368 hex chars (validatePublicKey
// enforces the exact length), so a randomKem must match.
function randomKem() {
  return crypto.randomBytes(1184).toString('hex');
}

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
});

test.after(async () => {
  await cleanTestDb();
});

test('POST /keypair appends a device key without overwriting others', async (t) => {
  const app = await buildApp();
  t.after(async () => await app.close());

  const acct = await makeAccount('devuser');
  const h1 = await authHeaders(acct);
  const k1 = randomKem();
  const first = await app.inject({
    method: 'POST', url: '/auth/keypair', headers: h1,
    payload: { kemPublicKey: k1, deviceId: 'dev-a' },
  });
  assert.equal(first.statusCode, 200, `first keypair failed: ${first.body}`);
  assert.equal(first.json().ok, true);
  assert.equal(first.json().deviceId, 'dev-a');
  assert.equal(first.json().deviceCount, 1);

  const h2 = await authHeaders(acct); // same account, different device
  const k2 = randomKem();
  const res = await app.inject({
    method: 'POST', url: '/auth/keypair', headers: h2,
    payload: { kemPublicKey: k2, deviceId: 'dev-b' },
  });
  assert.equal(res.statusCode, 200, `second keypair failed: ${res.body}`);
  assert.equal(res.json().ok, true);
  assert.equal(res.json().deviceCount, 2);

  const profile = await app.inject({ method: 'GET', url: '/account', headers: h1 });
  assert.equal(profile.statusCode, 200, profile.body);
  const user = profile.json().user;
  assert.ok(Array.isArray(user.deviceKeys), 'deviceKeys should be an array');
  assert.equal(user.deviceKeys.length, 2, 'two device keys should be present');
  assert.deepEqual(
    user.deviceKeys.map((d) => d.publicKey).sort(),
    [k1, k2].sort(),
    'both device public keys should be present'
  );
  // kemPublicKey legacy primary is preserved (first key)
  assert.equal(user.kemPublicKey, k1, 'legacy kemPublicKey must remain the first key');
});

test('POST /keypair replaces only the same deviceId entry (append-only per device)', async (t) => {
  const app = await buildApp();
  t.after(async () => await app.close());

  const acct = await makeAccount('repro');
  const h = await authHeaders(acct);
  const k1 = randomKem();
  await app.inject({ method: 'POST', url: '/auth/keypair', headers: h, payload: { kemPublicKey: k1, deviceId: 'dev-a' } });

  // Re-register dev-a with a new key; the array must not grow or lose others.
  const k1b = randomKem();
  const res = await app.inject({ method: 'POST', url: '/auth/keypair', headers: h, payload: { kemPublicKey: k1b, deviceId: 'dev-a' } });
  assert.equal(res.json().deviceCount, 1);

  const profile = await app.inject({ method: 'GET', url: '/account', headers: h });
  const user = profile.json().user;
  assert.equal(user.deviceKeys.length, 1);
  assert.equal(user.deviceKeys[0].publicKey, k1b);
  assert.equal(user.deviceKeys[0].deviceId, 'dev-a');
});


// C-19: re-keying the only key-holding device must not strand the workspace.
// auth.js drops the device's envelopes on a keypair change (F29: a stale
// envelope is unwrappable by the new key, so the device reads nothing), but with
// zero envelopes left the GET /workspaces repair path used to mint a brand-new
// workspace key for that device — a key no other member can ever obtain, and
// because provisioning is add-only that stray row also blocked the real key from
// ever reaching this device again. The account still holds the key locally and
// re-provisions it for its own new device, so the server must leave the
// workspace keyless-but-recoverable instead of minting a competitor.
test('re-key of the sole key holder leaves the workspace re-provisionable and never mints a competing key', async (t) => {
  const app = await buildApp();
  t.after(async () => {
    await app.close();
  });

  const { query } = require('../src/db');
  const { seedWorkspace } = require('./helpers/factory');

  const acct = await makeAccount('solekey');
  const h = await authHeaders(acct);
  const k1 = randomKem();
  await app.inject({ method: 'POST', url: '/auth/keypair', headers: h, payload: { kemPublicKey: k1, deviceId: 'dev-a' } });

  const wsId = `ws-${crypto.randomUUID()}`;
  await seedWorkspace(wsId, acct);
  // A second member with no envelope: this account is the only key holder.
  const peer = await makeAccount('solekey-peer');
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
    [wsId, peer, 'editor', new Date().toISOString()]
  );
  await query(
    'INSERT INTO workspace_keys (workspace_id, user_id, device_id, wrapped_key, created_at) VALUES ($1,$2,$3,$4,$5)',
    [wsId, acct, 'dev-a', 'env-old', new Date().toISOString()]
  );

  // Rotate the keypair: the server drops this device's stale envelope rows.
  const k2 = randomKem();
  const rotated = await app.inject({ method: 'POST', url: '/auth/keypair', headers: h, payload: { kemPublicKey: k2, deviceId: 'dev-a' } });
  assert.equal(rotated.statusCode, 200, rotated.body);
  let envs = await query('SELECT * FROM workspace_keys WHERE workspace_id = $1', [wsId]);
  assert.equal(envs.rows.length, 0, 'the stale envelope row must be dropped on rotation');

  // The repair pass must NOT mint a competing workspace key for the re-keyed device.
  const list = await app.inject({ method: 'GET', url: '/workspaces', headers: h });
  assert.equal(list.statusCode, 200, list.body);
  envs = await query('SELECT * FROM workspace_keys WHERE workspace_id = $1', [wsId]);
  assert.equal(envs.rows.length, 0, 'a shared workspace with no envelopes must not be minted a new key');

  // The re-keyed device stays discoverable as missing an envelope, so the
  // account (which still holds the key locally) can re-provision it.
  const pub = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/public-keys`, headers: h });
  assert.equal(pub.statusCode, 200, pub.body);
  const own = pub.json().collaborators.find((c) => c.userId === acct && c.deviceId === 'dev-a');
  assert.equal(own.kemPublicKey, k2);
  assert.equal(own.hasEnvelope, false);

  const reprovision = await app.inject({
    method: 'POST', url: `/workspaces/${wsId}/keys`, headers: h,
    payload: { recipients: [{ userId: acct, deviceId: 'dev-a', wrappedKey: 'env-new' }] },
  });
  assert.equal(reprovision.statusCode, 201, reprovision.body);
  assert.equal(reprovision.json().stored, 1);
});

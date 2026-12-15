'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('node:crypto');

const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-characters-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.NOTE_HMAC_KEY = 'test-note-hmac-key-at-least-32-characters-long';
process.env.MLKEM_SEED = '11'.repeat(64);
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';
process.env.AUTH_RATE_LIMIT_PER_MINUTE = '1000';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const models = require('../src/models');
const { buildApp } = require('../src/server');
const { createSession } = require('../src/middleware/auth');
const { ensurePaidProvisioning } = require('../src/lib/plan-lifecycle');
const { createMlKem768 } = require('mlkem');
const { unwrapForRecipient } = require('../src/lib/recipient-wrap');

function decodeClientEnvelope(envelope) {
  const ciphertextAndTag = Buffer.from(envelope.ct, 'hex');
  const tag = ciphertextAndTag.subarray(ciphertextAndTag.length - 16);
  const ciphertext = ciphertextAndTag.subarray(0, ciphertextAndTag.length - 16);
  return {
    kemCt: Buffer.from(envelope.kemCt, 'hex').toString('base64'),
    iv: Buffer.from(envelope.iv, 'hex').toString('base64'),
    ct: ciphertext.toString('base64'),
    tag: tag.toString('base64'),
  };
}

let passkeyCredentialCounter = 0;
const swaImpl = {
  generateRegistrationOptions: async () => ({ challenge: 'lifecycle-passkey-challenge' }),
  verifyRegistrationResponse: async () => ({
    verified: true,
    registrationInfo: {
      credential: {
        id: `lifecycle-passkey-credential-${++passkeyCredentialCounter}`,
        publicKey: Buffer.from('lifecycle-public-key'),
        counter: 0,
      },
    },
  }),
};
const swaPath = require.resolve('@simplewebauthn/server');
require.cache[swaPath] = {
  id: swaPath,
  filename: swaPath,
  loaded: true,
  exports: swaImpl,
};

const DEVICE_ID = 'lifecycle-device-a';

async function makeKeyPair() {
  const kem = await createMlKem768();
  const [publicKey, privateKey] = kem.generateKeyPair();
  return {
    publicKeyHex: Buffer.from(publicKey).toString('hex'),
    privateKeyHex: Buffer.from(privateKey).toString('hex'),
  };
}

async function registerFreeAccount(app, keyPair, email = `lifecycle-${crypto.randomUUID()}@test.example`) {
  const response = await app.inject({
    method: 'POST',
    url: '/auth/register',
    headers: {
      'content-type': 'application/json',
      'x-device-id': DEVICE_ID,
    },
    payload: {
      email,
      password: 'super-secure-password-123',
      kemPublicKey: keyPair.publicKeyHex,
    },
  });
  assert.equal(response.statusCode, 201, response.body);
  return response.json();
}

async function registerPasskeyAccount(app, keyPair, email = `passkey-lifecycle-${crypto.randomUUID()}@test.example`) {
  const begin = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/begin',
    headers: { 'content-type': 'application/json' },
    payload: { email, deviceLabel: 'Lifecycle Test Device' },
  });
  assert.equal(begin.statusCode, 200, begin.body);

  const complete = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/complete',
    headers: {
      'content-type': 'application/json',
      'x-device-id': DEVICE_ID,
    },
    payload: {
      email,
      kemPublicKey: keyPair.publicKeyHex,
      registrationResponse: {},
    },
  });
  assert.equal(complete.statusCode, 201, complete.body);
  return complete.json();
}

async function createLegacyFreeAccount(keyPair) {
  const id = `acct-lifecycle-${crypto.randomUUID()}`;
  const email = `${id}@test.example`;
  await models.Account.create({
    id,
    emailHmac: crypto.createHmac('sha256', process.env.EMAIL_HMAC_KEY).update(email).digest('hex'),
    emailSealed: 'e',
    passwordHash: '$2b$12$test',
    kdfSalt: crypto.randomBytes(32).toString('hex'),
    kemPublicKey: keyPair.publicKeyHex,
  });
  await models.Subscription.create({
    accountId: id,
    plan: 'free',
    status: 'active',
    storageQuotaBytes: 0,
    storageUsedBytes: 0,
    createdAt: new Date(),
  });
  const token = await createSession(id, { headers: { 'x-device-id': DEVICE_ID } });
  return { id, headers: { authorization: `Bearer ${token}` } };
}

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
});

test.after(async () => {
  await close();
});

test('free password signup creates one ready initial workspace and a readable device envelope', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const keyPair = await makeKeyPair();
  const registration = await registerFreeAccount(app, keyPair);
  const ownerId = registration.user.id;
  const workspaces = await models.Workspace.find({ ownerId }).lean();
  const memberships = await models.WorkspaceMember.find({ accountId: ownerId }).lean();
  const states = await query('SELECT workspace_id, status FROM sync_workspace_state WHERE workspace_id = ANY($1)', [workspaces.map((ws) => ws.id)]);
  const envelopes = await query(
    'SELECT workspace_id, device_id, wrapped_key FROM workspace_keys WHERE user_id = $1',
    [ownerId]
  );

  assert.deepEqual({
    workspaces: workspaces.length,
    memberships: memberships.length,
    states: states.rows.length,
    envelopes: envelopes.rows.length,
  }, { workspaces: 1, memberships: 1, states: 1, envelopes: 1 });
  assert.equal(registration.workspace?.id, workspaces[0].id, 'signup returns its ready initial workspace');
  assert.equal(workspaces[0].orgId ?? null, null, 'the initial free workspace is personal');
  assert.equal(memberships[0].workspaceId, workspaces[0].id);
  assert.equal(memberships[0].role, 'owner');
  assert.equal(states.rows[0].workspace_id, workspaces[0].id);
  assert.equal(states.rows[0].status, 'empty');
  assert.equal(envelopes.rows[0].workspace_id, workspaces[0].id);
  assert.equal(envelopes.rows[0].device_id, DEVICE_ID);
  const workspaceKey = await unwrapForRecipient(keyPair.privateKeyHex, decodeClientEnvelope(JSON.parse(envelopes.rows[0].wrapped_key)));
  assert.match(workspaceKey, /^[0-9a-f]{64}$/i, 'the signup device can recover the 32-byte workspace key');
});

test('concurrent/retried workspace initialization leaves one stable workspace and key', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const keyPair = await makeKeyPair();
  const account = await createLegacyFreeAccount(keyPair);
  const responses = await Promise.all(Array.from({ length: 8 }, () => app.inject({
    method: 'GET',
    url: '/workspaces',
    headers: account.headers,
  })));

  for (const response of responses) assert.equal(response.statusCode, 200, response.body);
  const returnedIds = responses.flatMap((response) => response.json().workspaces.map((ws) => ws.id));
  const workspaces = await models.Workspace.find({ ownerId: account.id }).lean();
  const envelopes = await query(
    'SELECT workspace_id, device_id, wrapped_key FROM workspace_keys WHERE user_id = $1',
    [account.id]
  );
  assert.equal(workspaces.length, 1, 'concurrent initialization must create only one workspace');
  assert.ok(returnedIds.every((id) => id === workspaces[0].id), 'every caller must resolve the same workspace');
  assert.equal(envelopes.rows.length, 1, 'retries must not mint or store another envelope');
  assert.equal(envelopes.rows[0].workspace_id, workspaces[0].id);
  assert.equal(envelopes.rows[0].device_id, DEVICE_ID);
  const workspaceKey = await unwrapForRecipient(keyPair.privateKeyHex, decodeClientEnvelope(JSON.parse(envelopes.rows[0].wrapped_key)));
  assert.match(workspaceKey, /^[0-9a-f]{64}$/i);
});

test('workspace listing does not create a personal workspace for an existing member-only account', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const keyPair = await makeKeyPair();
  const owner = await createLegacyFreeAccount(keyPair);
  const member = await createLegacyFreeAccount(keyPair);
  const shared = await models.Workspace.create({
    nameEncrypted: 'shared',
    ownerId: owner.id,
    orgId: null,
    createdAt: new Date(),
  });
  await models.WorkspaceMember.create({
    workspaceId: shared.id,
    accountId: member.id,
    role: 'viewer',
    createdAt: new Date(),
  });

  const response = await app.inject({
    method: 'GET',
    url: '/workspaces',
    headers: member.headers,
  });

  assert.equal(response.statusCode, 200, response.body);
  assert.deepEqual(response.json().workspaces.map((workspace) => workspace.id), [shared.id]);
  assert.equal(
    (await models.Workspace.find({ ownerId: member.id }).lean()).length,
    0,
    'an account already joined to a workspace must not receive an unrelated personal workspace'
  );
});

test('password signup rejects missing device identity material before creating an account', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const cases = [
    { name: 'missing KEM public key', headers: { 'x-device-id': DEVICE_ID }, payload: {} },
    { name: 'missing device ID', headers: {}, payload: { kemPublicKey: 'ab'.repeat(1184) } },
    { name: 'invalid KEM public key', headers: { 'x-device-id': DEVICE_ID }, payload: { kemPublicKey: 'invalid' } },
  ];

  for (const item of cases) {
    const email = `invalid-lifecycle-${crypto.randomUUID()}@test.example`;
    const response = await app.inject({
      method: 'POST',
      url: '/auth/register',
      headers: { 'content-type': 'application/json', ...item.headers },
      payload: {
        email,
        password: 'super-secure-password-123',
        ...item.payload,
      },
    });
    assert.equal(response.statusCode, 400, `${item.name}: ${response.body}`);
    const emailHash = crypto.createHmac('sha256', process.env.EMAIL_HMAC_KEY).update(email).digest('hex');
    assert.equal(await models.Account.findOne({ emailHmac: emailHash }).lean(), null, `${item.name} must not create an account`);
  }
});

test('new passkey signup rejects missing KEM key or device ID', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const cases = [
    { name: 'missing KEM public key', headers: { 'x-device-id': DEVICE_ID }, payload: {} },
    { name: 'missing device ID', headers: {}, payload: { kemPublicKey: 'ab'.repeat(1184) } },
  ];

  for (const item of cases) {
    const email = `invalid-passkey-lifecycle-${crypto.randomUUID()}@test.example`;
    const begin = await app.inject({
      method: 'POST',
      url: '/auth/passkey/register/begin',
      headers: { 'content-type': 'application/json' },
      payload: { email, deviceLabel: 'Lifecycle Test Device' },
    });
    assert.equal(begin.statusCode, 200, begin.body);
    const complete = await app.inject({
      method: 'POST',
      url: '/auth/passkey/register/complete',
      headers: { 'content-type': 'application/json', ...item.headers },
      payload: {
        email,
        registrationResponse: {},
        ...item.payload,
      },
    });
    assert.equal(complete.statusCode, 400, `${item.name}: ${complete.body}`);
    const emailHash = crypto.createHmac('sha256', process.env.EMAIL_HMAC_KEY).update(email).digest('hex');
    assert.equal(await models.Account.findOne({ emailHmac: emailHash }).lean(), null, `${item.name} must not create an account`);
  }
});

test('passkey signup creates one ready initial workspace and a readable device envelope', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const keyPair = await makeKeyPair();
  const registration = await registerPasskeyAccount(app, keyPair);
  const ownerId = registration.user.id;
  const workspaces = await models.Workspace.find({ ownerId }).lean();
  const memberships = await models.WorkspaceMember.find({ accountId: ownerId }).lean();
  const states = await query('SELECT workspace_id, status FROM sync_workspace_state WHERE workspace_id = ANY($1)', [workspaces.map((ws) => ws.id)]);
  const envelopes = await query(
    'SELECT workspace_id, device_id, wrapped_key FROM workspace_keys WHERE user_id = $1',
    [ownerId]
  );

  assert.deepEqual({
    workspaces: workspaces.length,
    memberships: memberships.length,
    states: states.rows.length,
    envelopes: envelopes.rows.length,
  }, { workspaces: 1, memberships: 1, states: 1, envelopes: 1 });
  assert.equal(registration.workspace?.id, workspaces[0].id);
  assert.equal(memberships[0].workspaceId, workspaces[0].id);
  assert.equal(memberships[0].role, 'owner');
  assert.equal(states.rows[0].status, 'empty');
  assert.equal(envelopes.rows[0].device_id, DEVICE_ID);
  const workspaceKey = await unwrapForRecipient(keyPair.privateKeyHex, decodeClientEnvelope(JSON.parse(envelopes.rows[0].wrapped_key)));
  assert.match(workspaceKey, /^[0-9a-f]{64}$/i);
});

test('paid provisioning preserves the initialized personal workspace identity and key', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const keyPair = await makeKeyPair();
  const registration = await registerFreeAccount(app, keyPair);
  const ownerId = registration.user.id;
  const list = await app.inject({
    method: 'GET',
    url: '/workspaces',
    headers: { authorization: `Bearer ${registration.token}` },
  });
  assert.equal(list.statusCode, 200, list.body);
  const initial = list.json().workspaces[0];
  assert.ok(initial, 'signup bootstrap must expose its initial workspace');
  const keyBefore = await query(
    'SELECT wrapped_key FROM workspace_keys WHERE workspace_id = $1 AND user_id = $2 AND device_id = $3',
    [initial.id, ownerId, DEVICE_ID]
  );

  await models.Subscription.updateOne({ accountId: ownerId }, {
    $set: { plan: 'pro', status: 'active', storageQuotaBytes: 50 * 1024 ** 3 },
  });
  const provisioning = await ensurePaidProvisioning(ownerId);

  const owned = await models.Workspace.find({ ownerId }).lean();
  const keyAfter = await query(
    'SELECT wrapped_key FROM workspace_keys WHERE workspace_id = $1 AND user_id = $2 AND device_id = $3',
    [initial.id, ownerId, DEVICE_ID]
  );
  assert.equal(owned.length, 1, 'upgrade must not create a second default workspace');
  assert.equal(owned[0].id, initial.id, 'the initial workspace ID must remain stable');
  assert.equal(provisioning.workspaceId, initial.id, 'paid provisioning must keep the initial workspace as the home workspace');
  assert.equal(keyBefore.rows.length, 1);
  assert.equal(keyAfter.rows.length, 1);
  assert.equal(keyAfter.rows[0].wrapped_key, keyBefore.rows[0].wrapped_key, 'upgrade must not rotate or replace the key envelope');
  assert.ok(provisioning.orgId, 'paid provisioning still creates the organization for plan entitlements');
});


test('password signup adopts a client-provided local workspace id (C-32)', async (t) => {
  const app = await buildApp();
  t.after(() => app.close());
  const keyPair = await makeKeyPair();
  const email = `adopt-${crypto.randomUUID()}@test.example`;
  const adoptedId = `n_${crypto.randomUUID()}`;
  const response = await app.inject({
    method: 'POST',
    url: '/auth/register',
    headers: { 'content-type': 'application/json', 'x-device-id': DEVICE_ID },
    payload: {
      email,
      password: 'super-secure-password-123',
      kemPublicKey: keyPair.publicKeyHex,
      workspaceId: adoptedId,
    },
  });
  assert.equal(response.statusCode, 201, response.body);
  assert.equal(response.json().workspace?.id, adoptedId);
  const row = await query('SELECT id FROM workspaces WHERE id = $1', [adoptedId]);
  assert.equal(row.rows.length, 1);

  // A foreign/adopted id already in use must not be stolen by another signup.
  const collision = await app.inject({
    method: 'POST',
    url: '/auth/register',
    headers: { 'content-type': 'application/json', 'x-device-id': DEVICE_ID },
    payload: {
      email: `adopt-collision-${crypto.randomUUID()}@test.example`,
      password: 'super-secure-password-123',
      kemPublicKey: keyPair.publicKeyHex,
      workspaceId: adoptedId,
    },
  });
  assert.equal(collision.statusCode, 409, collision.body);
});

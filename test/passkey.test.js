'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('crypto');

const repoRoot = path.resolve(__dirname, '..');

process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.AUTH_RATE_LIMIT_PER_MINUTE = '100';
process.env.LEGACY_AUTH_ENABLED = 'true';

const swaImpl = {
  generateRegistrationOptions: async () => ({ challenge: 'test-challenge-1' }),
  verifyRegistrationResponse: async () => ({
    verified: true,
    registrationInfo: {
      credential: {
        id: 'cred-1',
        publicKey: Buffer.from('public-key-bytes'),
        counter: 0,
      },
    },
  }),
  generateAuthenticationOptions: async () => ({ challenge: 'test-challenge-2' }),
  verifyAuthenticationResponse: async () => ({
    verified: true,
    authenticationInfo: { newCounter: 1 },
  }),
};

const swaMock = {
  generateRegistrationOptions: async (...args) => swaImpl.generateRegistrationOptions(...args),
  verifyRegistrationResponse: async (...args) => swaImpl.verifyRegistrationResponse(...args),
  generateAuthenticationOptions: async (...args) => swaImpl.generateAuthenticationOptions(...args),
  verifyAuthenticationResponse: async (...args) => swaImpl.verifyAuthenticationResponse(...args),
};

const swaPath = require.resolve('@simplewebauthn/server');
require.cache[swaPath] = {
  id: swaPath,
  filename: swaPath,
  loaded: true,
  exports: swaMock,
};

const lifecycleSignupAccounts = [];
const lifecycleHelperPath = require.resolve('../src/lib/account-workspace-lifecycle');
const originalLifecycleHelper = require.cache[lifecycleHelperPath] || null;
const TEST_KEM_PUBLIC_KEY = 'ab'.repeat(1184);
const TEST_DEVICE_ID = 'passkey-test-device';

const { close, query } = require('../src/db');
const { setupTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const models = require('../src/models');
const { createEmailHash } = require('../src/lib/crypto');

const TEST_EMAIL = 'hash1@example.com';
const TEST_EMAIL_HASH = createEmailHash(TEST_EMAIL);

const originalMethods = {
  Account: {
    findOne: models.Account.findOne,
    create: models.Account.create,
  },
  Credential: {
    findOne: models.Credential.findOne,
    find: models.Credential.find,
    create: models.Credential.create,
  },
  WebAuthnChallenge: {
    findOneAndDelete: models.WebAuthnChallenge.findOneAndDelete,
    create: models.WebAuthnChallenge.create,
  },
  Session: {
    findOne: models.Session.findOne,
    create: models.Session.create,
  },
  // The routes now mint a rotating refresh token alongside the session, so the
  // stub set must cover it too: unstubbed it hits the real table and fails the
  // account_id foreign key, because Account.create above never writes a row.
  RefreshToken: {
    create: models.RefreshToken.create,
  },
  Subscription: {
    findOne: models.Subscription.findOne,
  },
};

function chain(value) {
  return {
    sort() { return this; },
    limit() { return this; },
    lean: () => value,
  };
}

function resetStubs() {
  lifecycleSignupAccounts.length = 0;
  models.Account.findOne = async () => null;
  models.Account.create = async (data) => ({ id: '507f1f77bcf86cd799439011', ...data });
  models.Credential.findOne = async () => null;
  models.Credential.find = () => chain([]);
  models.Credential.create = async (data) => ({ id: 'cred-id', ...data });
  models.WebAuthnChallenge.findOneAndDelete = async () => null;
  models.WebAuthnChallenge.create = async () => ({ id: 'challenge-id' });
  models.Session.findOne = async () => null;
  models.Session.create = async () => ({ id: 'sess-id' });
  models.RefreshToken.create = async (data) => ({ id: 'refresh-id', ...data });
  models.Subscription.findOne = () => chain({
    accountId: '507f1f77bcf86cd799439011',
    plan: 'starter',
    status: 'active',
    storageUsedBytes: 0,
    storageQuotaBytes: 4 * 1024 * 1024 * 1024,
  });
}

test.before(async () => {
  await setupTestDb();
});

test.after(() => {
  Object.assign(models.Account, originalMethods.Account);
  Object.assign(models.Credential, originalMethods.Credential);
  Object.assign(models.WebAuthnChallenge, originalMethods.WebAuthnChallenge);
  Object.assign(models.Session, originalMethods.Session);
  Object.assign(models.RefreshToken, originalMethods.RefreshToken);
  Object.assign(models.Subscription, originalMethods.Subscription);
  if (originalLifecycleHelper) require.cache[lifecycleHelperPath] = originalLifecycleHelper;
  else delete require.cache[lifecycleHelperPath];
  delete require.cache[swaPath];
  return close();
});

async function makeApp() {
  resetStubs();
  require.cache[lifecycleHelperPath] = {
    id: lifecycleHelperPath,
    filename: lifecycleHelperPath,
    loaded: true,
    exports: {
      createSignupAccount: async (input) => {
        lifecycleSignupAccounts.push(input);
        return {
          account: {
            id: '507f1f77bcf86cd799439011',
            emailHmac: input.emailHash,
            kdfSalt: input.kdfSalt,
            kemPublicKey: input.kemPublicKey,
          },
          organization: null,
          workspace: {
            id: `workspace-${lifecycleSignupAccounts.length}`,
            nameEncrypted: 'Personal',
            role: 'owner',
          },
        };
      },
    },
  };
  delete require.cache[require.resolve('../src/routes/passkey')];
  return buildApp();
}

test('passkey registration begin returns options and stores challenge', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  let challengeStored = null;
  models.WebAuthnChallenge.create = async (data) => { challengeStored = data; return { id: 'c1' }; };

  const response = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/begin',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, deviceLabel: 'MacBook' }),
  });

  assert.equal(response.statusCode, 200);
  const body = response.json();
  assert.equal(body.challenge, 'test-challenge-1');
  assert.equal(challengeStored.emailHmac, TEST_EMAIL_HASH);
  assert.ok(challengeStored.expiresAt > new Date());
});

test('passkey registration complete verifies and creates credential', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  models.WebAuthnChallenge.findOneAndDelete = async () => ({ challenge: 'test-challenge-1' });
  models.Account.findOne = async () => ({
    id: '507f1f77bcf86cd799439011',
    emailHmac: TEST_EMAIL_HASH,
    kdfSalt: 'salt1',
    createdAt: new Date().toISOString(),
  });
  // Adding a passkey to an EXISTING account requires an authenticated caller
  // (SC-3-04 takeover protection): present that account's session.
  const rawSession = crypto.randomBytes(32).toString('base64url');
  models.Session.findOne = async () => ({
    idHash: 'stub-session-hash',
    accountId: '507f1f77bcf86cd799439011',
    revoked: false,
    expiresAt: new Date(Date.now() + 3600_000),
    createdAt: new Date(),
    lastSeenAt: new Date(),
    save: async () => {},
  });
  let credentialCreated = null;
  models.Credential.create = async (data) => { credentialCreated = data; return { id: 'c1' }; };

  const response = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/complete',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${rawSession}` },
    payload: JSON.stringify({ email: TEST_EMAIL, registrationResponse: {} }),
  });

  assert.equal(response.statusCode, 201);
  const body = response.json();
  assert.ok(body.sessionToken);
  // The desktop client reads `token` (performSignIn); `refreshToken` lets a 401
  // recover silently instead of signing the user out.
  assert.equal(body.token, body.sessionToken);
  assert.ok(body.refreshToken);
  assert.equal(body.user.emailHash, TEST_EMAIL_HASH);
  assert.equal(credentialCreated.accountId, '507f1f77bcf86cd799439011');
  assert.equal(credentialCreated.credentialId, 'cred-1');
});

// SC-3-04: begin must not bind an account row to an email nobody proved they
// control — that was the permanent /auth/register 409 lockout.
test('passkey registration begin does not create an account for an unknown email', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  let accountCreated = 0;
  models.Account.create = async (data) => { accountCreated += 1; return { id: '507f1f77bcf86cd799439011', ...data }; };

  const response = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/begin',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, deviceLabel: 'MacBook' }),
  });

  assert.equal(response.statusCode, 200);
  assert.equal(accountCreated, 0, 'no account row may be bound before the WebAuthn ceremony completes');
});

// SC-3-04: an existing account the caller does not control gets the same
// options-shaped 200 as the unknown-email path (no enumeration); the refusal
// happens at complete.
test('passkey registration begin for an existing account returns options without creating anything', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  models.Account.findOne = async () => ({
    id: '507f1f77bcf86cd799439011',
    emailHmac: TEST_EMAIL_HASH,
    createdAt: new Date().toISOString(),
  });
  models.Session.findOne = async () => null; // caller is not signed in as that account
  models.WebAuthnChallenge.findOneAndDelete = async () => ({ challenge: 'test-challenge-1' });

  const response = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/begin',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, deviceLabel: 'MacBook' }),
  });

  assert.equal(response.statusCode, 200, 'same shape as the success path (no 403 enumeration)');
  const body = response.json();
  assert.equal(body.challenge, 'test-challenge-1');

  const complete = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/complete',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, registrationResponse: {} }),
  });
  assert.equal(complete.statusCode, 403);
});

// SC-3-04: a pending signup only binds an account AFTER verifyRegistrationResponse
// succeeds, and the created account carries a sealed email so password reset
// stays possible.
test('passkey registration complete creates the account only after verification', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  models.WebAuthnChallenge.findOneAndDelete = async () => ({ challenge: 'test-challenge-1' });
  models.Account.findOne = async () => null;
  // Verification fails: no signup transaction or account binding may occur.
  const realVerify = swaImpl.verifyRegistrationResponse;
  swaImpl.verifyRegistrationResponse = async () => { throw new Error('bad attestation'); };
  const failed = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/complete',
    headers: { 'content-type': 'application/json', 'x-device-id': TEST_DEVICE_ID },
    payload: JSON.stringify({ email: TEST_EMAIL, kemPublicKey: TEST_KEM_PUBLIC_KEY, registrationResponse: {} }),
  });
  assert.equal(failed.statusCode, 400);
  assert.equal(lifecycleSignupAccounts.length, 0, 'a failed ceremony must not bind the email hash');

  // Verification succeeds: account is created with a sealed email.
  swaImpl.verifyRegistrationResponse = realVerify;
  const ok = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/complete',
    headers: { 'content-type': 'application/json', 'x-device-id': TEST_DEVICE_ID },
    payload: JSON.stringify({ email: TEST_EMAIL, kemPublicKey: TEST_KEM_PUBLIC_KEY, registrationResponse: {} }),
  });
  assert.equal(ok.statusCode, 201);
  const signup = lifecycleSignupAccounts[0];
  assert.ok(signup);
  assert.ok(signup.kdfSalt);
  assert.ok(signup.emailSealed, 'email must be sealed so password reset stays possible');
  assert.equal(signup.credential.credentialId, 'cred-1');
  assert.equal(signup.kemPublicKey, TEST_KEM_PUBLIC_KEY);
  assert.equal(signup.deviceId, TEST_DEVICE_ID);
  assert.equal(ok.json().user.kdfSalt, signup.kdfSalt);
  assert.ok(ok.json().workspace?.id, 'passkey signup returns its initialized workspace');
});

test('passkey login begin returns options for existing credentials', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  swaImpl.generateAuthenticationOptions = async ({ allowCredentials }) => ({ challenge: 'test-challenge-2', allowCredentials });
  models.Account.findOne = async () => ({ id: '507f1f77bcf86cd799439011', emailHmac: TEST_EMAIL_HASH });
  models.Credential.find = () => chain([{ credentialId: 'cred-1' }]);
  let challengeStored = null;
  models.WebAuthnChallenge.create = async (data) => { challengeStored = data; return { id: 'c2' }; };

  const response = await app.inject({
    method: 'POST',
    url: '/auth/passkey/login/begin',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL }),
  });

  assert.equal(response.statusCode, 200);
  const body = response.json();
  assert.equal(body.challenge, 'test-challenge-2');
  assert.equal(challengeStored.emailHmac, TEST_EMAIL_HASH);
});

test('passkey login complete verifies and issues session', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  swaImpl.verifyAuthenticationResponse = async () => ({
    verified: true,
    authenticationInfo: { newCounter: 1 },
  });

  models.WebAuthnChallenge.findOneAndDelete = async () => ({ challenge: 'test-challenge-2' });
  models.Account.findOne = async () => ({ id: '507f1f77bcf86cd799439011', emailHmac: TEST_EMAIL_HASH });

  let signCountUpdated = null;
  models.Credential.findOne = async () => ({
    id: 'cred-1',
    accountId: '507f1f77bcf86cd799439011',
    credentialId: 'cred-1',
    publicKey: Buffer.from('public-key-bytes').toString('base64url'),
    signCount: 0,
    save: async function () { signCountUpdated = this.signCount; },
  });

  const response = await app.inject({
    method: 'POST',
    url: '/auth/passkey/login/complete',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, authenticationResponse: { id: 'cred-1' } }),
  });

  assert.equal(response.statusCode, 200);
  const body = response.json();
  assert.ok(body.sessionToken);
  assert.equal(body.token, body.sessionToken);
  assert.ok(body.refreshToken);
  assert.equal(body.user.emailHash, TEST_EMAIL_HASH);
  assert.equal(signCountUpdated, 1);
});

test('passkey login is denied with sso_required when org or workspace policy requires SSO', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  const suffix = crypto.randomBytes(4).toString('hex');
  const accountId = `acct-passkey-sso-${suffix}`;
  const orgId = `org-passkey-sso-${suffix}`;
  const wsId = `ws-passkey-sso-${suffix}`;
  const now = new Date().toISOString();
  t.after(async () => {
    await query('DELETE FROM scope_policies WHERE scope_id IN ($1, $2)', [orgId, wsId]);
    await query('DELETE FROM workspace_members WHERE workspace_id = $1', [wsId]);
    await query('DELETE FROM workspaces WHERE id = $1', [wsId]);
    await query('DELETE FROM org_members WHERE org_id = $1', [orgId]);
    await query('DELETE FROM organizations WHERE id = $1', [orgId]);
    await query('DELETE FROM accounts WHERE id = $1', [accountId]);
  });

  await query(
    'INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1, $2, $3, true)',
    [accountId, `hmac-${suffix}`, now]
  );
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1, $2, $3, $4)',
    [orgId, 'sealed', `slug-${orgId}`, now]
  );
  await query(
    "INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1, $2, 'owner', $3)",
    [orgId, accountId, now]
  );
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1, $2, $3, $4, $5)',
    [wsId, '', accountId, orgId, now]
  );
  await query(
    "INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, 'owner', $3)",
    [wsId, accountId, now]
  );

  let sessionCreated = 0;
  models.Session.create = async (data) => { sessionCreated += 1; return { id: 'sess-id', ...data }; };
  let signCountSaved = false;
  models.WebAuthnChallenge.findOneAndDelete = async () => ({ challenge: 'test-challenge-2' });
  models.Account.findOne = async () => ({ id: accountId, emailHmac: TEST_EMAIL_HASH });
  models.Credential.findOne = async () => ({
    id: 'cred-1',
    accountId,
    credentialId: 'cred-1',
    publicKey: Buffer.from('public-key-bytes').toString('base64url'),
    signCount: 0,
    save: async function () { signCountSaved = true; },
  });
  swaImpl.verifyAuthenticationResponse = async () => ({
    verified: true,
    authenticationInfo: { newCounter: 1 },
  });

  // Org-level policy requires SSO.
  await query(
    `INSERT INTO scope_policies (scope_type, scope_id, policy, revision, updated_at)
     VALUES ('org', $1, $2::jsonb, 1, NOW())`,
    [orgId, JSON.stringify({ values: { 'security.requireSso': true }, locked: ['security.requireSso'] })]
  );
  const orgDenied = await app.inject({
    method: 'POST',
    url: '/auth/passkey/login/complete',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, authenticationResponse: { id: 'cred-1' } }),
  });
  assert.equal(orgDenied.statusCode, 403, orgDenied.body);
  assert.equal(orgDenied.json().error, 'sso_required');
  assert.equal(sessionCreated, 0);
  assert.equal(signCountSaved, false);

  // Workspace-level policy alone also requires SSO.
  await query('DELETE FROM scope_policies WHERE scope_type = $1 AND scope_id = $2', ['org', orgId]);
  await query(
    `INSERT INTO scope_policies (scope_type, scope_id, policy, revision, updated_at)
     VALUES ('workspace', $1, $2::jsonb, 1, NOW())`,
    [wsId, JSON.stringify({ values: { 'security.requireSso': true }, locked: ['security.requireSso'] })]
  );
  const wsDenied = await app.inject({
    method: 'POST',
    url: '/auth/passkey/login/complete',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, authenticationResponse: { id: 'cred-1' } }),
  });
  assert.equal(wsDenied.statusCode, 403, wsDenied.body);
  assert.equal(wsDenied.json().error, 'sso_required');
  assert.equal(sessionCreated, 0);
  assert.equal(signCountSaved, false);
});

test('passkey login rejects replay attack with non-increasing counter', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  swaImpl.verifyAuthenticationResponse = async () => ({
    verified: true,
    authenticationInfo: { newCounter: 0 },
  });

  models.WebAuthnChallenge.findOneAndDelete = async () => ({ challenge: 'test-challenge-2' });
  models.Account.findOne = async () => ({ id: '507f1f77bcf86cd799439011', emailHmac: TEST_EMAIL_HASH });
  models.Credential.findOne = async () => ({
    id: 'cred-1',
    accountId: '507f1f77bcf86cd799439011',
    credentialId: 'cred-1',
    publicKey: Buffer.from('public-key-bytes').toString('base64url'),
    signCount: 0,
    save: async () => {},
  });

  const response = await app.inject({
    method: 'POST',
    url: '/auth/passkey/login/complete',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, authenticationResponse: { id: 'cred-1' } }),
  });

  assert.equal(response.statusCode, 401);
  const body = response.json();
  assert.equal(body.error, 'replay_detected');
});

test('passkey registration rejects expired challenge', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  models.WebAuthnChallenge.findOneAndDelete = async () => null;

  const response = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/complete',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, registrationResponse: {} }),
  });

  assert.equal(response.statusCode, 400);
  const body = response.json();
  assert.equal(body.error, 'challenge_expired');
});

// Round-1 (review of SC-3-04): decoy challenges live under a namespaced key,
// never the account's real emailHmac slot — a concurrent attacker decoy must
// not be able to consume the victim's live challenge or be consumed instead of
// it. The 200-decoy response shape is unchanged.
test('concurrent decoy begin does not poison the legitimate add-passkey ceremony', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  models.Account.findOne = async () => ({
    id: '507f1f77bcf86cd799439011',
    emailHmac: TEST_EMAIL_HASH,
    kdfSalt: 'salt1',
    createdAt: new Date().toISOString(),
  });

  const challengeRows = [];
  models.WebAuthnChallenge.create = async (data) => { challengeRows.push(data); return { id: `c${challengeRows.length}` }; };
  models.WebAuthnChallenge.findOneAndDelete = async (filter) => {
    const index = challengeRows.findIndex((r) => r.emailHmac === filter.emailHmac);
    return index >= 0 ? challengeRows.splice(index, 1)[0] : null;
  };

  const victimSession = crypto.randomBytes(32).toString('base64url');
  const victimSessionStub = {
    idHash: 'victim-session-hash',
    accountId: '507f1f77bcf86cd799439011',
    revoked: false,
    expiresAt: new Date(Date.now() + 3600_000),
    createdAt: new Date(),
    lastSeenAt: new Date(),
    save: async () => {},
  };

  // 1. The victim (authenticated owner) begins a real ceremony.
  models.Session.findOne = async () => ({ ...victimSessionStub });
  const victimBegin = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/begin',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${victimSession}` },
    payload: JSON.stringify({ email: TEST_EMAIL, deviceLabel: 'MacBook' }),
  });
  assert.equal(victimBegin.statusCode, 200);
  assert.equal(challengeRows.length, 1);
  assert.equal(challengeRows[0].emailHmac, TEST_EMAIL_HASH, 'the real ceremony occupies the real slot');

  // 2. An anonymous attacker fires a begin for the same email → decoy 200.
  models.Session.findOne = async () => null;
  const attackerBegin = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/begin',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, deviceLabel: 'Evil' }),
  });
  assert.equal(attackerBegin.statusCode, 200, 'decoy keeps the identical 200 shape');
  assert.equal(attackerBegin.json().challenge, victimBegin.json().challenge, 'same response shape as the real path');
  assert.equal(challengeRows.length, 2);
  assert.notEqual(challengeRows[1].emailHmac, TEST_EMAIL_HASH, 'the decoy must NOT occupy the victim\'s slot');

  // 3. The victim completes: must consume THEIR row, not the decoy.
  models.Session.findOne = async () => ({ ...victimSessionStub });
  const victimComplete = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/complete',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${victimSession}` },
    payload: JSON.stringify({ email: TEST_EMAIL, registrationResponse: {} }),
  });
  assert.equal(victimComplete.statusCode, 201, `victim ceremony must complete: ${victimComplete.body}`);
  assert.equal(challengeRows.length, 1, 'only the decoy row remains');
  assert.notEqual(challengeRows[0].emailHmac, TEST_EMAIL_HASH);

  // 4. The attacker's complete cannot reach the decoy through the real slot.
  const attackerComplete = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/complete',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, registrationResponse: {} }),
  });
  assert.equal(attackerComplete.statusCode, 400);
  assert.equal(attackerComplete.json().error, 'challenge_expired');
});

// Mirror-image ordering: the decoy lands FIRST, then the victim begins — the
// victim's challenge must land in an unpolluted slot and complete cleanly.
test('decoy stored first cannot poison a later legitimate ceremony', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  models.Account.findOne = async () => ({
    id: '507f1f77bcf86cd799439011',
    emailHmac: TEST_EMAIL_HASH,
    kdfSalt: 'salt1',
    createdAt: new Date().toISOString(),
  });

  const challengeRows = [];
  models.WebAuthnChallenge.create = async (data) => { challengeRows.push(data); return { id: `c${challengeRows.length}` }; };
  models.WebAuthnChallenge.findOneAndDelete = async (filter) => {
    const index = challengeRows.findIndex((r) => r.emailHmac === filter.emailHmac);
    return index >= 0 ? challengeRows.splice(index, 1)[0] : null;
  };

  // Attacker's decoy first.
  models.Session.findOne = async () => null;
  const attackerBegin = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/begin',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, deviceLabel: 'Evil' }),
  });
  assert.equal(attackerBegin.statusCode, 200);
  assert.notEqual(challengeRows[0].emailHmac, TEST_EMAIL_HASH);

  // Victim (authenticated) begins after the decoy — real slot stays clean.
  const victimSession = crypto.randomBytes(32).toString('base64url');
  const sessionStub = () => ({
    idHash: 'victim-session-hash',
    accountId: '507f1f77bcf86cd799439011',
    revoked: false,
    expiresAt: new Date(Date.now() + 3600_000),
    createdAt: new Date(),
    lastSeenAt: new Date(),
    save: async () => {},
  });
  models.Session.findOne = sessionStub;
  const victimBegin = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/begin',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${victimSession}` },
    payload: JSON.stringify({ email: TEST_EMAIL, deviceLabel: 'MacBook' }),
  });
  assert.equal(victimBegin.statusCode, 200);
  assert.equal(challengeRows.length, 2);
  assert.equal(challengeRows[1].emailHmac, TEST_EMAIL_HASH);

  const victimComplete = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/complete',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${victimSession}` },
    payload: JSON.stringify({ email: TEST_EMAIL, registrationResponse: {} }),
  });
  assert.equal(victimComplete.statusCode, 201, `victim ceremony must complete: ${victimComplete.body}`);
  assert.equal(challengeRows.length, 1, 'the decoy row was never consumed by the victim');
});

// The login/begin unknown-account decoy shares the same slot hazard against a
// victim's passkey SIGNUP for the same email; it must be namespaced too.
test('login decoy for an unknown email does not consume a signup challenge for that email', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  const challengeRows = [];
  models.WebAuthnChallenge.create = async (data) => { challengeRows.push(data); return { id: `c${challengeRows.length}` }; };
  models.WebAuthnChallenge.findOneAndDelete = async (filter) => {
    const index = challengeRows.findIndex((r) => r.emailHmac === filter.emailHmac);
    return index >= 0 ? challengeRows.splice(index, 1)[0] : null;
  };

  // No account exists: login/begin answers with its decoy.
  models.Account.findOne = async () => null;
  const decoy = await app.inject({
    method: 'POST',
    url: '/auth/passkey/login/begin',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL }),
  });
  assert.equal(decoy.statusCode, 200);
  assert.notEqual(challengeRows[0].emailHmac, TEST_EMAIL_HASH, 'login decoy must not occupy the signup slot');

  // A victim signs up for that email: their challenge lands in the clean slot.
  models.Account.findOne = async () => null;
  const signupBegin = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/begin',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: TEST_EMAIL, deviceLabel: 'MacBook' }),
  });
  assert.equal(signupBegin.statusCode, 200);
  assert.equal(challengeRows[1].emailHmac, TEST_EMAIL_HASH);

  const signupComplete = await app.inject({
    method: 'POST',
    url: '/auth/passkey/register/complete',
    headers: { 'content-type': 'application/json', 'x-device-id': TEST_DEVICE_ID },
    payload: JSON.stringify({ email: TEST_EMAIL, kemPublicKey: TEST_KEM_PUBLIC_KEY, registrationResponse: {} }),
  });
  assert.equal(signupComplete.statusCode, 201, `signup must complete despite the earlier login decoy: ${signupComplete.body}`);
  assert.equal(challengeRows.length, 1, 'the login decoy row was never consumed');
});

test('passkey endpoints reject invalid email format', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  const response = await app.inject({
    method: 'POST',
    url: '/auth/passkey/login/begin',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ email: 'not-an-email' }),
  });

  assert.equal(response.statusCode, 400);
  const body = response.json();
  assert.equal(body.error, 'validation_error');
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('node:crypto');

const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long-e2e';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long-e2e';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long-e2e';
process.env.NOTE_HMAC_KEY = 'test-note-hmac-key-at-least-32-characters-long-e2e';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';
process.env.APP_URL = 'http://localhost:3000';
process.env.ALLOWED_ORIGINS = 'http://localhost:3000';

const Module = require('node:module');
const originalLoad = Module._load;

// ---- stub IdP state ----
let samlValidateImpl = async () => ({ email: 'saml-user@example.com', nameID: 'saml-user@example.com' });
let samlAuthorizeUrlImpl = async () => 'https://idp.example.com/sso?SAMLRequest=fake';
let oidcUserInfoEmail = 'oidc-user@example.com';
let oidcUserInfoVerified = true;
let oidcCallbackShouldFail = false;
let capturedCodeVerifier = null;
let capturedCodeChallenge = null;
let oidcDiscoveryCalls = [];

Module._load = function (request, parent, isMain) {
  if (request === '@node-saml/node-saml') {
    class FakeSAML {
      constructor(cfg) { this.cfg = cfg; }
      async getAuthorizeUrlAsync() { return samlAuthorizeUrlImpl(); }
      async validatePostResponseAsync(body) {
        if (body && body.SAMLResponse === 'bad-response') throw new Error('invalid SAML');
        return samlValidateImpl(body);
      }
    }
    return { SAML: FakeSAML, generateServiceProviderMetadata: () => '<xml>metadata</xml>' };
  }
  if (request === 'openid-client') {
    // Mock the v6 API surface sso.js uses: discovery → Configuration, then
    // buildAuthorizationUrl / authorizationCodeGrant / fetchUserInfo.
    async function discovery(server, clientId, metadata, clientAuth, options) {
      oidcDiscoveryCalls.push(String(server));
      return { __mockConfig: true, server: String(server) };
    }
    function buildAuthorizationUrl(config, params) {
      capturedCodeChallenge = params.code_challenge;
      const url = new URL('https://oidc.example.com/auth');
      url.searchParams.set('state', params.state);
      url.searchParams.set('code_challenge', params.code_challenge);
      return url;
    }
    async function authorizationCodeGrant(config, currentUrl, checks) {
      capturedCodeVerifier = checks.pkceCodeVerifier;
      if (oidcCallbackShouldFail) throw new Error('token exchange failed');
      // verify PKCE: challenge must be S256(verifier)
      const expected = crypto.createHash('sha256').update(checks.pkceCodeVerifier).digest('base64url');
      if (expected !== capturedCodeChallenge) throw new Error('PKCE mismatch');
      const code = currentUrl.searchParams.get('code');
      if (!code || code === 'bad-code') throw new Error('bad code');
      if (checks.expectedState !== currentUrl.searchParams.get('state')) throw new Error('state mismatch');
      return { access_token: 'fake' };
    }
    async function fetchUserInfo() {
      return { email: oidcUserInfoEmail, email_verified: oidcUserInfoVerified };
    }
    return {
      discovery,
      buildAuthorizationUrl,
      authorizationCodeGrant,
      fetchUserInfo,
      ClientSecretBasic: (secret) => ({ secret }),
      skipSubjectCheck: Symbol('skip-subject-check'),
      customFetch: Symbol('custom-fetch'),
      allowInsecureRequests: () => {},
    };
  }
  return originalLoad.apply(this, arguments);
};

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const models = require('../src/models');
const mlkem = require('../src/lib/mlkem');
const { createMlKem768 } = require('mlkem');
const { unwrapForRecipient } = require('../src/lib/recipient-wrap');

// Device-side ML-KEM keypair: the SSO JIT path stores no client keys, so the
// tests publish one through the normal POST /auth/keypair route to prove the
// provisioned workspace is key-ready.
async function makeKemKeyPair() {
  const kem = await createMlKem768();
  const [publicKey, privateKey] = kem.generateKeyPair();
  return {
    publicKeyHex: Buffer.from(publicKey).toString('hex'),
    privateKeyHex: Buffer.from(privateKey).toString('hex'),
  };
}

// workspace_keys stores the client convention {kemCt, iv, ct} hex with the GCM
// tag concatenated into ct; recipient-wrap wants base64 fields plus a tag.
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

async function makeWs(ownerId, id) {
  const { query: q } = require('../src/db');
  await q('INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1,$2,$3,$4)', [id, 'enc', ownerId, new Date().toISOString()]);
  await q('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)', [id, ownerId, 'owner', new Date().toISOString()]);
  await q('INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)', [`${ownerId}-sub-${id}`, ownerId, 'enterprise', 'active', 9999999, 0, new Date().toISOString()]);
}

async function createSsoConfig({ workspaceId, orgId, slug, protocol, allowedEmailDomains, idpSsoUrl, oidcIssuer }) {
  // encrypt fields via mlkem for realism
  let idpCertSealed = null, spPrivateKeySealed = null, oidcClientSecretSealed = null;
  if (protocol === 'saml') {
    idpCertSealed = await mlkem.encryptMetadata('-----BEGIN CERTIFICATE-----\nMIIB fake\n-----END CERTIFICATE-----');
    spPrivateKeySealed = await mlkem.encryptMetadata('-----BEGIN PRIVATE KEY-----\nMIIB fake\n-----END PRIVATE KEY-----');
  }
  if (protocol === 'oidc') {
    oidcClientSecretSealed = await mlkem.encryptMetadata('client-secret');
  }
  return models.SsoConfig.create({
    workspaceId: workspaceId ?? null, orgId: orgId ?? null, protocol, slug,
    idpEntityId: protocol === 'saml' ? 'https://idp.example.com' : null,
    idpSsoUrl: protocol === 'saml' ? (idpSsoUrl ?? 'https://idp.example.com/sso') : null,
    idpCertSealed,
    oidcIssuer: protocol === 'oidc' ? (oidcIssuer ?? 'https://oidc.example.com') : null,
    oidcClientId: protocol === 'oidc' ? 'client-id' : null,
    oidcClientSecretSealed,
    spCert: null, spPrivateKeySealed,
    allowedEmailDomains: allowedEmailDomains ?? 'example.com',
    createdAt: new Date(),
  });
}

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
});

test.after(async () => {
  Module._load = originalLoad;
  await close();
});

// ---- SAML ----

test('saml: happy JIT provisions and session set', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const ownerId = `owner-saml-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-saml-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  await createSsoConfig({ workspaceId: wsId, slug: `saml-${crypto.randomBytes(3).toString('hex')}`, protocol: 'saml', allowedEmailDomains: 'example.com' });
  const slug = (await models.SsoConfig.find({ workspaceId: wsId }).lean())[0].slug;
  samlValidateImpl = async () => ({ email: 'newuser@example.com', nameID: 'newuser@example.com' });
  const r = await app.inject({ method: 'POST', url: `/auth/sso/${slug}/acs`, headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' } });
  assert.equal(r.statusCode, 302);
  assert.match(r.headers.location, /\/complete\?code=/);
  const { createEmailHash } = require('../src/lib/crypto');
  const h = createEmailHash('newuser@example.com');
  const acct = await models.Account.findOne({ emailHmac: h }).lean();
  assert.ok(acct, 'JIT should create account');
});

test('saml: JIT provisioning completes the account-workspace lifecycle', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const ownerId = `owner-saml-lc-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-saml-lc-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `saml-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'example.com' });
  const email = `jit-lifecycle-${crypto.randomBytes(4).toString('hex')}@example.com`;
  samlValidateImpl = async () => ({ email, nameID: email });
  const { createEmailHash } = require('../src/lib/crypto');

  const r = await app.inject({ method: 'POST', url: `/auth/sso/${slug}/acs`, headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' } });
  assert.equal(r.statusCode, 302);
  const code = new URL(r.headers.location).searchParams.get('code');
  assert.ok(code, 'the completion page needs an exchange code');

  const account = await models.Account.findOne({ emailHmac: createEmailHash(email) }).lean();
  assert.ok(account, 'JIT should create the account');

  const workspaces = await models.Workspace.find({ ownerId: account.id }).lean();
  assert.equal(workspaces.length, 1, 'JIT must provision the personal workspace');
  assert.equal(workspaces[0].orgId ?? null, null, 'the JIT workspace is personal');
  const memberships = await models.WorkspaceMember.find({ accountId: account.id }).lean();
  assert.equal(memberships.length, 1, 'JIT must create the owner membership');
  assert.equal(memberships[0].workspaceId, workspaces[0].id);
  assert.equal(memberships[0].role, 'owner');
  const states = await query('SELECT workspace_id, status FROM sync_workspace_state WHERE workspace_id = $1', [workspaces[0].id]);
  assert.equal(states.rows.length, 1, 'JIT must seed sync state');
  assert.equal(states.rows[0].status, 'empty');
  assert.ok(await models.Subscription.findOne({ accountId: account.id }).lean(), 'JIT keeps the free subscription');

  // No device key exists at JIT time, so no envelope may exist either: the SSO
  // flow accepts no client-chosen key or workspace id.
  assert.equal(account.kemPublicKey ?? null, null, 'JIT must not invent a KEM key');
  const envelopesBefore = await query('SELECT 1 FROM workspace_keys WHERE user_id = $1', [account.id]);
  assert.equal(envelopesBefore.rows.length, 0);

  // Key-enabling state: the signing-in device publishes its KEM key through the
  // normal route and GET /workspaces mints the envelope for the JIT workspace.
  const keyPair = await makeKemKeyPair();
  const deviceId = `sso-jit-device-${crypto.randomBytes(3).toString('hex')}`;
  const exchange = await app.inject({
    method: 'POST',
    url: '/auth/sso/exchange',
    headers: { 'content-type': 'application/json', 'x-device-id': deviceId },
    payload: { code },
  });
  assert.equal(exchange.statusCode, 200, exchange.body);
  const token = exchange.json().token;

  // SSO sessions and refresh tokens carry sso provenance + config workspaceId.
  const { hashSessionId } = require('../src/lib/crypto');
  const { rows: ssoSessions } = await query(
    'SELECT auth_method, workspace_id FROM sessions WHERE account_id = $1',
    [account.id]
  );
  assert.ok(ssoSessions.length >= 1);
  for (const row of ssoSessions) {
    assert.equal(row.auth_method, 'sso');
    assert.equal(row.workspace_id, wsId);
  }
  const { rows: ssoRefresh } = await query(
    'SELECT auth_method, workspace_id FROM refresh_tokens WHERE id_hash = $1',
    [hashSessionId(exchange.json().refreshToken)]
  );
  assert.equal(ssoRefresh.length, 1);
  assert.equal(ssoRefresh[0].auth_method, 'sso');
  assert.equal(ssoRefresh[0].workspace_id, wsId);

  const keypairRes = await app.inject({
    method: 'POST',
    url: '/auth/keypair',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, 'x-device-id': deviceId },
    payload: { kemPublicKey: keyPair.publicKeyHex, deviceId },
  });
  assert.equal(keypairRes.statusCode, 200, keypairRes.body);

  const listRes = await app.inject({
    method: 'GET',
    url: '/workspaces',
    headers: { authorization: `Bearer ${token}`, 'x-device-id': deviceId },
  });
  assert.equal(listRes.statusCode, 200, listRes.body);

  const envelopes = await query('SELECT workspace_id, device_id, wrapped_key FROM workspace_keys WHERE user_id = $1 AND device_id = $2', [account.id, deviceId]);
  assert.equal(envelopes.rows.length, 1, 'the SSO device must receive its workspace-key envelope');
  assert.equal(envelopes.rows[0].workspace_id, workspaces[0].id);
  const workspaceKey = await unwrapForRecipient(keyPair.privateKeyHex, decodeClientEnvelope(JSON.parse(envelopes.rows[0].wrapped_key)));
  assert.match(workspaceKey, /^[0-9a-f]{64}$/i, 'the SSO device can recover the 32-byte workspace key');
});

test('oidc: JIT provisioning completes the account-workspace lifecycle', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  capturedCodeChallenge = null; capturedCodeVerifier = null;
  oidcUserInfoEmail = 'oidc-lifecycle@example.com'; oidcUserInfoVerified = true; oidcCallbackShouldFail = false;
  const ownerId = `owner-oidc-lc-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-oidc-lc-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `oidc-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'oidc', allowedEmailDomains: 'example.com' });
  const login = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
  assert.equal(login.statusCode, 301);
  const state = new URL(login.headers.location).searchParams.get('state');
  assert.ok(state);
  const cb = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code&state=${state}` });
  assert.equal(cb.statusCode, 302);
  assert.match(cb.headers.location, /\/complete\?code=/);

  const { createEmailHash } = require('../src/lib/crypto');
  const account = await models.Account.findOne({ emailHmac: createEmailHash('oidc-lifecycle@example.com') }).lean();
  assert.ok(account, 'JIT should create the account');
  assert.equal(account.emailVerified, true, 'verified OIDC email marks the JIT account verified');

  const workspaces = await models.Workspace.find({ ownerId: account.id }).lean();
  assert.equal(workspaces.length, 1, 'JIT must provision the personal workspace');
  const memberships = await models.WorkspaceMember.find({ accountId: account.id }).lean();
  assert.equal(memberships.length, 1, 'JIT must create the owner membership');
  assert.equal(memberships[0].role, 'owner');
  const states = await query('SELECT workspace_id, status FROM sync_workspace_state WHERE workspace_id = $1', [workspaces[0].id]);
  assert.equal(states.rows.length, 1, 'JIT must seed sync state');
  assert.equal(states.rows[0].status, 'empty');
  assert.ok(await models.Subscription.findOne({ accountId: account.id }).lean(), 'JIT keeps the free subscription');
});


test('saml: domain allowlist blocks', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const ownerId = `owner-saml2-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-saml2-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  await createSsoConfig({ workspaceId: wsId, slug: `saml-${crypto.randomBytes(3).toString('hex')}`, protocol: 'saml', allowedEmailDomains: 'allowed.com' });
  const slug = (await models.SsoConfig.find({ workspaceId: wsId }).lean())[0].slug;
  samlValidateImpl = async () => ({ email: 'intruder@evil.com', nameID: 'intruder@evil.com' });
  const r = await app.inject({ method: 'POST', url: `/auth/sso/${slug}/acs`, headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' } });
  assert.equal(r.statusCode, 403);
});

test('saml: validation failure returns 401', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const ownerId = `owner-saml3-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-saml3-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  await createSsoConfig({ workspaceId: wsId, slug: `saml-${crypto.randomBytes(3).toString('hex')}`, protocol: 'saml' });
  const slug = (await models.SsoConfig.find({ workspaceId: wsId }).lean())[0].slug;
  samlValidateImpl = async () => { throw new Error('sig invalid'); };
  const r = await app.inject({ method: 'POST', url: `/auth/sso/${slug}/acs`, headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' } });
  assert.equal(r.statusCode, 401);
});

test('saml: JIT links existing account when domain allowlisted', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const ownerId = `owner-saml4-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-saml4-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `saml-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'example.com' });
  // pre-create account
  const { createEmailHash } = require('../src/lib/crypto');
  const email = 'existing@example.com';
  const h = createEmailHash(email);
  await models.Account.create({ emailHmac: h, emailSealed: await mlkem.encryptMetadata(email), createdAt: new Date() });
  await models.Subscription.create({ accountId: (await models.Account.findOne({ emailHmac: h }).lean()).id, plan: 'free', status: 'active', storageQuotaBytes: 0, createdAt: new Date() });
  const countBefore = await models.Account.countDocuments({});
  samlValidateImpl = async () => ({ email, nameID: email });
  const r = await app.inject({ method: 'POST', url: `/auth/sso/${slug}/acs`, headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' } });
  assert.equal(r.statusCode, 302);
  const countAfter = await models.Account.countDocuments({});
  assert.equal(countAfter, countBefore, 'should link not duplicate');
  const linked = await models.Account.findOne({ emailHmac: h }).lean();
  assert.equal(linked.emailVerified, true, 'SSO login marks the linked verified email as verified');
});

test('saml: JIT fails closed when domain not allowlisted for existing account', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const ownerId = `owner-saml5-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-saml5-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `saml-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'allowed.com' });
  const { createEmailHash } = require('../src/lib/crypto');
  const email = 'victim@example.com';
  const h = createEmailHash(email);
  await models.Account.create({ emailHmac: h, emailSealed: await mlkem.encryptMetadata(email), createdAt: new Date() });
  samlValidateImpl = async () => ({ email, nameID: email });
  const r = await app.inject({ method: 'POST', url: `/auth/sso/${slug}/acs`, headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' } });
  assert.equal(r.statusCode, 403);
});

// ---- OIDC ----

test('oidc: happy flow with PKCE and JIT', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  capturedCodeChallenge = null; capturedCodeVerifier = null;
  oidcUserInfoEmail = 'oidc-new@example.com'; oidcUserInfoVerified = true; oidcCallbackShouldFail = false;
  const ownerId = `owner-oidc-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-oidc-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `oidc-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'oidc', allowedEmailDomains: 'example.com' });
  const login = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
  assert.equal(login.statusCode, 301);
  assert.ok(oidcDiscoveryCalls.includes('https://oidc.example.com/'), 'discovery runs against the configured issuer');
  const loc = login.headers.location;
  assert.match(loc, /oidc\.example\.com/);
  const state = new URL(loc).searchParams.get('state');
  assert.ok(state);
  // verify PKCE challenge is S256 of stored verifier
  const row = await models.SsoOidcState.findOne({ state }).lean();
  assert.ok(row);
  const expectedChallenge = crypto.createHash('sha256').update(row.codeVerifier).digest('base64url');
  assert.equal(capturedCodeChallenge, expectedChallenge);
  // callback
  const cb = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code&state=${state}` });
  assert.equal(cb.statusCode, 302);
  assert.match(cb.headers.location, /\/complete\?code=/);
  assert.equal(capturedCodeVerifier, row.codeVerifier, 'code_verifier must be forwarded to IdP');
  // state consumed
  const gone = await models.SsoOidcState.findOne({ state }).lean();
  assert.equal(gone, null);
  const { createEmailHash } = require('../src/lib/crypto');
  const acct = await models.Account.findOne({ emailHmac: createEmailHash('oidc-new@example.com') }).lean();
  assert.ok(acct);
});

test('oidc: domain allowlist blocks', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  oidcUserInfoEmail = 'bad@evil.com'; oidcUserInfoVerified = true; oidcCallbackShouldFail = false;
  const ownerId = `owner-oidc2-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-oidc2-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `oidc-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'oidc', allowedEmailDomains: 'allowed.com' });
  const login = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
  const state = new URL(login.headers.location).searchParams.get('state');
  const r = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code&state=${state}` });
  assert.equal(r.statusCode, 403);
});

test('oidc: email_verified false rejected', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  oidcUserInfoEmail = 'unverified@example.com'; oidcUserInfoVerified = false; oidcCallbackShouldFail = false;
  const ownerId = `owner-oidc3-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-oidc3-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `oidc-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'oidc', allowedEmailDomains: 'example.com' });
  const login = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
  const state = new URL(login.headers.location).searchParams.get('state');
  const r = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code&state=${state}` });
  assert.equal(r.statusCode, 403);
  assert.equal(r.json().error, 'email_not_verified');
});

test('oidc: missing state rejected', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const ownerId = `owner-oidc4-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-oidc4-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `oidc-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'oidc' });
  const r = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code` });
  assert.equal(r.statusCode, 400);
  assert.equal(r.json().error, 'missing_state');
});

test('oidc: invalid state rejected', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const ownerId = `owner-oidc5-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-oidc5-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `oidc-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'oidc' });
  const r = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code&state=not-a-state` });
  assert.equal(r.statusCode, 400);
  assert.equal(r.json().error, 'invalid_state');
});

test('oidc: reused state rejected (one-time)', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  oidcUserInfoEmail = 'reuse@example.com'; oidcUserInfoVerified = true; oidcCallbackShouldFail = false;
  const ownerId = `owner-oidc6-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-oidc6-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `oidc-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'oidc', allowedEmailDomains: 'example.com' });
  const login = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
  const state = new URL(login.headers.location).searchParams.get('state');
  const r1 = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code&state=${state}` });
  assert.equal(r1.statusCode, 302);
  const r2 = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code&state=${state}` });
  assert.equal(r2.statusCode, 400);
  assert.equal(r2.json().error, 'invalid_state');
});

test('oidc: expired state rejected', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  oidcUserInfoEmail = 'exp@example.com'; oidcUserInfoVerified = true; oidcCallbackShouldFail = false;
  const ownerId = `owner-oidc7-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-oidc7-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `oidc-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'oidc', allowedEmailDomains: 'example.com' });
  const login = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
  const state = new URL(login.headers.location).searchParams.get('state');
  // expire by moving createdAt back 11 minutes
  await query("UPDATE sso_oidc_states SET created_at = NOW() - INTERVAL '11 minutes' WHERE state = $1", [state]);
  const r = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code&state=${state}` });
  assert.equal(r.statusCode, 400);
  assert.equal(r.json().error, 'state_expired');
});

test('oidc: PKCE code_verifier mismatch rejected', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  oidcUserInfoEmail = 'pkce@example.com'; oidcUserInfoVerified = true; oidcCallbackShouldFail = false;
  const ownerId = `owner-oidc8-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-oidc8-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `oidc-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'oidc', allowedEmailDomains: 'example.com' });
  const login = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
  const state = new URL(login.headers.location).searchParams.get('state');
  // tamper stored verifier so challenge mismatches
  await query('UPDATE sso_oidc_states SET code_verifier = $1 WHERE state = $2', ['tampered-verifier-' + crypto.randomBytes(8).toString('hex'), state]);
  const r = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code&state=${state}` });
  assert.equal(r.statusCode, 401);
});

test('oidc: token exchange failure returns 401', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  oidcCallbackShouldFail = true;
  const ownerId = `owner-oidc9-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-oidc9-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `oidc-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'oidc', allowedEmailDomains: 'example.com' });
  const login = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
  const state = new URL(login.headers.location).searchParams.get('state');
  const r = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/oidc/callback?code=good-code&state=${state}` });
  assert.equal(r.statusCode, 401);
  oidcCallbackShouldFail = false;
});

test('saml: org-owned SSO config resolves org plan and JIT grants org + workspace memberships idempotently', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();

  const ownerId = `owner-org-sso-${crypto.randomBytes(3).toString('hex')}`;
  const orgId = `org-sso-${crypto.randomBytes(3).toString('hex')}`;
  const wsId = `ws-org-sso-${crypto.randomBytes(3).toString('hex')}`;
  const now = new Date().toISOString();
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, now, true]);
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)', [orgId, 'sealed', `slug-${orgId}`, now]);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [orgId, ownerId, now]);
  await query("INSERT INTO org_subscriptions (id, org_id, plan, status, seats, created_at) VALUES ($1,$2,'team','active',7,$3)", [`sub-${orgId}`, orgId, now]);
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1,$2,$3,$4,$5)', [wsId, '', ownerId, orgId, now]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [wsId, ownerId, now]);

  const slug = `saml-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'example.com' });

  // The owner has no personal subscription; plan gating must resolve the org's Team plan.
  const login = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
  assert.equal(login.statusCode, 301, login.body);

  const email = `org-jit-${crypto.randomBytes(4).toString('hex')}@example.com`;
  samlValidateImpl = async () => ({ email, nameID: email });
  for (let attempt = 0; attempt < 2; attempt++) {
    const res = await app.inject({ method: 'POST', url: `/auth/sso/${slug}/acs`, headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' } });
    assert.equal(res.statusCode, 302, res.body);
  }

  const { createEmailHash } = require('../src/lib/crypto');
  const account = await models.Account.findOne({ emailHmac: createEmailHash(email) }).lean();
  assert.ok(account, 'JIT should create the account');
  const orgMembers = await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, account.id]);
  assert.equal(orgMembers.rows.length, 1, 'exactly one org membership after repeat login');
  assert.equal(orgMembers.rows[0].role, 'member');
  const wsMembers = await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsId, account.id]);
  assert.equal(wsMembers.rows.length, 1, 'exactly one workspace membership after repeat login');
  assert.equal(wsMembers.rows[0].role, 'editor');
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM workspaces WHERE owner_id=$1', [account.id])).rows[0].c, 0,
    'an org SSO account does not get a duplicate personal workspace');
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM workspace_keys WHERE user_id=$1', [account.id])).rows[0].c, 0,
    'JIT must not invent workspace key envelopes without a client keypair');
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM org_keys WHERE user_id=$1', [account.id])).rows[0].c, 0,
    'JIT must not invent org key envelopes without a client keypair');
});

test('saml: org SSO linking an existing account preserves its personal workspace and adds org memberships', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();

  const ownerId = `owner-org-link-${crypto.randomBytes(3).toString('hex')}`;
  const orgId = `org-link-${crypto.randomBytes(3).toString('hex')}`;
  const wsId = `ws-org-link-${crypto.randomBytes(3).toString('hex')}`;
  const now = new Date().toISOString();
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, now, true]);
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)', [orgId, 'sealed', `slug-${orgId}`, now]);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [orgId, ownerId, now]);
  await query("INSERT INTO org_subscriptions (id, org_id, plan, status, seats, created_at) VALUES ($1,$2,'enterprise','active',1,$3)", [`sub-${orgId}`, orgId, now]);
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1,$2,$3,$4,$5)', [wsId, '', ownerId, orgId, now]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [wsId, ownerId, now]);

  const slug = `saml-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'example.com' });
  const { createEmailHash } = require('../src/lib/crypto');
  const email = `existing-org-${crypto.randomBytes(4).toString('hex')}@example.com`;
  const h = createEmailHash(email);
  const existing = await models.Account.create({ emailHmac: h, emailSealed: await mlkem.encryptMetadata(email), createdAt: new Date() });
  await models.Subscription.create({ accountId: existing.id, plan: 'free', status: 'active', storageQuotaBytes: 0, createdAt: new Date() });
  const personalId = `ws-personal-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1,$2,$3,$4)', [personalId, 'Personal', existing.id, now]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [personalId, existing.id, now]);

  samlValidateImpl = async () => ({ email, nameID: email });
  const res = await app.inject({ method: 'POST', url: `/auth/sso/${slug}/acs`, headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' } });
  assert.equal(res.statusCode, 302, res.body);

  assert.ok(await models.Workspace.findById(personalId).lean(), 'existing personal workspace must be preserved');
  assert.equal((await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, existing.id])).rows[0].role, 'member');
  assert.equal((await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsId, existing.id])).rows[0].role, 'editor');
});

test('saml: org SSO JIT enforces seat cap for new members but still lets existing members sign in', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();

  const ownerId = `owner-org-cap-${crypto.randomBytes(3).toString('hex')}`;
  const memberId = `member-org-cap-${crypto.randomBytes(3).toString('hex')}`;
  const orgId = `org-cap-sso-${crypto.randomBytes(3).toString('hex')}`;
  const wsId = `ws-org-cap-${crypto.randomBytes(3).toString('hex')}`;
  const now = new Date().toISOString();
  const memberEmail = `existing-member-${crypto.randomBytes(4).toString('hex')}@example.com`;
  const { createEmailHash } = require('../src/lib/crypto');

  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, now, true]);
  await query('INSERT INTO accounts (id, email_hmac, email_sealed, created_at, email_verified) VALUES ($1,$2,$3,$4,$5)',
    [memberId, createEmailHash(memberEmail), await mlkem.encryptMetadata(memberEmail), now, true]);
  await query("INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1,$2,'free','active',0,0,$3)",
    [`sub-${memberId}`, memberId, now]);
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)', [orgId, 'sealed', `slug-${orgId}`, now]);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [orgId, ownerId, now]);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'member',$3)", [orgId, memberId, now]);
  // 2 seats, both already occupied by owner + member.
  await query("INSERT INTO org_subscriptions (id, org_id, plan, status, seats, created_at) VALUES ($1,$2,'team','active',2,$3)", [`sub-${orgId}`, orgId, now]);
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1,$2,$3,$4,$5)', [wsId, '', ownerId, orgId, now]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [wsId, ownerId, now]);

  const slug = `saml-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'example.com' });
  assert.equal((await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` })).statusCode, 301);

  const newcomerEmail = `over-seat-${crypto.randomBytes(4).toString('hex')}@example.com`;
  samlValidateImpl = async () => ({ email: newcomerEmail, nameID: newcomerEmail });
  const denied = await app.inject({
    method: 'POST', url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(denied.statusCode, 403, denied.body);
  assert.equal(denied.json().error, 'seat_limit_reached');
  assert.equal(await models.Account.findOne({ emailHmac: createEmailHash(newcomerEmail) }).lean(), null,
    'a refused JIT admission must not leave an orphan account');
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM org_members WHERE org_id=$1', [orgId])).rows[0].c, 2);

  // The existing member already owns a seat, so signing in stays idempotent.
  samlValidateImpl = async () => ({ email: memberEmail, nameID: memberEmail });
  const allowed = await app.inject({
    method: 'POST', url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(allowed.statusCode, 302, allowed.body);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM org_members WHERE org_id=$1', [orgId])).rows[0].c, 2);
});

test('saml: SSO entitlement is enforced on ACS even when login was skipped', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();

  const ownerId = `owner-org-lapsed-${crypto.randomBytes(3).toString('hex')}`;
  const orgId = `org-lapsed-sso-${crypto.randomBytes(3).toString('hex')}`;
  const wsId = `ws-org-lapsed-${crypto.randomBytes(3).toString('hex')}`;
  const now = new Date().toISOString();
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, now, true]);
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)', [orgId, 'sealed', `slug-${orgId}`, now]);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [orgId, ownerId, now]);
  await query("INSERT INTO org_subscriptions (id, org_id, plan, status, seats, created_at) VALUES ($1,$2,'enterprise','active',5,$3)", [`sub-${orgId}`, orgId, now]);
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1,$2,$3,$4,$5)', [wsId, '', ownerId, orgId, now]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [wsId, ownerId, now]);

  const slug = `saml-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'example.com' });
  // Lapse the org plan after config creation; ACS must not provision anyway.
  await query("UPDATE org_subscriptions SET plan = 'free', status = 'expired' WHERE org_id = $1", [orgId]);

  const email = `lapsed-jit-${crypto.randomBytes(4).toString('hex')}@example.com`;
  samlValidateImpl = async () => ({ email, nameID: email });
  const { createEmailHash } = require('../src/lib/crypto');
  const res = await app.inject({
    method: 'POST', url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(res.statusCode, 403, res.body);
  assert.equal(res.json().error, 'forbidden');
  assert.equal(await models.Account.findOne({ emailHmac: createEmailHash(email) }).lean(), null);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM org_members WHERE org_id=$1 AND account_id <> $2', [orgId, ownerId])).rows[0].c, 0);
});

test('saml: ACS accepts application/x-www-form-urlencoded POST binding and reads RelayState from the form body', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const ownerId = `owner-form-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-form-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `saml-form-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'example.com' });

  const email = `form-${crypto.randomBytes(4).toString('hex')}@example.com`;
  let seenBody = null;
  samlValidateImpl = async (body) => {
    seenBody = body;
    return { email, nameID: email };
  };
  const form = new URLSearchParams({ SAMLResponse: 'valid-saml-token', RelayState: '/after-login' }).toString();
  const res = await app.inject({
    method: 'POST',
    url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: form,
  });
  assert.equal(res.statusCode, 302, res.body);
  assert.equal(seenBody.SAMLResponse, 'valid-saml-token');
  assert.equal(seenBody.RelayState, '/after-login');
  assert.match(res.headers.location, /^\/after-login\?code=/);
});

test('saml: RelayState redirect rejects backslashes, control chars, protocol-relative and off-origin targets', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const ownerId = `owner-redir-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, new Date().toISOString(), true]);
  const wsId = `ws-redir-${crypto.randomBytes(3).toString('hex')}`;
  await makeWs(ownerId, wsId);
  const slug = `saml-redir-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'example.com' });

  const email = `redir-${crypto.randomBytes(4).toString('hex')}@example.com`;
  samlValidateImpl = async () => ({ email, nameID: email });
  const fallback = `${process.env.APP_URL}/auth/sso/${slug}/complete`;

  const badTargets = [
    '/\\evil.com',
    '\\\\evil.com',
    '//evil.com',
    '///evil.com',
    'https://evil.com/phish',
    'javascript:alert(1)',
    '/ok\r\nLocation: https://evil.com',
    '/\tevil',
    ' /leading-space',
  ];
  for (const bad of badTargets) {
    const res = await app.inject({
      method: 'POST',
      url: `/auth/sso/${slug}/acs?RelayState=${encodeURIComponent(bad)}`,
      headers: { 'content-type': 'application/json' },
      payload: { SAMLResponse: 'valid-saml-token' },
    });
    assert.equal(res.statusCode, 302, `${JSON.stringify(bad)}: ${res.body}`);
    assert.ok(res.headers.location.startsWith(`${fallback}?code=`), `${JSON.stringify(bad)} redirected to ${res.headers.location}`);
  }

  const allowed = await app.inject({
    method: 'POST',
    url: `/auth/sso/${slug}/acs?RelayState=${encodeURIComponent('/workspace/notes')}`,
    headers: { 'content-type': 'application/json' },
    payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(allowed.statusCode, 302, allowed.body);
  assert.match(allowed.headers.location, /^\/workspace\/notes\?code=/);
});

test('saml: SCIM-deactivated org account cannot re-enter through SSO JIT until reactivated', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();
  const now = new Date().toISOString();
  const ownerId = `owner-scim-sso-${crypto.randomBytes(3).toString('hex')}`;
  const orgId = `org-scim-sso-${crypto.randomBytes(3).toString('hex')}`;
  const wsId = `ws-scim-sso-${crypto.randomBytes(3).toString('hex')}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)', [ownerId, `hmac-${ownerId}`, now, true]);
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)', [orgId, 'org-cipher', `slug-${orgId}`, now]);
  await query(
    "INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1,$2,'enterprise','active',50,0,0,$3)",
    [`sub-${orgId}`, orgId, now]
  );
  await query(
    "INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,'enc',$2,$3,TRUE,$4)",
    [wsId, ownerId, orgId, now]
  );
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [wsId, ownerId, now]);
  const slug = `saml-scim-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'example.com' });

  const email = `scim-sso-${crypto.randomBytes(4).toString('hex')}@example.com`;
  const { createEmailHash } = require('../src/lib/crypto');
  const existing = await models.Account.create({
    emailHmac: createEmailHash(email), emailSealed: 'e', emailVerified: true, passwordHash: '$2b$12$test', createdAt: new Date(),
  });
  await query('INSERT INTO scim_deprovisioned_users (org_id, account_id) VALUES ($1,$2)', [orgId, existing.id]);
  samlValidateImpl = async () => ({ email, nameID: email });

  // Even with the verified domain, a SCIM tombstone blocks JIT re-entry.
  const blocked = await app.inject({
    method: 'POST', url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(blocked.statusCode, 403, blocked.body);
  assert.equal(blocked.json().error, 'account_deprovisioned');
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, existing.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsId, existing.id])).rows[0].c, 0);

  // Explicit SCIM reactivation clears the tombstone, then normal SSO JIT works again.
  await query('DELETE FROM scim_deprovisioned_users WHERE org_id=$1 AND account_id=$2', [orgId, existing.id]);
  const allowed = await app.inject({
    method: 'POST', url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(allowed.statusCode, 302, allowed.body);
  assert.match(allowed.headers.location, /\/complete\?code=/);
  assert.equal((await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, existing.id])).rows[0].role, 'member');
  assert.equal((await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsId, existing.id])).rows[0].role, 'editor');
});

test('saml: SCIM-deprovisioned account is blocked from org SSO JIT until SCIM reactivation', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await cleanTestDb();

  const orgId = `org-sso-scim-${crypto.randomBytes(3).toString('hex')}`;
  const ownerId = `owner-sso-scim-${crypto.randomBytes(3).toString('hex')}`;
  const wsId = `ws-sso-scim-${crypto.randomBytes(3).toString('hex')}`;
  const email = `scim-sso-blocked-${crypto.randomBytes(4).toString('hex')}@example.com`;
  const { createEmailHash } = require('../src/lib/crypto');
  const salt = crypto.randomBytes(32).toString('hex');

  await query(
    "INSERT INTO accounts (id, email_hmac, created_at, email_verified, kdf_salt) VALUES ($1,$2,$3,true,$4)",
    [ownerId, createEmailHash(`owner-${email}`), new Date().toISOString(), salt]
  );
  await query(
    "INSERT INTO accounts (id, email_hmac, created_at, email_verified, kdf_salt) VALUES ($1,$2,$3,true,$4)",
    [`acct-${email}`, createEmailHash(email), new Date().toISOString(), salt]
  );
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, 'enc-org', `slug-${orgId}`, new Date().toISOString()]
  );
  await query(
    "INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1,$2,'enterprise','active',50,0,0,$3)",
    [`sub-${orgId}`, orgId, new Date().toISOString()]
  );
  await query(
    'INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, ownerId, 'owner', new Date().toISOString()]
  );
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,TRUE,$5)',
    [wsId, 'enc-ws', ownerId, orgId, new Date().toISOString()]
  );
  await query(
    "INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)",
    [wsId, ownerId, new Date().toISOString()]
  );
  const slug = `saml-scim-${crypto.randomBytes(3).toString('hex')}`;
  await createSsoConfig({ workspaceId: wsId, slug, protocol: 'saml', allowedEmailDomains: 'example.com' });
  const account = await models.Account.findOne({ emailHmac: createEmailHash(email) }).lean();
  assert.ok(account);

  // SCIM deprovision: no memberships remain and an org-scoped tombstone is recorded.
  await query('INSERT INTO scim_deprovisioned_users (org_id, account_id) VALUES ($1,$2)', [orgId, account.id]);
  samlValidateImpl = async () => ({ email, nameID: email });
  const blocked = await app.inject({
    method: 'POST',
    url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' },
    payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(blocked.statusCode, 403, blocked.body);
  assert.equal(blocked.json().error, 'account_deprovisioned');
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, account.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsId, account.id])).rows[0].c, 0);

  // SCIM reactivation clears the tombstone; SSO JIT can restore the org/workspace membership.
  await query('DELETE FROM scim_deprovisioned_users WHERE org_id=$1 AND account_id=$2', [orgId, account.id]);
  const allowed = await app.inject({
    method: 'POST',
    url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' },
    payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(allowed.statusCode, 302, allowed.body);
  assert.equal((await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, account.id])).rows[0].role, 'member');
  assert.equal((await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsId, account.id])).rows[0].role, 'editor');
});

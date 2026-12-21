'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const Module = require('node:module');

process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(__dirname, '..', 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(__dirname, '..', 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long-org-sso';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long-org-sso';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long-org-sso';
process.env.NOTE_HMAC_KEY = 'test-note-hmac-key-at-least-32-characters-long-org-sso';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';
process.env.APP_URL = 'http://localhost:3000';
process.env.ALLOWED_ORIGINS = 'http://localhost:3000';

let samlValidateImpl = async () => ({ email: 'org-sso-user@example.com', nameID: 'org-sso-user@example.com' });
const originalLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === '@node-saml/node-saml') {
    class FakeSAML {
      constructor(cfg) { this.cfg = cfg; }
      async getAuthorizeUrlAsync() { return 'https://idp.example.com/sso?SAMLRequest=fake'; }
      async validatePostResponseAsync() { return samlValidateImpl(); }
    }
    return { SAML: FakeSAML, generateServiceProviderMetadata: () => '<xml>metadata</xml>' };
  }
  if (request === 'openid-client') {
    return {
      discovery: async () => ({ __mockConfig: true }),
      buildAuthorizationUrl: () => new URL('https://oidc.example.com/auth'),
      authorizationCodeGrant: async () => ({ access_token: 'fake' }),
      fetchUserInfo: async () => ({ email: 'oidc@example.com', email_verified: true }),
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
const { register, authHeaders } = require('./helpers/factory');
const { buildApp } = require('../src/server');
const models = require('../src/models');
const { hashSessionId } = require('../src/lib/crypto');

const NOW = () => new Date().toISOString();
const uid = (p) => `${p}-${crypto.randomUUID().slice(0, 8)}`;

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => {
  Module._load = originalLoad;
  await close();
});

async function seedOrg(orgId, members, plan = 'team', seats = 7) {
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)', [orgId, 'org-cipher', `slug-${orgId}`, NOW()]);
  for (const [accountId, role] of members) {
    await query('INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)', [orgId, accountId, role, NOW()]);
  }
  await query(
    `INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
     VALUES ($1,$2,$3,'active',$4,0,0,$5)`,
    [crypto.randomUUID(), orgId, plan, seats, NOW()]
  );
}

test('org-scoped SSO CRUD enforces org owner/admin, plan gate, secret redaction and SSO bootstrap', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = uid('org-sso-crud');
  const otherOrgId = uid('org-sso-other');
  const proOrgId = uid('org-sso-pro');
  const owner = await register('team');
  const admin = await register('team');
  const member = await register('team');
  const outsider = await register('team');
  const otherOwner = await register('team');
  const proOwner = await register('pro');
  await seedOrg(orgId, [[owner.id, 'owner'], [admin.id, 'admin'], [member.id, 'member']]);
  await seedOrg(otherOrgId, [[otherOwner.id, 'owner']]);
  await seedOrg(proOrgId, [[proOwner.id, 'owner']], 'pro');

  const ownerH = await authHeaders(owner.id);
  const adminH = await authHeaders(admin.id);
  const memberH = await authHeaders(member.id);
  const outsiderH = await authHeaders(outsider.id);
  const otherOwnerH = await authHeaders(otherOwner.id);
  const proOwnerH = await authHeaders(proOwner.id);

  const slug = `saml-${crypto.randomUUID().slice(0, 8)}`;
  const create = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
    payload: {
      protocol: 'saml', slug, idpEntityId: 'https://idp.example.com', idpSsoUrl: 'https://idp.example.com/sso',
      idpCert: 'CERT-SECRET-XYZ', spPrivateKey: 'KEY-SECRET-XYZ', allowedEmailDomains: 'example.com',
    },
  });
  assert.equal(create.statusCode, 201, create.body);
  const created = create.json().config;
  assert.equal(created.orgId, orgId);
  assert.equal(created.workspaceId ?? null, null);
  assert.equal(created.protocol, 'saml');
  assert.equal(created.slug, slug);
  for (const secret of ['CERT-SECRET-XYZ', 'KEY-SECRET-XYZ', 'idpCertSealed', 'spPrivateKeySealed', 'idp_cert_sealed']) {
    assert.ok(!create.body.includes(secret), `create response must not leak ${secret}`);
  }
  const stored = (await query('SELECT idp_cert_sealed, sp_private_key_sealed FROM sso_configs WHERE id=$1', [created.id])).rows[0];
  assert.ok(stored.idp_cert_sealed && stored.idp_cert_sealed !== 'CERT-SECRET-XYZ');
  assert.ok(stored.sp_private_key_sealed && stored.sp_private_key_sealed !== 'KEY-SECRET-XYZ');

  const listAdmin = await app.inject({ method: 'GET', url: `/organizations/${orgId}/sso`, headers: adminH });
  assert.equal(listAdmin.statusCode, 200, listAdmin.body);
  assert.equal(listAdmin.json().configs.length, 1);
  assert.equal(listAdmin.json().configs[0].id, created.id);
  for (const secret of ['CERT-SECRET-XYZ', 'KEY-SECRET-XYZ', 'idpCertSealed', 'spPrivateKeySealed']) {
    assert.ok(!listAdmin.body.includes(secret));
  }
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/sso`, headers: memberH })).statusCode, 403);
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/sso`, headers: outsiderH })).statusCode, 403);
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/sso` })).statusCode, 401);

  const patch = await app.inject({
    method: 'PATCH', url: `/organizations/${orgId}/sso/${created.id}`, headers: adminH,
    payload: { allowedEmailDomains: 'new.example.com', idpCert: 'CERT-ROTATED-XYZ' },
  });
  assert.equal(patch.statusCode, 200, patch.body);
  assert.equal(patch.json().config.allowedEmailDomains, 'new.example.com');
  assert.ok(!patch.body.includes('CERT-ROTATED-XYZ'));
  const patchedStored = (await query('SELECT idp_cert_sealed FROM sso_configs WHERE id=$1', [created.id])).rows[0];
  assert.notEqual(patchedStored.idp_cert_sealed, stored.idp_cert_sealed);

  // Cross-org config ids 404.
  assert.equal((await app.inject({ method: 'PATCH', url: `/organizations/${otherOrgId}/sso/${created.id}`, headers: otherOwnerH, payload: { allowedEmailDomains: 'evil.example.com' } })).statusCode, 404);
  assert.equal((await app.inject({ method: 'DELETE', url: `/organizations/${otherOrgId}/sso/${created.id}`, headers: otherOwnerH })).statusCode, 404);

  // Plan gate for org SSO admin endpoints.
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${proOrgId}/sso`, headers: proOwnerH })).statusCode, 403);
  assert.equal((await app.inject({
    method: 'POST', url: `/organizations/${proOrgId}/sso`, headers: proOwnerH,
    payload: { protocol: 'saml', slug: `saml-${crypto.randomUUID().slice(0, 8)}` },
  })).statusCode, 403);

  // SSO bootstrap allowlist keeps org admins able to manage SSO under requireSso.
  await query(
    `INSERT INTO scope_policies (scope_type, scope_id, policy, revision, updated_by, updated_at)
     VALUES ('org', $1, $2::jsonb, 1, 'test', NOW())`,
    [orgId, JSON.stringify({ values: { 'security.requireSso': true }, locked: ['security.requireSso'] })]
  );
  const bootstrap = await app.inject({ method: 'GET', url: `/organizations/${orgId}/sso`, headers: adminH });
  assert.equal(bootstrap.statusCode, 200, bootstrap.body);
  assert.equal(bootstrap.json().configs.length, 1);
  await query('DELETE FROM scope_policies WHERE scope_type=$1 AND scope_id=$2', ['org', orgId]);

  const del = await app.inject({ method: 'DELETE', url: `/organizations/${orgId}/sso/${created.id}`, headers: adminH });
  assert.equal(del.statusCode, 200, del.body);
  assert.deepEqual(del.json(), { success: true });
  assert.equal((await app.inject({ method: 'DELETE', url: `/organizations/${orgId}/sso/${created.id}`, headers: adminH })).statusCode, 404);
  const empty = await app.inject({ method: 'GET', url: `/organizations/${orgId}/sso`, headers: ownerH });
  assert.equal(empty.json().configs.length, 0);
});

test('org-scoped SSO JIT joins org + default org workspace and sets SSO session workspace/provenance', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = uid('org-sso-jit');
  const defaultWs = uid('ws-sso-jit-default');
  const laterWs = uid('ws-sso-jit-later');
  const ownerId = `owner-${orgId}`;
  await query('INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4)',
    [ownerId, `hmac-${ownerId}`, NOW(), true]);
  await seedOrg(orgId, [[ownerId, 'owner']]);
  const earlier = new Date(Date.now() - 2000).toISOString();
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,TRUE,$5)', [defaultWs, '', ownerId, orgId, earlier]);
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,FALSE,$5)', [laterWs, '', ownerId, orgId, NOW()]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [defaultWs, ownerId, NOW()]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [laterWs, ownerId, NOW()]);

  const ownerH = await authHeaders(ownerId);
  const slug = `saml-${crypto.randomUUID().slice(0, 8)}`;
  const create = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
    payload: {
      protocol: 'saml', slug, idpEntityId: 'https://idp.example.com', idpSsoUrl: 'https://idp.example.com/sso',
      idpCert: 'CERT-JIT', spPrivateKey: 'KEY-JIT', allowedEmailDomains: 'example.com',
    },
  });
  assert.equal(create.statusCode, 201, create.body);
  assert.equal(create.json().config.workspaceId ?? null, null);

  // Org plan (Team) entitles SSO even though the owner has no personal subscription.
  const login = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
  assert.equal(login.statusCode, 301, login.body);

  const email = `jit-${crypto.randomUUID().slice(0, 8)}@example.com`;
  samlValidateImpl = async () => ({ email, nameID: email });
  for (let i = 0; i < 2; i++) {
    const acs = await app.inject({
      method: 'POST', url: `/auth/sso/${slug}/acs`,
      headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
    });
    assert.equal(acs.statusCode, 302, acs.body);
  }
  const code = new URL((await app.inject({
    method: 'POST', url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
  })).headers.location).searchParams.get('code');
  assert.ok(code);

  const account = await models.Account.findOne({ emailHmac: require('../src/lib/crypto').createEmailHash(email) }).lean();
  assert.ok(account, 'JIT account created');
  const orgMembers = await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, account.id]);
  assert.equal(orgMembers.rows.length, 1);
  assert.equal(orgMembers.rows[0].role, 'member');
  const defaultMembers = await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [defaultWs, account.id]);
  assert.equal(defaultMembers.rows.length, 1);
  assert.equal(defaultMembers.rows[0].role, 'editor');
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [laterWs, account.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM workspaces WHERE owner_id=$1', [account.id])).rows[0].c, 0, 'no duplicate personal workspace');
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM workspace_keys WHERE user_id=$1', [account.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM org_keys WHERE user_id=$1', [account.id])).rows[0].c, 0);

  const sessions = await query('SELECT auth_method, workspace_id FROM sessions WHERE account_id=$1', [account.id]);
  assert.ok(sessions.rows.length >= 1);
  for (const row of sessions.rows) {
    assert.equal(row.auth_method, 'sso');
    assert.equal(row.workspace_id, defaultWs);
  }

  const exchange = await app.inject({
    method: 'POST', url: '/auth/sso/exchange',
    headers: { 'content-type': 'application/json' }, payload: { code },
  });
  assert.equal(exchange.statusCode, 200, exchange.body);
  const refresh = await query('SELECT auth_method, workspace_id FROM refresh_tokens WHERE id_hash=$1',
    [hashSessionId(exchange.json().refreshToken)]);
  assert.equal(refresh.rows.length, 1);
  assert.equal(refresh.rows[0].auth_method, 'sso');
  assert.equal(refresh.rows[0].workspace_id, defaultWs);
  const exchangedSession = await query('SELECT auth_method, workspace_id FROM sessions WHERE id_hash=$1',
    [hashSessionId(exchange.json().sessionToken)]);
  assert.equal(exchangedSession.rows[0].auth_method, 'sso');
  assert.equal(exchangedSession.rows[0].workspace_id, defaultWs);
});

test('empty allowedEmailDomains allows existing org members/SSO accounts but denies outsiders and new accounts', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = uid('org-sso-empty-dom');
  const wsId = uid('ws-sso-empty-dom');
  const owner = await register('team');
  await seedOrg(orgId, [[owner.id, 'owner']], 'team', 5);
  const now = NOW();
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1,$2,$3,$4,$5)',
    [wsId, '', owner.id, orgId, now]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)",
    [wsId, owner.id, now]);
  const ownerH = await authHeaders(owner.id);
  const slug = `saml-${crypto.randomUUID().slice(0, 8)}`;
  const create = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
    payload: {
      protocol: 'saml', slug, idpSsoUrl: 'https://idp.example.com/sso',
      idpCert: 'CERT-EMPTY-DOMAIN', allowedEmailDomains: 'example.com',
    },
  });
  assert.equal(create.statusCode, 201, create.body);
  const configId = create.json().config.id;

  const { createEmailHash } = require('../src/lib/crypto');
  const memberEmail = `member-${crypto.randomUUID().slice(0, 8)}@example.com`;
  samlValidateImpl = async () => ({ email: memberEmail, nameID: memberEmail });
  const first = await app.inject({
    method: 'POST', url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(first.statusCode, 302, first.body);

  const clearDomains = await app.inject({
    method: 'PATCH', url: `/organizations/${orgId}/sso/${configId}`, headers: ownerH,
    payload: { allowedEmailDomains: null },
  });
  assert.equal(clearDomains.statusCode, 200, clearDomains.body);
  assert.equal(clearDomains.json().config.allowedEmailDomains, null);

  // Second login for the provisioned org member still works with empty domains.
  const second = await app.inject({
    method: 'POST', url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(second.statusCode, 302, second.body);

  // Existing non-member outsider is denied.
  const outsiderEmail = `outsider-${crypto.randomUUID().slice(0, 8)}@other.com`;
  await register('team', { email: outsiderEmail });
  samlValidateImpl = async () => ({ email: outsiderEmail, nameID: outsiderEmail });
  const outsider = await app.inject({
    method: 'POST', url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(outsider.statusCode, 403, outsider.body);

  // Brand-new account with empty domains is denied and not created.
  const newEmail = `newbie-${crypto.randomUUID().slice(0, 8)}@other.com`;
  samlValidateImpl = async () => ({ email: newEmail, nameID: newEmail });
  const newcomer = await app.inject({
    method: 'POST', url: `/auth/sso/${slug}/acs`,
    headers: { 'content-type': 'application/json' }, payload: { SAMLResponse: 'valid-saml-token' },
  });
  assert.equal(newcomer.statusCode, 403, newcomer.body);
  assert.equal(await models.Account.findOne({ emailHmac: createEmailHash(newEmail) }).lean(), null);
});

test('sso admin validates protocol/fields/domains/issuer, supports clear semantics and maps slug races to 409', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = uid('org-sso-validate');
  const owner = await register('team');
  await seedOrg(orgId, [[owner.id, 'owner']], 'team', 5);
  const ownerH = await authHeaders(owner.id);
  const baseSlug = `saml-${crypto.randomUUID().slice(0, 8)}`;
  const validSaml = {
    protocol: 'saml',
    slug: baseSlug,
    idpEntityId: 'https://idp.example.com',
    idpSsoUrl: 'https://idp.example.com/sso',
    idpCert: 'CERT-VALIDATE',
    spPrivateKey: 'KEY-VALIDATE',
    allowedEmailDomains: 'example.com, Example.org',
  };

  const invalidProtocol = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
    payload: { ...validSaml, protocol: 'ldap' },
  });
  assert.equal(invalidProtocol.statusCode, 400, invalidProtocol.body);
  assert.equal(invalidProtocol.json().error, 'bad_request');

  const missingSamlUrl = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
    payload: { ...validSaml, idpSsoUrl: undefined },
  });
  assert.equal(missingSamlUrl.statusCode, 400, missingSamlUrl.body);
  const missingSamlCert = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
    payload: { ...validSaml, idpCert: undefined },
  });
  assert.equal(missingSamlCert.statusCode, 400, missingSamlCert.body);

  const missingOidc = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
    payload: { protocol: 'oidc', slug: `oidc-${crypto.randomUUID().slice(0, 8)}`, oidcIssuer: 'http://localhost:9999' },
  });
  assert.equal(missingOidc.statusCode, 400, missingOidc.body);
  const badIssuer = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
    payload: {
      protocol: 'oidc', slug: `oidc-${crypto.randomUUID().slice(0, 8)}`,
      oidcIssuer: 'not-a-url', oidcClientId: 'cid', oidcClientSecret: 'csecret',
    },
  });
  assert.equal(badIssuer.statusCode, 400, badIssuer.body);

  for (const badDomains of [['example.com'], { a: 1 }, 'not a domain', '*.example.com', `${'a.com,'.repeat(400)}`]) {
    const res = await app.inject({
      method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
      payload: { ...validSaml, slug: `dom-${crypto.randomUUID().slice(0, 8)}`, allowedEmailDomains: badDomains },
    });
    assert.equal(res.statusCode, 400, `domains ${JSON.stringify(badDomains)}: ${res.body}`);
  }

  const create = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH, payload: validSaml,
  });
  assert.equal(create.statusCode, 201, create.body);
  const created = create.json().config;
  assert.equal(created.allowedEmailDomains, 'example.com,example.org');
  assert.equal(created.hasIdpCert, true);
  assert.equal(created.hasSpPrivateKey, true);

  const badPatchProtocol = await app.inject({
    method: 'PATCH', url: `/organizations/${orgId}/sso/${created.id}`, headers: ownerH,
    payload: { protocol: 'ldap' },
  });
  assert.equal(badPatchProtocol.statusCode, 400, badPatchProtocol.body);

  const badPatchIssuer = await app.inject({
    method: 'PATCH', url: `/organizations/${orgId}/sso/${created.id}`, headers: ownerH,
    payload: { oidcIssuer: 'https://exa mple.com' },
  });
  assert.equal(badPatchIssuer.statusCode, 400, badPatchIssuer.body);

  const switchMissing = await app.inject({
    method: 'PATCH', url: `/organizations/${orgId}/sso/${created.id}`, headers: ownerH,
    payload: { protocol: 'oidc' },
  });
  assert.equal(switchMissing.statusCode, 400, switchMissing.body);

  const clearRequired = await app.inject({
    method: 'PATCH', url: `/organizations/${orgId}/sso/${created.id}`, headers: ownerH,
    payload: { idpSsoUrl: null },
  });
  assert.equal(clearRequired.statusCode, 400, clearRequired.body);

  const clearOptional = await app.inject({
    method: 'PATCH', url: `/organizations/${orgId}/sso/${created.id}`, headers: ownerH,
    payload: { allowedEmailDomains: null, idpEntityId: '', spPrivateKey: null },
  });
  assert.equal(clearOptional.statusCode, 200, clearOptional.body);
  assert.equal(clearOptional.json().config.allowedEmailDomains, null);
  assert.equal(clearOptional.json().config.idpEntityId, null);
  assert.equal(clearOptional.json().config.hasSpPrivateKey, false);

  const switchOidc = await app.inject({
    method: 'PATCH', url: `/organizations/${orgId}/sso/${created.id}`, headers: ownerH,
    payload: {
      protocol: 'oidc',
      oidcIssuer: 'http://localhost:9999',
      oidcClientId: 'client-id',
      oidcClientSecret: 'client-secret',
    },
  });
  assert.equal(switchOidc.statusCode, 200, switchOidc.body);
  assert.equal(switchOidc.json().config.protocol, 'oidc');
  assert.equal(switchOidc.json().config.oidcIssuer, 'http://localhost:9999');
  assert.equal(switchOidc.json().config.hasOidcClientSecret, true);

  const clearRequiredSecret = await app.inject({
    method: 'PATCH', url: `/organizations/${orgId}/sso/${created.id}`, headers: ownerH,
    payload: { oidcClientSecret: null },
  });
  assert.equal(clearRequiredSecret.statusCode, 400, clearRequiredSecret.body);

  const otherSlug = `saml-${crypto.randomUUID().slice(0, 8)}`;
  const second = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
    payload: { ...validSaml, slug: otherSlug },
  });
  assert.equal(second.statusCode, 201, second.body);
  const slugConflict = await app.inject({
    method: 'PATCH', url: `/organizations/${orgId}/sso/${second.json().config.id}`, headers: ownerH,
    payload: { slug: baseSlug },
  });
  assert.equal(slugConflict.statusCode, 409, slugConflict.body);

  const originalCreate = models.SsoConfig.create;
  models.SsoConfig.create = async () => {
    const err = new Error('duplicate key value violates unique constraint "sso_configs_slug_key"');
    err.code = '23505';
    throw err;
  };
  try {
    const raced = await app.inject({
      method: 'POST', url: `/organizations/${orgId}/sso`, headers: ownerH,
      payload: { ...validSaml, slug: `race-${crypto.randomUUID().slice(0, 8)}` },
    });
    assert.equal(raced.statusCode, 409, raced.body);
    assert.equal(raced.json().error, 'conflict');
  } finally {
    models.SsoConfig.create = originalCreate;
  }
});

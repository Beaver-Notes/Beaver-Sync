'use strict';

// Manual org removal/leave must not be a one-way door for SSO JIT: the removed
// account is blocked for that org until an admin explicitly re-adds it (or the
// IdP reactivates it through SCIM). A block in one org never affects another.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('node:crypto');

const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long-reentry';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-reentry';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-reentry';
process.env.NOTE_HMAC_KEY = 'test-note-hmac-key-at-least-32-characters-reentry';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';
process.env.APP_URL = 'http://localhost:3000';
process.env.ALLOWED_ORIGINS = 'http://localhost:3000';

const Module = require('node:module');
const originalLoad = Module._load;
let samlValidateImpl = async () => ({ email: 'saml-user@example.com', nameID: 'saml-user@example.com' });

Module._load = function (request) {
  if (request === '@node-saml/node-saml') {
    class FakeSAML {
      constructor(cfg) { this.cfg = cfg; }
      async getAuthorizeUrlAsync() { return 'https://idp.example.com/sso'; }
      async validatePostResponseAsync(body) { return samlValidateImpl(body); }
    }
    return { SAML: FakeSAML, generateServiceProviderMetadata: () => '<xml>metadata</xml>' };
  }
  return originalLoad.apply(this, arguments);
};

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const { register, authHeaders } = require('./helpers/factory');
const models = require('../src/models');
const mlkem = require('../src/lib/mlkem');

const now = () => new Date().toISOString();

async function seedOrgWorkspace(orgId, ownerId, wsId) {
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, 'org-cipher', `slug-${orgId}`, now()]
  );
  await query(
    "INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1,$2,'enterprise','active',50,0,0,$3)",
    [`sub-${orgId}`, orgId, now()]
  );
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [orgId, ownerId, now()]);
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,TRUE,$5)',
    [wsId, 'ws-cipher', ownerId, orgId, now()]
  );
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [wsId, ownerId, now()]);
}

async function createSsoConfig({ orgId, slug }) {
  return models.SsoConfig.create({
    orgId,
    workspaceId: null,
    protocol: 'saml',
    slug,
    idpEntityId: 'https://idp.example.com',
    idpSsoUrl: 'https://idp.example.com/sso',
    idpCertSealed: await mlkem.encryptMetadata('-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----'),
    spPrivateKeySealed: await mlkem.encryptMetadata('-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----'),
    allowedEmailDomains: 'example.com',
    createdAt: new Date(),
  });
}

function ssoSlug(orgId) {
  return `reentry-${orgId}`;
}

async function ssoLogin(app, orgId, email) {
  samlValidateImpl = async () => ({ email, nameID: email });
  return app.inject({
    method: 'POST',
    url: `/auth/sso/${ssoSlug(orgId)}/acs`,
    headers: { 'content-type': 'application/json' },
    payload: { SAMLResponse: 'valid-saml-token' },
  });
}

async function blockRow(orgId, accountId) {
  const { rows } = await query('SELECT source FROM scim_deprovisioned_users WHERE org_id=$1 AND account_id=$2', [orgId, accountId]);
  return rows[0] ?? null;
}

test.before(async () => {
  await setupTestDb();
  await mlkem.init();
});
test.after(async () => {
  Module._load = originalLoad;
  await close();
});

test('manual removal blocks SSO JIT until an explicit admin re-add', async (t) => {
  await cleanTestDb();
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = `org-reentry-${crypto.randomBytes(3).toString('hex')}`;
  const wsId = `ws-reentry-${crypto.randomBytes(3).toString('hex')}`;
  const owner = await register('enterprise', { email: `owner-${crypto.randomUUID()}@test.example` });
  const targetEmail = `target-${crypto.randomUUID()}@example.com`;
  const target = await register('enterprise', { email: targetEmail });
  await query("UPDATE accounts SET kem_public_key='target-kem' WHERE id=$1", [target.id]);
  await seedOrgWorkspace(orgId, owner.id, wsId);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'member',$3)", [orgId, target.id, now()]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'editor',$3)", [wsId, target.id, now()]);
  await createSsoConfig({ orgId, slug: ssoSlug(orgId) });

  const ownerH = await authHeaders(owner.id);
  const removed = await app.inject({ method: 'DELETE', url: `/organizations/${orgId}/members/${target.id}`, headers: ownerH });
  assert.equal(removed.statusCode, 200, removed.body);
  assert.deepEqual(await blockRow(orgId, target.id), { source: 'manual' });

  // The IdP still asserts a valid identity: JIT must not silently re-enter.
  const blocked = await ssoLogin(app, orgId, targetEmail);
  assert.equal(blocked.statusCode, 403, blocked.body);
  assert.equal(blocked.json().error, 'account_deprovisioned');
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, target.id])).rows[0].c, 0);

  const added = await app.inject({
    method: 'POST', url: `/organizations/${orgId}/members`, headers: ownerH,
    payload: { accountId: target.id, role: 'member', wrappedKey: 'opaque' },
  });
  assert.equal(added.statusCode, 201, added.body);
  assert.equal(await blockRow(orgId, target.id), null);

  const allowed = await ssoLogin(app, orgId, targetEmail);
  assert.equal(allowed.statusCode, 302, allowed.body);
});

test('a block is scoped to its organization', async (t) => {
  await cleanTestDb();
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgA = `org-a-${crypto.randomBytes(3).toString('hex')}`;
  const orgB = `org-b-${crypto.randomBytes(3).toString('hex')}`;
  const owner = await register('enterprise', { email: `owner-${crypto.randomUUID()}@test.example` });
  const targetEmail = `scoped-${crypto.randomUUID()}@example.com`;
  const target = await register('enterprise', { email: targetEmail });
  await seedOrgWorkspace(orgA, owner.id, `ws-a-${crypto.randomBytes(3).toString('hex')}`);
  await seedOrgWorkspace(orgB, owner.id, `ws-b-${crypto.randomBytes(3).toString('hex')}`);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'member',$3)", [orgA, target.id, now()]);
  await createSsoConfig({ orgId: orgA, slug: ssoSlug(orgA) });
  await createSsoConfig({ orgId: orgB, slug: ssoSlug(orgB) });

  const ownerH = await authHeaders(owner.id);
  assert.equal((await app.inject({ method: 'DELETE', url: `/organizations/${orgA}/members/${target.id}`, headers: ownerH })).statusCode, 200);
  assert.deepEqual(await blockRow(orgA, target.id), { source: 'manual' });
  assert.equal(await blockRow(orgB, target.id), null);

  const blocked = await ssoLogin(app, orgA, targetEmail);
  assert.equal(blocked.statusCode, 403, blocked.body);

  const otherOrg = await ssoLogin(app, orgB, targetEmail);
  assert.equal(otherOrg.statusCode, 302, otherOrg.body);
  assert.deepEqual(await blockRow(orgA, target.id), { source: 'manual' });
});

test('leaving an organization also blocks SSO re-entry', async (t) => {
  await cleanTestDb();
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = `org-leave-${crypto.randomBytes(3).toString('hex')}`;
  const wsId = `ws-leave-${crypto.randomBytes(3).toString('hex')}`;
  const owner = await register('enterprise', { email: `owner-${crypto.randomUUID()}@test.example` });
  const leaverEmail = `leaver-${crypto.randomUUID()}@example.com`;
  const target = await register('enterprise', { email: leaverEmail });
  await seedOrgWorkspace(orgId, owner.id, wsId);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'member',$3)", [orgId, target.id, now()]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'editor',$3)", [wsId, target.id, now()]);
  await createSsoConfig({ orgId, slug: ssoSlug(orgId) });

  const targetH = await authHeaders(target.id);
  const left = await app.inject({ method: 'POST', url: `/organizations/${orgId}/leave`, headers: targetH });
  assert.equal(left.statusCode, 200, left.body);
  assert.deepEqual(await blockRow(orgId, target.id), { source: 'manual' });

  const blocked = await ssoLogin(app, orgId, leaverEmail);
  assert.equal(blocked.statusCode, 403, blocked.body);
  assert.equal(blocked.json().error, 'account_deprovisioned');
});

test('a pending account deletion blocks SSO JIT', async (t) => {
  await cleanTestDb();
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = `org-pending-${crypto.randomBytes(3).toString('hex')}`;
  const owner = await register('enterprise', { email: `owner-${crypto.randomUUID()}@test.example` });
  const pendingEmail = `pending-${crypto.randomUUID()}@example.com`;
  const target = await register('enterprise', { email: pendingEmail });
  await seedOrgWorkspace(orgId, owner.id, `ws-pending-${crypto.randomBytes(3).toString('hex')}`);
  await createSsoConfig({ orgId, slug: ssoSlug(orgId) });
  await query(
    "INSERT INTO account_deletions (account_id, requested_at, purge_after, plan, restore_token_hash, created_at) VALUES ($1,NOW(),NOW() + interval '30 days','{\"workspaceActions\":[]}'::jsonb,$2,NOW())",
    [target.id, 'b'.repeat(64)]
  );

  const blocked = await ssoLogin(app, orgId, pendingEmail);
  assert.equal(blocked.statusCode, 403, blocked.body);
  assert.equal(blocked.json().error, 'account_pending_deletion');
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, target.id])).rows[0].c, 0);
});

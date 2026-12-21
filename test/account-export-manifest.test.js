'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const { createSession } = require('../src/middleware/auth');
const { createEmailHash } = require('../src/lib/crypto');
const mlkem = require('../src/lib/mlkem');

function auth(token) {
  return { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
}

function collectKeys(value, keys = []) {
  if (Array.isArray(value)) {
    for (const item of value) collectKeys(item, keys);
  } else if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      keys.push(key);
      collectKeys(child, keys);
    }
  }
  return keys;
}

test.before(async () => { await setupTestDb(); });
test.after(async () => { await close(); });

test('export is a metadata manifest of the caller only', async (t) => {
  await cleanTestDb();
  await mlkem.init();
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const email = 'exporter@test.example';
  const emailSealed = await mlkem.encryptMetadata(email);
  const now = new Date().toISOString();
  await query(
    "INSERT INTO accounts (id, username, email_hmac, email_sealed, created_at, email_verified) VALUES ($1,$2,$3,$4,$5,true)",
    ['acct-export', 'exporter', createEmailHash(email), emailSealed, now]
  );
  await query(
    "INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at) VALUES ('sub-export','acct-export','pro','active',1000,0,$1)",
    [now]
  );
  await query("INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ('org-export','org-cipher','org-export',$1)", [now]);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ('org-export','acct-export','admin',$1)", [now]);
  await query("INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at) VALUES ('orgsub-export','org-export','team','active',5,0,0,$1)", [now]);
  await query("INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ('ws-export','ws-cipher','acct-export','org-export',TRUE,$1)", [now]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ('ws-export','acct-export','owner',$1)", [now]);

  // Another member's data must never leak into the caller's manifest.
  const otherEmail = 'other-member@test.example';
  await query(
    "INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ('acct-export-other',$1,$2,true)",
    [createEmailHash(otherEmail), now]
  );
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ('org-export','acct-export-other','member',$1)", [now]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ('ws-export','acct-export-other','viewer',$1)", [now]);

  const token = await createSession('acct-export', { headers: {} });
  const res = await app.inject({ method: 'GET', url: '/account/export', headers: auth(token) });
  assert.equal(res.statusCode, 200, res.body);
  const body = res.json();

  assert.deepEqual(Object.keys(body).sort(), ['generatedAt', 'organizations', 'profile', 'subscription', 'workspaces']);
  assert.deepEqual(body.profile, {
    id: 'acct-export',
    username: 'exporter',
    email,
    createdAt: body.profile.createdAt,
    avatarPath: '/accounts/acct-export/image',
  });
  assert.ok(body.profile.createdAt);
  assert.deepEqual(body.organizations, [{ id: 'org-export', nameEncrypted: 'org-cipher', role: 'admin', plan: 'team' }]);
  assert.deepEqual(body.workspaces, [{ id: 'ws-export', nameEncrypted: 'ws-cipher', role: 'owner', orgId: 'org-export', isDefault: true }]);
  assert.deepEqual(body.subscription, { plan: 'pro', status: 'active' });
  assert.ok(!Number.isNaN(Date.parse(body.generatedAt)));

  // No secrets, key material, tokens or other members' identities.
  const forbidden = new Set([
    'emailHmac', 'email_hmac', 'kemPublicKey', 'kem_public_key', 'passwordHash', 'password_hash',
    'wrappedKey', 'wrapped_key', 'token', 'tokens', 'restoreToken', 'commits', 'key', 'keys',
  ]);
  const leaked = collectKeys(body).filter((key) => forbidden.has(key));
  assert.deepEqual(leaked, []);
  const serialized = JSON.stringify(body);
  assert.equal(serialized.includes(otherEmail), false);
  assert.equal(serialized.includes(createEmailHash(otherEmail)), false);
});

test('export requires authentication', async (t) => {
  await cleanTestDb();
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const res = await app.inject({ method: 'GET', url: '/account/export' });
  assert.equal(res.statusCode, 401);
});

test('export is forbidden when organization policy disables it', async (t) => {
  await cleanTestDb();
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const now = new Date().toISOString();
  await query("INSERT INTO accounts (id, email_hmac, created_at, email_verified) VALUES ('acct-export-policy',$1,$2,true)", [createEmailHash('policy@test.example'), now]);
  await query("INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ('org-export-policy','o','o-policy',$1)", [now]);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ('org-export-policy','acct-export-policy','member',$1)", [now]);
  await query(
    "INSERT INTO scope_policies (scope_type, scope_id, policy, revision, updated_by, updated_at) VALUES ('org','org-export-policy',$1::jsonb,1,'test',$2)",
    [JSON.stringify({ values: { 'security.allowExport': false }, locked: [] }), now]
  );

  const token = await createSession('acct-export-policy', { headers: {} });
  const res = await app.inject({ method: 'GET', url: '/account/export', headers: auth(token) });
  assert.equal(res.statusCode, 403, res.body);
});

'use strict';

// Organisation parity with workspaces: optional emoji/colour, member usernames
// in the list, public keys for wrapping the org key, and add-only key envelopes.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.NOTE_HMAC_KEY = 'test-note-hmac-key-at-least-32-characters-long';
process.env.ENTERPRISE_MODE = 'false';
delete process.env.PLAN_OVERRIDE;

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { seedAccount, authHeaders } = require('./helpers/factory');
const { buildApp } = require('../src/server');

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
});

test.after(async () => {
  await close();
});

async function inject(app, headers, method, url, payload) {
  const opts = { method, url, headers };
  if (payload !== undefined) opts.payload = payload;
  return app.inject(opts);
}

async function seedOrg(orgId, role = 'owner') {
  const now = new Date().toISOString();
  const owner = `owner-${orgId}`;
  const member = `member-${orgId}`;
  const outsider = `outsider-${orgId}`;
  await seedAccount(owner, 'pk-owner');
  await seedAccount(member, 'pk-member');
  await seedAccount(outsider, 'pk-outsider');
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, 'sealed', `slug-${orgId}`, now]
  );
  await query(
    'INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, owner, 'owner', now]
  );
  if (role !== 'owner') {
    await query(
      'INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
      [orgId, member, role, now]
    );
  }
  return { owner, member, outsider };
}

test('owner decorates an organisation with the workspace emoji/colour rules', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = `org-deco-${crypto.randomUUID()}`;
  const { owner } = await seedOrg(orgId);
  const headers = await authHeaders(owner);

  const badEmoji = await inject(app, headers, 'PATCH', `/organizations/${orgId}`, { emoji: 'x' });
  assert.equal(badEmoji.statusCode, 400);
  const badColor = await inject(app, headers, 'PATCH', `/organizations/${orgId}`, { color: 'red' });
  assert.equal(badColor.statusCode, 400);

  const ok = await inject(app, headers, 'PATCH', `/organizations/${orgId}`, { emoji: '🏢', color: '#22C55E' });
  assert.equal(ok.statusCode, 200);

  const list = await inject(app, headers, 'GET', '/organizations');
  assert.equal(list.statusCode, 200);
  const org = list.json().find((o) => o.id === orgId);
  assert.equal(org.emoji, '🏢');
  assert.equal(org.color, '#22c55e');

  const one = await inject(app, headers, 'GET', `/organizations/${orgId}`);
  assert.equal(one.statusCode, 200);
  assert.equal(one.json().emoji, '🏢');
  assert.equal(one.json().color, '#22c55e');
});

test('members carry usernames; public keys expose who can receive the org key', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = `org-keys-${crypto.randomUUID()}`;
  const { owner, member, outsider } = await seedOrg(orgId, 'member');
  const headers = await authHeaders(owner);

  const members = await inject(app, headers, 'GET', `/organizations/${orgId}/members`);
  assert.equal(members.statusCode, 200);
  const rows = members.json();
  assert.equal(rows.find((m) => m.accountId === member).username, member);

  const keys = await inject(app, headers, 'GET', `/organizations/${orgId}/public-keys`);
  assert.equal(keys.statusCode, 200);
  const list = keys.json().members;
  assert.equal(list.length, 2);
  assert.deepEqual(
    list.map((m) => [m.userId, m.kemPublicKey, m.hasEnvelope]).sort(),
    [[owner, 'pk-owner', false], [member, 'pk-member', false]].sort()
  );

  const outsiderHeaders = await authHeaders(outsider);
  const denied = await inject(app, outsiderHeaders, 'GET', `/organizations/${orgId}/public-keys`);
  assert.equal(denied.statusCode, 403);
});

test('org-key envelopes are add-only and only admins may publish them', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = `org-env-${crypto.randomUUID()}`;
  const { owner, member } = await seedOrg(orgId, 'member');
  const headers = await authHeaders(owner);

  const first = await inject(app, headers, 'POST', `/organizations/${orgId}/keys`, {
    recipients: [
      { userId: owner, wrappedKey: 'wrapped-owner' },
      { userId: member, wrappedKey: 'wrapped-member' },
    ],
  });
  assert.equal(first.statusCode, 201);
  assert.equal(first.json().stored, 2);
  assert.equal(first.json().existing, false);

  // A second call never overwrites an existing envelope (no split/rotation).
  const again = await inject(app, headers, 'POST', `/organizations/${orgId}/keys`, {
    recipients: [{ userId: member, wrappedKey: 'attacker-replacement' }],
  });
  assert.equal(again.statusCode, 201);
  assert.equal(again.json().stored, 0);
  assert.equal(again.json().existing, true);
  const stored = (await query(
    'SELECT wrapped_key FROM org_keys WHERE org_id=$1 AND user_id=$2',
    [orgId, member]
  )).rows[0].wrapped_key;
  assert.equal(stored, 'wrapped-member');

  // A plain member is not an admin and cannot publish envelopes.
  const memberHeaders = await authHeaders(member);
  const denied = await inject(app, memberHeaders, 'POST', `/organizations/${orgId}/keys`, {
    recipients: [{ userId: owner, wrappedKey: 'x' }],
  });
  assert.equal(denied.statusCode, 403);

  // Targets must already belong to the organisation.
  const stray = await inject(app, headers, 'POST', `/organizations/${orgId}/keys`, {
    recipients: [{ userId: 'not-a-member', wrappedKey: 'x' }],
  });
  assert.equal(stray.statusCode, 404);
});

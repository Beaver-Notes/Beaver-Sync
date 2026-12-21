'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { register, authHeaders } = require('./helpers/factory');
const { buildApp } = require('../src/server');

const NOW = () => new Date().toISOString();

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await close(); });

function unique(prefix) {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
}

async function seedOrg(orgId, members, { plan = 'team', seats = 7 } = {}) {
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1, $2, $3, $4)',
    [orgId, 'org-name-ciphertext', `slug-${orgId}`, NOW()]
  );
  for (const [accountId, role] of members) {
    await query(
      'INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
      [orgId, accountId, role, NOW()]
    );
  }
  await query(
    `INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
     VALUES ($1, $2, $3, 'active', $4, 0, 0, $5)`,
    [crypto.randomUUID(), orgId, plan, seats, NOW()]
  );
}

async function seedWorkspace(wsId, ownerId, orgId, members = [], extra = {}) {
  await query(
    `INSERT INTO workspaces
       (id, name_encrypted, owner_id, org_id, vault_wrapped_keys, emoji, color, storage_used_bytes, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
    [
      wsId,
      extra.nameEncrypted ?? `cipher-${wsId}`,
      ownerId,
      orgId,
      extra.vaultWrappedKeys ?? null,
      extra.emoji ?? '📝',
      extra.color ?? '#22C55E',
      extra.storageUsedBytes ?? 123,
      NOW(),
    ]
  );
  for (const [accountId, role] of members) {
    await query(
      'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
      [wsId, accountId, role, NOW()]
    );
  }
}

test('GET /organizations/:id/workspaces returns org workspace metadata for members without key secrets or cross-org leaks', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const org1 = unique('org-ws1');
  const org2 = unique('org-ws2');
  const wsOrg1A = unique('ws-org1a');
  const wsOrg1B = unique('ws-org1b');
  const wsOrg2 = unique('ws-org2');
  const wsPersonal = unique('ws-personal');

  const owner = await register('team');
  const admin = await register('team');
  const member = await register('team');
  const outsider = await register('team');
  const owner2 = await register('team');

  await seedOrg(org1, [[owner.id, 'owner'], [admin.id, 'admin'], [member.id, 'member']]);
  await seedOrg(org2, [[owner2.id, 'owner']], { plan: 'enterprise', seats: 12 });

  await seedWorkspace(wsOrg1A, owner.id, org1, [
    [owner.id, 'owner'],
    [admin.id, 'admin'],
    [member.id, 'editor'],
  ], {
    nameEncrypted: 'alpha-name-ciphertext',
    vaultWrappedKeys: 'SEALED-VAULT-KEY-SECRET',
    emoji: '📝',
    color: '#3B82F6',
    storageUsedBytes: 456,
  });
  await seedWorkspace(wsOrg1B, owner.id, org1, [[owner.id, 'owner']], {
    nameEncrypted: 'beta-name-ciphertext',
    emoji: '📚',
    color: '#F59E0B',
    storageUsedBytes: 789,
  });
  await seedWorkspace(wsOrg2, owner2.id, org2, [[owner2.id, 'owner']], {
    nameEncrypted: 'other-org-workspace-ciphertext',
  });
  await seedWorkspace(wsPersonal, owner.id, null, [[owner.id, 'owner']], {
    nameEncrypted: 'personal-workspace-ciphertext',
  });

  // Key envelopes must never appear in the listing response.
  await query(
    `INSERT INTO workspace_keys (workspace_id, user_id, device_id, wrapped_key, created_at)
     VALUES ($1, $2, 'default', 'WRAPPED-WORKSPACE-KEY-SECRET', $3)`,
    [wsOrg1A, member.id, NOW()]
  );
  await query(
    'INSERT INTO org_keys (org_id, user_id, wrapped_key, created_at) VALUES ($1, $2, $3, $4)',
    [org1, owner.id, 'WRAPPED-ORG-KEY-SECRET', NOW()]
  );

  const memberHeaders = await authHeaders(member.id);
  const res = await app.inject({ method: 'GET', url: `/organizations/${org1}/workspaces`, headers: memberHeaders });
  assert.equal(res.statusCode, 200, res.body);
  const body = res.json();
  assert.equal(body.organizationId, org1);
  assert.equal(body.role, 'member');
  assert.deepEqual(body.subscription, { plan: 'team', status: 'active', seats: 7 });
  assert.equal(body.workspaces.length, 2);
  assert.deepEqual(new Set(body.workspaces.map((w) => w.id)), new Set([wsOrg1A, wsOrg1B]));

  const a = body.workspaces.find((w) => w.id === wsOrg1A);
  const b = body.workspaces.find((w) => w.id === wsOrg1B);
  assert.equal(a.nameEncrypted, 'alpha-name-ciphertext');
  assert.equal(a.name, 'alpha-name-ciphertext');
  assert.equal(a.emoji, '📝');
  assert.equal(a.color, '#3B82F6');
  assert.equal(a.role, 'editor');
  assert.equal(a.type, 'organization');
  assert.equal(a.memberCount, 3);
  assert.equal(Number(a.storageUsedBytes), 456);
  assert.deepEqual(a.subscription, { plan: 'team', status: 'active', seats: 7 });
  assert.ok(a.createdAt);

  // Org member who is not a member of this workspace gets metadata, role null.
  assert.equal(b.role, null);
  assert.equal(b.nameEncrypted, 'beta-name-ciphertext');
  assert.equal(b.memberCount, 1);

  for (const ws of body.workspaces) {
    assert.equal(ws.vaultWrappedKeys, undefined);
    assert.equal(ws.wrappedKey, undefined);
    assert.equal(ws.wrappedKeys, undefined);
    assert.equal(ws.ownerId, undefined);
  }
  for (const secret of ['SEALED-VAULT-KEY-SECRET', 'WRAPPED-WORKSPACE-KEY-SECRET', 'WRAPPED-ORG-KEY-SECRET', wsOrg2, wsPersonal]) {
    assert.ok(!res.body.includes(secret), `response must not include ${secret}`);
  }
  assert.ok(!res.body.includes('other-org-workspace-ciphertext'));
  assert.ok(!res.body.includes('personal-workspace-ciphertext'));

  // Owner fallback role works even if an owner membership row is absent.
  const ownerHeaders = await authHeaders(owner.id);
  const ownerRes = await app.inject({ method: 'GET', url: `/organizations/${org1}/workspaces`, headers: ownerHeaders });
  assert.equal(ownerRes.statusCode, 200, ownerRes.body);
  assert.equal(ownerRes.json().workspaces.find((w) => w.id === wsOrg1A).role, 'owner');
  assert.equal(ownerRes.json().workspaces.find((w) => w.id === wsOrg1B).role, 'owner');

  // Admin reads are allowed, consistent with GET /organizations/:id.
  const adminRes = await app.inject({
    method: 'GET',
    url: `/organizations/${org1}/workspaces`,
    headers: await authHeaders(admin.id),
  });
  assert.equal(adminRes.statusCode, 200, adminRes.body);
  assert.equal(adminRes.json().role, 'admin');

  // Cross-org isolation: outsiders and another org's owner are refused.
  for (const account of [outsider, owner2]) {
    const denied = await app.inject({
      method: 'GET',
      url: `/organizations/${org1}/workspaces`,
      headers: await authHeaders(account.id),
    });
    assert.equal(denied.statusCode, 403, denied.body);
    assert.equal(denied.json().error, 'not_org_member');
  }

  // Org 2 only lists its own workspace.
  const org2Res = await app.inject({
    method: 'GET',
    url: `/organizations/${org2}/workspaces`,
    headers: await authHeaders(owner2.id),
  });
  assert.equal(org2Res.statusCode, 200, org2Res.body);
  assert.deepEqual(org2Res.json().workspaces.map((w) => w.id), [wsOrg2]);
  assert.deepEqual(org2Res.json().subscription, { plan: 'enterprise', status: 'active', seats: 12 });
  assert.ok(!org2Res.body.includes(wsOrg1A));
  assert.ok(!org2Res.body.includes(wsOrg1B));

  // Missing org behaves like any non-membership.
  const missing = await app.inject({
    method: 'GET',
    url: `/organizations/${unique('missing-org')}/workspaces`,
    headers: ownerHeaders,
  });
  assert.equal(missing.statusCode, 403, missing.body);
});

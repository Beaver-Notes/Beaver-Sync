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
const models = require('../src/models');
const mlkem = require('../src/lib/mlkem');

const NOW = () => new Date().toISOString();

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await close(); });

async function seedWorkspace(wsId, ownerId, plan = 'team') {
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1, $2, $3, $4)',
    [wsId, 'name', ownerId, NOW()]
  );
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
    [wsId, ownerId, 'owner', NOW()]
  );
  if (plan) {
    await models.Subscription.updateOne({ accountId: ownerId }, { $set: { plan } });
  }
}

async function addMember(wsId, accountId, role) {
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
    [wsId, accountId, role, NOW()]
  );
}

async function waitForAudit(wsId, action, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const { rows } = await query(
      'SELECT id FROM audit_logs WHERE workspace_id = $1 AND action = $2 LIMIT 1',
      [wsId, action]
    );
    if (rows.length > 0) return rows[0];
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`Timed out waiting for audit event ${action}`);
}

test('workspace Activity is available to Team owners/admins, separate from the enterprise audit gate', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const wsId = `ws-activity-team-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('team');
  const admin = await register('team');
  const editor = await register('team');
  const viewer = await register('team');
  const outsider = await register('team');
  const target = await register('team');
  await models.Account.updateOne({ _id: owner.id }, { username: 'Maya' });
  await models.Account.updateOne({ _id: admin.id }, { username: 'Alex' });
  await models.Account.updateOne({ _id: target.id }, { username: 'Jordan' });
  await seedWorkspace(wsId, owner.id, 'team');
  await addMember(wsId, admin.id, 'admin');
  await addMember(wsId, editor.id, 'editor');
  await addMember(wsId, viewer.id, 'viewer');

  await models.AuditLog.create({
    id: crypto.randomUUID(),
    accountIdHash: 'a'.repeat(64),
    workspaceId: wsId,
    action: 'member_removed',
    metadataSealed: await mlkem.encryptMetadata(JSON.stringify({
      actorUsername: 'Maya',
      targetUserId: target.id,
      workspaceId: wsId,
      secret: 'sealed-secret',
    })),
    ipSubnet: '203.0.113.0/24',
    createdAt: NOW(),
  });
  for (const action of ['workspace_key_provisioned', 'yjs_push_batch']) {
    await models.AuditLog.create({
      id: crypto.randomUUID(),
      accountIdHash: 'b'.repeat(64),
      workspaceId: wsId,
      action,
      metadataSealed: await mlkem.encryptMetadata(JSON.stringify({ actorUsername: 'HiddenActor', secret: 'hidden-secret' })),
      ipSubnet: '198.51.100.0/24',
      createdAt: NOW(),
    });
  }

  const ownerRes = await app.inject({
    method: 'GET',
    url: `/workspaces/${wsId}/activity`,
    headers: await authHeaders(owner.id),
  });
  assert.equal(ownerRes.statusCode, 200, ownerRes.body);
  const { activity } = ownerRes.json();
  assert.equal(activity.length, 1, 'only everyday workspace events are returned');
  assert.equal(activity[0].event, 'member.removed');
  assert.equal(activity[0].description, 'Maya removed Jordan');
  assert.equal(activity[0].actorUsername, 'Maya');
  assert.equal(activity[0].targetUsername, 'Jordan');
  assert.ok(activity[0].createdAt);
  for (const forbidden of [wsId, target.id, owner.id, 'a'.repeat(64), '203.0.113', 'sealed-secret', 'HiddenActor', 'hidden-secret', 'member_removed', 'accountIdHash', 'ipSubnet', 'metadataSealed']) {
    assert.ok(!ownerRes.body.includes(forbidden), `activity must not expose ${forbidden}`);
  }

  const adminRes = await app.inject({
    method: 'GET',
    url: `/workspaces/${wsId}/activity`,
    headers: await authHeaders(admin.id),
  });
  assert.equal(adminRes.statusCode, 200, adminRes.body);
  assert.equal(adminRes.json().activity[0].description, 'Maya removed Jordan');

  for (const denied of [editor.id, viewer.id, outsider.id]) {
    const res = await app.inject({
      method: 'GET',
      url: `/workspaces/${wsId}/activity`,
      headers: await authHeaders(denied),
    });
    assert.equal(res.statusCode, 403, `expected 403, got ${res.statusCode}: ${res.body}`);
    assert.equal(res.json().activity, undefined);
    assert.ok(!res.body.includes('Jordan'));
  }

  // The enterprise Organisation Audit log stays owner-only and Enterprise-only.
  const auditRes = await app.inject({
    method: 'GET',
    url: `/audit?workspaceId=${wsId}`,
    headers: await authHeaders(owner.id),
  });
  assert.equal(auditRes.statusCode, 403, auditRes.body);
  const adminAuditRes = await app.inject({
    method: 'GET',
    url: `/audit?workspaceId=${wsId}`,
    headers: await authHeaders(admin.id),
  });
  assert.equal(adminAuditRes.statusCode, 403, adminAuditRes.body);
});

test('a workspace role change is recorded as a human-readable Activity event', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const wsId = `ws-activity-role-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('team');
  const target = await register('team');
  await models.Account.updateOne({ _id: owner.id }, { username: 'Maya' });
  await models.Account.updateOne({ _id: target.id }, { username: 'Jordan' });
  await seedWorkspace(wsId, owner.id, 'team');
  await addMember(wsId, target.id, 'viewer');

  const patch = await app.inject({
    method: 'PATCH',
    url: `/workspaces/${wsId}/members/${target.id}`,
    headers: await authHeaders(owner.id),
    payload: { role: 'admin' },
  });
  assert.equal(patch.statusCode, 200, patch.body);
  await waitForAudit(wsId, 'member_role_changed');

  const res = await app.inject({
    method: 'GET',
    url: `/workspaces/${wsId}/activity`,
    headers: await authHeaders(owner.id),
  });
  assert.equal(res.statusCode, 200, res.body);
  const entry = res.json().activity.find((item) => item.event === 'member.role_changed');
  assert.ok(entry, 'role change must appear in workspace Activity');
  assert.equal(entry.description, "Maya changed Jordan's role from Viewer to Admin");
  assert.equal(entry.role, 'admin');
  assert.equal(entry.previousRole, 'viewer');
  assert.equal(entry.actorUsername, 'Maya');
  assert.equal(entry.targetUsername, 'Jordan');
  assert.ok(!res.body.includes(target.id), 'activity must not expose raw account UUIDs');
});

test('workspace owner/admin can invite an admin; editors cannot grant admin', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const wsId = `ws-invite-admin-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('team');
  const admin = await register('team');
  const editor = await register('team');
  const target = await register('pro');
  const target2 = await register('pro');
  const target3 = await register('pro');
  await models.Account.updateOne({ _id: target.id }, { username: 'target-editor' });
  await models.Account.updateOne({ _id: target2.id }, { username: 'target-admin' });
  await models.Account.updateOne({ _id: target3.id }, { username: 'target-editor-admin' });
  await query('UPDATE accounts SET kem_public_key=$1 WHERE id=$2', ['target-admin-pub', target2.id]);
  await seedWorkspace(wsId, owner.id, 'team');
  await addMember(wsId, admin.id, 'admin');
  await addMember(wsId, editor.id, 'editor');

  const adminInvite = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/members`,
    headers: await authHeaders(admin.id),
    payload: { username: 'target-editor', role: 'editor' },
  });
  assert.equal(adminInvite.statusCode, 201, adminInvite.body);
  assert.equal(adminInvite.json().role, 'editor');

  const adminRoleInvite = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/members`,
    headers: await authHeaders(admin.id),
    payload: { username: 'target-admin', role: 'admin' },
  });
  assert.equal(adminRoleInvite.statusCode, 201, adminRoleInvite.body);
  assert.equal(adminRoleInvite.json().role, 'admin');
  const stored = await query('SELECT role FROM workspace_invites WHERE workspace_id=$1 ORDER BY created_at DESC', [wsId]);
  assert.ok(stored.rows.some((row) => row.role === 'admin'), 'admin invite role must persist');

  const join = await app.inject({
    method: 'POST',
    url: `/workspaces/join/${adminRoleInvite.json().token}`,
    headers: await authHeaders(target2.id),
  });
  assert.equal(join.statusCode, 200, join.body);
  assert.equal(join.json().role, 'admin');
  const membership = await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsId, target2.id]);
  assert.equal(membership.rows[0]?.role, 'admin');

  const escalated = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/members`,
    headers: await authHeaders(editor.id),
    payload: { username: 'target-editor-admin', role: 'admin' },
  });
  assert.equal(escalated.statusCode, 403, escalated.body);
  assert.equal(escalated.json().error, 'forbidden');
});

test('adding an org member directly also grants the default org workspace as editor', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = `org-direct-${crypto.randomUUID().slice(0, 8)}`;
  const defaultWs = `ws-direct-default-${crypto.randomUUID().slice(0, 8)}`;
  const laterWs = `ws-direct-later-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('team');
  const newcomer = await register('pro');
  await query('UPDATE accounts SET kem_public_key=$1 WHERE id=$2', ['newcomer-pub', newcomer.id]);
  await models.Organization.create({ id: orgId, nameEncrypted: 'e', slug: `slug-${orgId}`, createdAt: new Date() });
  await models.OrgMember.create({ orgId, accountId: owner.id, role: 'owner', createdAt: new Date() });
  await models.OrgSubscription.create({ id: crypto.randomUUID(), orgId, plan: 'team', status: 'active', seats: 1, createdAt: new Date() });
  const earlier = new Date(Date.now() - 1000).toISOString();
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,TRUE,$5)', [defaultWs, '', owner.id, orgId, earlier]);
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,FALSE,$5)', [laterWs, '', owner.id, orgId, NOW()]);
  for (const ws of [defaultWs, laterWs]) {
    await addMember(ws, owner.id, 'owner');
  }

  const res = await app.inject({
    method: 'POST',
    url: `/organizations/${orgId}/members`,
    headers: await authHeaders(owner.id),
    payload: { accountId: newcomer.id, role: 'member', wrappedKey: 'wk' },
  });
  assert.equal(res.statusCode, 201, res.body);
  const row = (await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [defaultWs, newcomer.id])).rows[0];
  assert.equal(row?.role, 'editor', 'direct org add joins the default workspace as editor');
  const later = (await query('SELECT COUNT(*)::int AS c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [laterWs, newcomer.id])).rows[0].c;
  assert.equal(later, 0, 'non-default org workspaces are not auto-joined');
});

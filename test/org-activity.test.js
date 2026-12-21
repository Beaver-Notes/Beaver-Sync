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
const uid = (p) => `${p}-${crypto.randomUUID().slice(0, 8)}`;

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await close(); });

async function seedOrg(orgId, members) {
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)', [orgId, 'org-cipher', `slug-${orgId}`, NOW()]);
  for (const [accountId, role] of members) {
    await query('INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)', [orgId, accountId, role, NOW()]);
  }
  await query(
    `INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
     VALUES ($1,$2,'team','active',5,0,0,$3)`,
    [crypto.randomUUID(), orgId, NOW()]
  );
}

async function seedWs(wsId, ownerId, orgId, name) {
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1,$2,$3,$4,$5)',
    [wsId, name, ownerId, orgId, NOW()]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)",
    [wsId, ownerId, NOW()]);
}

test('GET /organizations/:id/activity returns sanitized cross-workspace activity for org owner/admin', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = uid('org-activity');
  const otherOrgId = uid('org-activity-other');
  const ws1 = uid('ws-org-act1');
  const ws2 = uid('ws-org-act2');
  const wsOther = uid('ws-org-act-other');
  const owner = await register('team');
  const admin = await register('team');
  const member = await register('team');
  const outsider = await register('team');
  const otherOwner = await register('team');
  const target = await register('team');
  await models.Account.updateOne({ _id: owner.id }, { username: 'Maya' });
  await models.Account.updateOne({ _id: admin.id }, { username: 'Alex' });
  await models.Account.updateOne({ _id: target.id }, { username: 'Jordan' });
  await seedOrg(orgId, [[owner.id, 'owner'], [admin.id, 'admin'], [member.id, 'member']]);
  await seedOrg(otherOrgId, [[otherOwner.id, 'owner']]);
  await seedWs(ws1, owner.id, orgId, 'alpha-cipher');
  await seedWs(ws2, owner.id, orgId, 'beta-cipher');
  await seedWs(wsOther, otherOwner.id, otherOrgId, 'other-cipher');

  const now = Date.now();
  const oldIso = new Date(now - 3600_000).toISOString();
  await models.AuditLog.create({
    id: crypto.randomUUID(),
    accountIdHash: 'a'.repeat(64),
    workspaceId: ws1,
    action: 'member_role_changed',
    metadataSealed: await mlkem.encryptMetadata(JSON.stringify({
      actorUsername: 'Maya', targetUserId: target.id, role: 'admin', previousRole: 'viewer',
      secret: 'sealed-secret', noteTitle: 'TOPSECRET-TITLE',
    })),
    ipSubnet: '203.0.113.0/24',
    createdAt: oldIso,
  });
  await models.AuditLog.create({
    id: crypto.randomUUID(),
    accountIdHash: 'b'.repeat(64),
    workspaceId: ws2,
    action: 'note_edited',
    metadataSealed: await mlkem.encryptMetadata(JSON.stringify({
      actorUsername: 'Alex', noteTitle: 'TOPSECRET-TITLE', noteContent: 'private note body',
    })),
    ipSubnet: '198.51.100.0/24',
    createdAt: new Date().toISOString(),
  });
  await models.AuditLog.create({
    id: crypto.randomUUID(),
    accountIdHash: 'c'.repeat(64),
    workspaceId: ws1,
    action: 'yjs_push_batch',
    metadataSealed: await mlkem.encryptMetadata(JSON.stringify({ actorUsername: 'HiddenActor', secret: 'hidden-secret' })),
    ipSubnet: '192.0.2.0/24',
    createdAt: new Date().toISOString(),
  });
  await models.AuditLog.create({
    id: crypto.randomUUID(),
    accountIdHash: 'd'.repeat(64),
    workspaceId: wsOther,
    action: 'workspace_renamed',
    metadataSealed: await mlkem.encryptMetadata(JSON.stringify({ actorUsername: 'OtherOwner' })),
    ipSubnet: '192.0.2.0/24',
    createdAt: new Date().toISOString(),
  });

  const ownerH = await authHeaders(owner.id);
  const adminH = await authHeaders(admin.id);
  const memberH = await authHeaders(member.id);
  const outsiderH = await authHeaders(outsider.id);

  const denied = await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity`, headers: memberH });
  assert.equal(denied.statusCode, 403, denied.body);
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity`, headers: outsiderH })).statusCode, 403);

  const res = await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity`, headers: ownerH });
  assert.equal(res.statusCode, 200, res.body);
  const { activity } = res.json();
  assert.equal(activity.length, 2, res.body);
  const roleEvent = activity.find((e) => e.event === 'member.role_changed');
  assert.ok(roleEvent);
  assert.equal(roleEvent.action, 'member_role_changed');
  assert.equal(roleEvent.description, "Maya changed Jordan's role from Viewer to Admin");
  assert.equal(roleEvent.actorUsername, 'Maya');
  assert.equal(roleEvent.targetUsername, 'Jordan');
  assert.equal(roleEvent.workspaceId, ws1);
  assert.equal(roleEvent.workspaceName, undefined, 'ciphertext must not be returned as workspaceName');
  assert.ok(roleEvent.createdAt);
  assert.deepEqual(roleEvent.changes, { role: { before: 'viewer', after: 'admin' } });
  const noteEvent = activity.find((e) => e.event === 'note.edited');
  assert.ok(noteEvent);
  assert.equal(noteEvent.workspaceId, ws2);
  assert.equal(noteEvent.workspaceName, undefined, 'ciphertext must not be returned as workspaceName');
  assert.equal(noteEvent.description, 'Alex edited a note');

  for (const forbidden of [target.id, owner.id, admin.id, 'a'.repeat(64), 'b'.repeat(64), '203.0.113', '198.51.100',
    'sealed-secret', 'TOPSECRET-TITLE', 'private note body', 'HiddenActor', 'hidden-secret', 'yjs_push_batch',
    'OtherOwner', 'other-cipher', 'alpha-cipher', 'beta-cipher', 'workspaceName', wsOther, 'accountIdHash', 'ipSubnet', 'metadataSealed']) {
    assert.ok(!res.body.includes(forbidden), `org activity must not expose ${forbidden}`);
  }

  const adminRes = await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity`, headers: adminH });
  assert.equal(adminRes.statusCode, 200, adminRes.body);
  assert.equal(adminRes.json().activity.length, 2);

  // Filters.
  const byWs = await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity?workspaceId=${ws2}`, headers: ownerH });
  assert.equal(byWs.statusCode, 200, byWs.body);
  assert.equal(byWs.json().activity.length, 1);
  assert.equal(byWs.json().activity[0].workspaceId, ws2);

  const crossOrgWs = await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity?workspaceId=${wsOther}`, headers: ownerH });
  assert.equal(crossOrgWs.statusCode, 404, crossOrgWs.body);

  const byAction = await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity?type=member_role_changed`, headers: ownerH });
  assert.equal(byAction.statusCode, 200, byAction.body);
  assert.equal(byAction.json().activity.length, 1);
  assert.equal(byAction.json().activity[0].event, 'member.role_changed');
  const byEvent = await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity?type=note.edited`, headers: ownerH });
  assert.equal(byEvent.statusCode, 200, byEvent.body);
  assert.equal(byEvent.json().activity.length, 1);
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity?type=nope`, headers: ownerH })).statusCode, 400);

  const sinceFuture = await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity?since=${encodeURIComponent(new Date(Date.now() + 60_000).toISOString())}`, headers: ownerH });
  assert.equal(sinceFuture.statusCode, 200, sinceFuture.body);
  assert.equal(sinceFuture.json().activity.length, 0);
  const sinceOld = await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity?since=${encodeURIComponent(new Date(now - 7200_000).toISOString())}`, headers: ownerH });
  assert.equal(sinceOld.json().activity.length, 2);
  for (const bad of ['not-a-date']) {
    assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity?since=${encodeURIComponent(bad)}`, headers: ownerH })).statusCode, 400);
  }
  const limited = await app.inject({ method: 'GET', url: `/organizations/${orgId}/activity?limit=1`, headers: ownerH });
  assert.equal(limited.statusCode, 200, limited.body);
  assert.equal(limited.json().activity.length, 1);

  // Enterprise /audit?orgId stays Enterprise-owner-only and untouched.
  const auditRes = await app.inject({ method: 'GET', url: `/audit?orgId=${orgId}`, headers: ownerH });
  assert.equal(auditRes.statusCode, 403, auditRes.body);

  // Workspace activity remains available to workspace owners/admins independent of Enterprise.
  const wsActivity = await app.inject({ method: 'GET', url: `/workspaces/${ws1}/activity`, headers: ownerH });
  assert.equal(wsActivity.statusCode, 200, wsActivity.body);
  assert.equal(wsActivity.json().activity.length, 1);
  assert.equal(wsActivity.json().activity[0].event, 'member.role_changed');
  assert.ok(!wsActivity.body.includes(ws1), 'workspace activity keeps its safe shape without raw workspace ids');
});

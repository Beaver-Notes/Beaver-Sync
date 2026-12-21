'use strict';

// Authorization for the enterprise audit log. admin.js is the owner-scoped
// surface for the same rows; /audit must agree with it, and must resolve the
// plan the same way (org-first) or an owner whose Enterprise plan lives on the
// org is refused because their personal subscription is free.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
// These fixtures sign in with password credentials, which are opt-in (S-15).
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { register, authHeaders } = require('./helpers/factory');
const { buildApp } = require('../src/server');
const models = require('../src/models');

const NOW = () => new Date().toISOString();

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await close(); });

async function seedEnterpriseWorkspace(wsId, ownerId) {
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1, $2, $3, $4)',
    [wsId, 'name', ownerId, NOW()]
  );
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
    [wsId, ownerId, 'owner', NOW()]
  );
}

async function addMember(wsId, accountId, role) {
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
    [wsId, accountId, role, NOW()]
  );
}

async function seedAuditLog(wsId) {
  const mlkem = require('../src/lib/mlkem');
  await models.AuditLog.create({
    id: crypto.randomUUID(),
    accountIdHash: 'hash-of-someone',
    workspaceId: wsId,
    action: 'member_removed',
    metadataSealed: await mlkem.encryptMetadata(JSON.stringify({ targetId: 'acct-victim' })),
    ipSubnet: '203.0.113.0/24',
    createdAt: NOW(),
  });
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

async function getAudit(app, accountId, wsId) {
  const headers = await authHeaders(accountId);
  return app.inject({
    method: 'GET',
    url: `/audit?workspaceId=${wsId}`,
    headers,
  });
}

test('a viewer collaborator cannot read the audit log', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const wsId = `ws-audit-viewer-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('enterprise');
  const viewer = await register('enterprise');
  await seedEnterpriseWorkspace(wsId, owner.id);
  await addMember(wsId, viewer.id, 'viewer');
  await seedAuditLog(wsId);

  const res = await getAudit(app, viewer.id, wsId);
  assert.equal(res.statusCode, 403, res.body);
  assert.equal(res.json().logs, undefined, 'a viewer must not receive audit rows');
});

test('an editor collaborator cannot read the audit log', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const wsId = `ws-audit-editor-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('enterprise');
  const editor = await register('enterprise');
  await seedEnterpriseWorkspace(wsId, owner.id);
  await addMember(wsId, editor.id, 'editor');
  await seedAuditLog(wsId);

  const res = await getAudit(app, editor.id, wsId);
  assert.equal(res.statusCode, 403, res.body);
});

test('the workspace owner reads the audit log and its decrypted metadata', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const wsId = `ws-audit-owner-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('enterprise');
  await seedEnterpriseWorkspace(wsId, owner.id);
  await seedAuditLog(wsId);

  const res = await getAudit(app, owner.id, wsId);
  assert.equal(res.statusCode, 200, res.body);
  const log = res.json().logs[0];
  assert.equal(log.action, 'member_removed');
  assert.equal(log.ipSubnet, '203.0.113.0/24');
  assert.deepEqual(log.metadata, { targetId: 'acct-victim' });
  assert.equal(log.metadataSealed, undefined);
  assert.equal(log.accountIdHash, 'hash-of-someone');
  assert.equal(log.actorUsername, null, 'hash-only rows cannot be resolved to a username');
  assert.equal(log.actorName, null);
});

test('the plan is resolved org-first: an org Enterprise plan satisfies the gate', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const wsId = `ws-audit-orgplan-${crypto.randomUUID().slice(0, 8)}`;
  const orgId = `org-audit-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('free');   // personal plan stays free on purpose
  await seedEnterpriseWorkspace(wsId, owner.id);
  await models.Organization.create({ id: orgId, nameEncrypted: 'e', slug: `slug-${orgId}`, createdAt: new Date() });
  await models.OrgMember.create({ orgId, accountId: owner.id, role: 'owner', createdAt: new Date() });
  await models.OrgSubscription.create({ id: crypto.randomUUID(), orgId, plan: 'enterprise', status: 'active', seats: 1, createdAt: new Date() });
  await query('UPDATE workspaces SET org_id = $1 WHERE id = $2', [orgId, wsId]);
  await seedAuditLog(wsId);

  const res = await getAudit(app, owner.id, wsId);
  assert.equal(res.statusCode, 200, res.body);
  assert.equal(res.json().logs.length, 1);
});

test('a Team plan is still refused: the audit flag is enterprise-only', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const wsId = `ws-audit-team-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('team');
  await seedEnterpriseWorkspace(wsId, owner.id);
  await seedAuditLog(wsId);

  const res = await getAudit(app, owner.id, wsId);
  assert.equal(res.statusCode, 403, res.body);
});

test('new audit rows expose the actor username without emails or sealed data', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const wsId = `ws-audit-actor-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('enterprise', { email: 'owner-secret@test.example' });
  const target = await register('enterprise', { email: 'target-secret@test.example' });
  await seedEnterpriseWorkspace(wsId, owner.id);
  await addMember(wsId, target.id, 'viewer');
  await models.Account.updateOne({ _id: owner.id }, { username: 'owner-display' });

  const removed = await app.inject({
    method: 'DELETE',
    url: `/workspaces/${wsId}/members/${target.id}`,
    headers: await authHeaders(owner.id),
  });
  assert.equal(removed.statusCode, 200, removed.body);
  await waitForAudit(wsId, 'member_removed');

  const res = await getAudit(app, owner.id, wsId);
  assert.equal(res.statusCode, 200, res.body);
  const log = res.json().logs.find((entry) => entry.action === 'member_removed');
  assert.ok(log, 'audited member removal must be listed');
  assert.equal(log.actorUsername, 'owner-display');
  assert.equal(log.actorName, 'owner-display');
  assert.equal(log.metadata.actorUsername, 'owner-display');
  assert.equal(log.metadata.targetUserId, target.id);
  assert.equal(log.metadata.workspaceId, wsId);
  assert.equal(log.metadataSealed, undefined);
  assert.equal(log.accountIdHash.length, 64);
  assert.ok(!res.body.includes('owner-secret@test.example'));
  assert.ok(!res.body.includes('target-secret@test.example'));

  const adminRes = await app.inject({
    method: 'GET',
    url: `/admin/workspaces/${wsId}/audit`,
    headers: await authHeaders(owner.id),
  });
  assert.equal(adminRes.statusCode, 200, adminRes.body);
  const adminLog = adminRes.json().logs.find((entry) => entry.action === 'member_removed');
  assert.equal(adminLog.actorUsername, 'owner-display');
  assert.equal(adminLog.actorName, 'owner-display');
});

test('enriched actor identity is not exposed to non-owner collaborators', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const mlkem = require('../src/lib/mlkem');
  const wsId = `ws-audit-private-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('enterprise');
  const viewer = await register('enterprise');
  await seedEnterpriseWorkspace(wsId, owner.id);
  await addMember(wsId, viewer.id, 'viewer');
  await models.AuditLog.create({
    id: crypto.randomUUID(),
    accountIdHash: 'hash-of-owner',
    workspaceId: wsId,
    action: 'member_removed',
    metadataSealed: await mlkem.encryptMetadata(JSON.stringify({
      actorUsername: 'owner-private-name',
      targetUserId: 'acct-target',
    })),
    ipSubnet: '203.0.113.0/24',
    createdAt: NOW(),
  });

  const res = await getAudit(app, viewer.id, wsId);
  assert.equal(res.statusCode, 403, res.body);
  assert.ok(!res.body.includes('owner-private-name'));
  const adminRes = await app.inject({
    method: 'GET',
    url: `/admin/workspaces/${wsId}/audit`,
    headers: await authHeaders(viewer.id),
  });
  assert.equal(adminRes.statusCode, 403, adminRes.body);
  assert.ok(!adminRes.body.includes('owner-private-name'));
});

async function seedOrgAuditFixture(callerId, plan = 'enterprise') {
  const orgId = `org-audit-${crypto.randomUUID().slice(0, 8)}`;
  await models.Organization.create({ id: orgId, nameEncrypted: 'e', slug: `slug-${orgId}`, createdAt: new Date() });
  await models.OrgMember.create({ orgId, accountId: callerId, role: 'owner', createdAt: new Date() });
  await models.OrgSubscription.create({
    id: crypto.randomUUID(), orgId, plan, status: 'active', seats: 1, createdAt: new Date(),
  });
  return orgId;
}

test('enterprise org owner reads audit across every org workspace without cross-org leaks', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const caller = await register('free');
  const orgId = await seedOrgAuditFixture(caller.id);
  const otherOrgId = `org-audit-other-${crypto.randomUUID().slice(0, 8)}`;
  const otherOrgOwner = await register('free');
  await models.Organization.create({ id: otherOrgId, nameEncrypted: 'e', slug: `slug-${otherOrgId}`, createdAt: new Date() });
  await models.OrgMember.create({ orgId: otherOrgId, accountId: otherOrgOwner.id, role: 'owner', createdAt: new Date() });
  await models.OrgSubscription.create({
    id: crypto.randomUUID(), orgId: otherOrgId, plan: 'enterprise', status: 'active', seats: 1, createdAt: new Date(),
  });

  const wsA = `ws-audit-org-a-${crypto.randomUUID().slice(0, 8)}`;
  const wsB = `ws-audit-org-b-${crypto.randomUUID().slice(0, 8)}`;
  const wsOther = `ws-audit-org-other-${crypto.randomUUID().slice(0, 8)}`;
  const workspaceOwner = await register('free');
  // The org owner is deliberately NOT a workspace member/owner of these rows.
  for (const [wsId, org] of [[wsA, orgId], [wsB, orgId], [wsOther, otherOrgId]]) {
    await seedEnterpriseWorkspace(wsId, workspaceOwner.id);
    await query('UPDATE workspaces SET org_id = $1 WHERE id = $2', [org, wsId]);
    await seedAuditLog(wsId);
  }

  const headers = await authHeaders(caller.id);
  const res = await app.inject({ method: 'GET', url: `/audit?orgId=${orgId}`, headers });
  assert.equal(res.statusCode, 200, res.body);
  const logs = res.json().logs;
  assert.equal(logs.length, 2, 'only this org workspaces are returned');
  assert.deepEqual(new Set(logs.map((log) => log.workspaceId)), new Set([wsA, wsB]));
  assert.ok(logs.every((log) => log.action === 'member_removed' && log.metadataSealed === undefined));
  assert.ok(logs.every((log) => log.workspaceId !== wsOther));
  assert.ok(!res.body.includes(wsOther));

  const narrowed = await app.inject({
    method: 'GET', url: `/audit?orgId=${orgId}&workspaceId=${wsA}`, headers,
  });
  assert.equal(narrowed.statusCode, 200, narrowed.body);
  assert.deepEqual(narrowed.json().logs.map((log) => log.workspaceId), [wsA]);

  const crossOrg = await app.inject({
    method: 'GET', url: `/audit?orgId=${orgId}&workspaceId=${wsOther}`, headers,
  });
  assert.equal(crossOrg.statusCode, 404, crossOrg.body);
  assert.equal(crossOrg.json().logs, undefined);

  // Org owners can also use the workspace-scoped audit surfaces for their org.
  const scoped = await app.inject({ method: 'GET', url: `/audit?workspaceId=${wsA}`, headers });
  assert.equal(scoped.statusCode, 200, scoped.body);
  assert.equal(scoped.json().logs.length, 1);
  const adminScoped = await app.inject({
    method: 'GET', url: `/admin/workspaces/${wsA}/audit`, headers,
  });
  assert.equal(adminScoped.statusCode, 200, adminScoped.body);
  assert.equal(adminScoped.json().logs.length, 1);
});

test('org-wide audit is restricted to enterprise org owners', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = `org-audit-acl-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('free');
  const admin = await register('enterprise');
  const outsider = await register('enterprise');
  await models.Organization.create({ id: orgId, nameEncrypted: 'e', slug: `slug-${orgId}`, createdAt: new Date() });
  await models.OrgMember.create({ orgId, accountId: owner.id, role: 'owner', createdAt: new Date() });
  await models.OrgMember.create({ orgId, accountId: admin.id, role: 'admin', createdAt: new Date() });
  await models.OrgSubscription.create({
    id: crypto.randomUUID(), orgId, plan: 'enterprise', status: 'active', seats: 1, createdAt: new Date(),
  });
  const wsId = `ws-audit-acl-${crypto.randomUUID().slice(0, 8)}`;
  await seedEnterpriseWorkspace(wsId, owner.id);
  await query('UPDATE workspaces SET org_id = $1 WHERE id = $2', [orgId, wsId]);
  await seedAuditLog(wsId);

  for (const account of [admin, outsider]) {
    const res = await app.inject({
      method: 'GET', url: `/audit?orgId=${orgId}`, headers: await authHeaders(account.id),
    });
    assert.equal(res.statusCode, 403, res.body);
    assert.equal(res.json().logs, undefined);
  }

  const teamOrgId = `org-audit-team-${crypto.randomUUID().slice(0, 8)}`;
  const teamOwner = await register('enterprise');
  await models.Organization.create({ id: teamOrgId, nameEncrypted: 'e', slug: `slug-${teamOrgId}`, createdAt: new Date() });
  await models.OrgMember.create({ orgId: teamOrgId, accountId: teamOwner.id, role: 'owner', createdAt: new Date() });
  await models.OrgSubscription.create({
    id: crypto.randomUUID(), orgId: teamOrgId, plan: 'team', status: 'active', seats: 1, createdAt: new Date(),
  });
  const teamWs = `ws-audit-team-${crypto.randomUUID().slice(0, 8)}`;
  await seedEnterpriseWorkspace(teamWs, teamOwner.id);
  await query('UPDATE workspaces SET org_id = $1 WHERE id = $2', [teamOrgId, teamWs]);
  await seedAuditLog(teamWs);
  const teamRes = await app.inject({
    method: 'GET', url: `/audit?orgId=${teamOrgId}`, headers: await authHeaders(teamOwner.id),
  });
  assert.equal(teamRes.statusCode, 403, teamRes.body);
  assert.equal(teamRes.json().logs, undefined);
});

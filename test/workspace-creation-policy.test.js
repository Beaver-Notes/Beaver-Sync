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
const uid = (p) => `${p}-${crypto.randomUUID().slice(0, 8)}`;

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await close(); });

async function seedOrg(orgId, members, { plan = 'team', seats = 20 } = {}) {
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, 'org-cipher', `slug-${orgId}`, NOW()]
  );
  for (const [accountId, role] of members) {
    await query(
      'INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
      [orgId, accountId, role, NOW()]
    );
  }
  await query(
    `INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
     VALUES ($1,$2,$3,'active',$4,0,0,$5)`,
    [crypto.randomUUID(), orgId, plan, seats, NOW()]
  );
}

async function seedWorkspace(wsId, ownerId, orgId) {
  await query(
    `INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, storage_used_bytes, created_at)
     VALUES ($1,$2,$3,$4,0,$5)`,
    [wsId, `cipher-${wsId}`, ownerId, orgId, NOW()]
  );
  await query(
    "INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)",
    [wsId, ownerId, NOW()]
  );
}

async function createWorkspace(app, headers, orgId, accountId) {
  return app.inject({
    method: 'POST',
    url: '/workspaces',
    headers,
    payload: {
      nameEncrypted: 'e',
      orgId,
      recipients: [{ userId: accountId, wrappedKey: 'w' }],
    },
  });
}

test('workspace.limitCreationToOwners defaults false and org false keeps member creation allowed', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const defaultOrg = uid('org-ws-default');
  const explicitFalseOrg = uid('org-ws-false');
  const owner = await register('team');
  const member = await register('team');
  const otherOwner = await register('team');
  const otherMember = await register('team');
  await seedOrg(defaultOrg, [[owner.id, 'owner'], [member.id, 'member']]);
  await seedOrg(explicitFalseOrg, [[otherOwner.id, 'owner'], [otherMember.id, 'member']]);

  const memberH = await authHeaders(member.id);
  const defaultRes = await createWorkspace(app, memberH, defaultOrg, member.id);
  assert.equal(defaultRes.statusCode, 201, defaultRes.body);

  const otherOwnerH = await authHeaders(otherOwner.id);
  const setFalse = await app.inject({
    method: 'PUT',
    url: `/organizations/${explicitFalseOrg}/policy`,
    headers: otherOwnerH,
    payload: { policy: { 'workspace.limitCreationToOwners': false }, locked: [], revision: 0 },
  });
  assert.equal(setFalse.statusCode, 200, setFalse.body);

  const otherMemberH = await authHeaders(otherMember.id);
  const falseRes = await createWorkspace(app, otherMemberH, explicitFalseOrg, otherMember.id);
  assert.equal(falseRes.statusCode, 201, falseRes.body);
});

test('org policy true blocks member and membership_admin, allows owner/admin, and resists workspace false', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-ws-restrict');
  const wsId = uid('ws-ws-restrict');
  const owner = await register('team');
  const admin = await register('team');
  const peopleAdmin = await register('team');
  const member = await register('team');
  await seedOrg(orgId, [
    [owner.id, 'owner'],
    [admin.id, 'admin'],
    [peopleAdmin.id, 'membership_admin'],
    [member.id, 'member'],
  ]);
  await seedWorkspace(wsId, owner.id, orgId);

  const ownerH = await authHeaders(owner.id);
  const adminH = await authHeaders(admin.id);
  const peopleH = await authHeaders(peopleAdmin.id);
  const memberH = await authHeaders(member.id);

  const setPolicy = await app.inject({
    method: 'PUT',
    url: `/organizations/${orgId}/policy`,
    headers: ownerH,
    payload: { policy: { 'workspace.limitCreationToOwners': true }, locked: [], revision: 0 },
  });
  assert.equal(setPolicy.statusCode, 200, setPolicy.body);

  for (const [label, headers, account] of [
    ['member', memberH, member],
    ['membership_admin', peopleH, peopleAdmin],
  ]) {
    const blocked = await createWorkspace(app, headers, orgId, account.id);
    assert.equal(blocked.statusCode, 403, `${label}: ${blocked.body}`);
    assert.equal(blocked.json().error, 'workspace_creation_forbidden');
  }
  const memberWorkspaces = (await query('SELECT COUNT(*)::int AS c FROM workspaces WHERE org_id=$1 AND owner_id=$2', [orgId, member.id])).rows[0].c;
  assert.equal(memberWorkspaces, 0);

  assert.equal((await createWorkspace(app, ownerH, orgId, owner.id)).statusCode, 201);
  assert.equal((await createWorkspace(app, adminH, orgId, admin.id)).statusCode, 201);

  // A workspace override false cannot weaken the org restriction.
  const setWorkspaceFalse = await app.inject({
    method: 'PUT',
    url: `/workspaces/${wsId}/policy`,
    headers: ownerH,
    payload: { policy: { 'workspace.limitCreationToOwners': false }, locked: [], revision: 0 },
  });
  assert.equal(setWorkspaceFalse.statusCode, 200, setWorkspaceFalse.body);
  const stillBlocked = await createWorkspace(app, memberH, orgId, member.id);
  assert.equal(stillBlocked.statusCode, 403, stillBlocked.body);
  assert.equal(stillBlocked.json().error, 'workspace_creation_forbidden');
});

test('multi-org workspace creation resolves the selected org policy', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const blockedOrg = uid('org-ws-multi-blocked');
  const allowedOrg = uid('org-ws-multi-allowed');
  const blockedOwner = await register('team');
  const allowedOwner = await register('team');
  const multi = await register('team');
  await seedOrg(blockedOrg, [[blockedOwner.id, 'owner'], [multi.id, 'member']]);
  await seedOrg(allowedOrg, [[allowedOwner.id, 'owner'], [multi.id, 'member']]);

  const blockedOwnerH = await authHeaders(blockedOwner.id);
  const setPolicy = await app.inject({
    method: 'PUT',
    url: `/organizations/${blockedOrg}/policy`,
    headers: blockedOwnerH,
    payload: { policy: { 'workspace.limitCreationToOwners': true }, locked: ['workspace.limitCreationToOwners'], revision: 0 },
  });
  assert.equal(setPolicy.statusCode, 200, setPolicy.body);

  const multiH = await authHeaders(multi.id);
  const blocked = await createWorkspace(app, multiH, blockedOrg, multi.id);
  assert.equal(blocked.statusCode, 403, blocked.body);
  assert.equal(blocked.json().error, 'workspace_creation_forbidden');
  const allowed = await createWorkspace(app, multiH, allowedOrg, multi.id);
  assert.equal(allowed.statusCode, 201, allowed.body);

  // Ambiguous omitted orgId still requires an explicit choice.
  const ambiguous = await app.inject({
    method: 'POST',
    url: '/workspaces',
    headers: multiH,
    payload: { nameEncrypted: 'e', recipients: [{ userId: multi.id, wrappedKey: 'w' }] },
  });
  assert.equal(ambiguous.statusCode, 400, ambiguous.body);
});

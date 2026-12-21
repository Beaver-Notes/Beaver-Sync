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

async function seedOrg(orgId, members, { plan = 'enterprise', seats = 25 } = {}) {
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

async function seedWorkspace(wsId, ownerId, orgId, members = []) {
  await query(
    `INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, storage_used_bytes, created_at)
     VALUES ($1,$2,$3,$4,0,$5)`,
    [wsId, `cipher-${wsId}`, ownerId, orgId, NOW()]
  );
  for (const [accountId, role] of members) {
    await query(
      'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
      [wsId, accountId, role, NOW()]
    );
  }
}

async function preparePaidMember() {
  const account = await register('team');
  await query('UPDATE accounts SET kem_public_key=$1 WHERE id=$2', ['pub-key-test', account.id]);
  return account;
}

async function inject(app, headers, method, url, payload) {
  const opts = { method, url, headers };
  if (payload !== undefined) opts.payload = payload;
  return app.inject(opts);
}

test('only org owner assigns membership_admin and only on Enterprise plans', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const enterpriseOrg = uid('org-enterprise');
  const teamOrg = uid('org-team');
  const owner = await register('enterprise');
  const orgAdmin = await register('enterprise');
  const target = await register('enterprise');
  const teamOwner = await register('team');
  const teamTarget = await register('team');
  await seedOrg(enterpriseOrg, [[owner.id, 'owner'], [orgAdmin.id, 'admin'], [target.id, 'member']], { plan: 'enterprise' });
  await seedOrg(teamOrg, [[teamOwner.id, 'owner'], [teamTarget.id, 'member']], { plan: 'team' });

  const ownerH = await authHeaders(owner.id);
  const adminH = await authHeaders(orgAdmin.id);
  const teamOwnerH = await authHeaders(teamOwner.id);

  // Non-enterprise org cannot assign membership_admin.
  const teamPatch = await inject(app, teamOwnerH, 'PATCH', `/organizations/${teamOrg}/members/${teamTarget.id}`, { role: 'membership_admin' });
  assert.equal(teamPatch.statusCode, 403, teamPatch.body);
  assert.equal(teamPatch.json().error, 'enterprise_plan_required');
  assert.equal(
    (await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [teamOrg, teamTarget.id])).rows[0].role,
    'member'
  );

  // Org admin cannot change roles, even on Enterprise.
  const adminPatch = await inject(app, adminH, 'PATCH', `/organizations/${enterpriseOrg}/members/${target.id}`, { role: 'membership_admin' });
  assert.equal(adminPatch.statusCode, 403, adminPatch.body);
  assert.equal(adminPatch.json().error, 'org_owner_required');

  // Owner can assign membership_admin on Enterprise.
  const ownerPatch = await inject(app, ownerH, 'PATCH', `/organizations/${enterpriseOrg}/members/${target.id}`, { role: 'membership_admin' });
  assert.equal(ownerPatch.statusCode, 200, ownerPatch.body);
  assert.equal(
    (await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [enterpriseOrg, target.id])).rows[0].role,
    'membership_admin'
  );

  // Direct member add follows the same owner-only + Enterprise rule.
  const addedViaEnterprise = await preparePaidMember();
  const addEnterprise = await inject(app, ownerH, 'POST', `/organizations/${enterpriseOrg}/members`, {
    accountId: addedViaEnterprise.id, role: 'membership_admin', wrappedKey: 'wk',
  });
  assert.equal(addEnterprise.statusCode, 201, addEnterprise.body);
  assert.equal(
    (await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [enterpriseOrg, addedViaEnterprise.id])).rows[0].role,
    'membership_admin'
  );

  const addedViaTeam = await preparePaidMember();
  const addTeam = await inject(app, teamOwnerH, 'POST', `/organizations/${teamOrg}/members`, {
    accountId: addedViaTeam.id, role: 'membership_admin', wrappedKey: 'wk',
  });
  assert.equal(addTeam.statusCode, 403, addTeam.body);
  assert.equal(addTeam.json().error, 'enterprise_plan_required');

  const adminAddsMembershipAdminTarget = await preparePaidMember();
  const adminAdd = await inject(app, adminH, 'POST', `/organizations/${enterpriseOrg}/members`, {
    accountId: adminAddsMembershipAdminTarget.id, role: 'membership_admin', wrappedKey: 'wk',
  });
  assert.equal(adminAdd.statusCode, 403, adminAdd.body);
  assert.equal(adminAdd.json().error, 'forbidden');
});

test('membership_admin manages members, invites and non-owner workspace access only', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-people');
  const wsId = uid('ws-people');
  const wsEditorOwner = uid('ws-people-editor-owner');
  const owner = await register('enterprise');
  const orgAdmin = await register('enterprise');
  const secondAdmin = await register('enterprise');
  const peopleAdmin = await register('enterprise');
  const secondPeopleAdmin = await register('enterprise');
  const member = await register('enterprise');
  const memberToRemove = await register('enterprise');
  const workspaceTarget = await register('enterprise');

  await seedOrg(orgId, [
    [owner.id, 'owner'],
    [orgAdmin.id, 'admin'],
    [secondAdmin.id, 'admin'],
    [peopleAdmin.id, 'membership_admin'],
    [secondPeopleAdmin.id, 'membership_admin'],
    [member.id, 'member'],
    [memberToRemove.id, 'member'],
    [workspaceTarget.id, 'member'],
  ]);
  await seedWorkspace(wsId, owner.id, orgId, [
    [owner.id, 'owner'],
    [memberToRemove.id, 'editor'],
  ]);
  await seedWorkspace(wsEditorOwner, owner.id, orgId, [
    [owner.id, 'editor'],
  ]);

  const peopleH = await authHeaders(peopleAdmin.id);
  const ownerH = await authHeaders(owner.id);

  // View people, workspaces and access matrix.
  assert.equal((await inject(app, peopleH, 'GET', `/organizations/${orgId}/members`)).statusCode, 200);
  assert.equal((await inject(app, peopleH, 'GET', `/organizations/${orgId}/workspaces`)).statusCode, 200);
  const matrix = await inject(app, peopleH, 'GET', `/organizations/${orgId}/workspace-access`);
  assert.equal(matrix.statusCode, 200, matrix.body);

  // Invite: member only, list and revoke allowed.
  const inviteMember = await inject(app, peopleH, 'POST', `/organizations/${orgId}/invite`, { role: 'member' });
  assert.equal(inviteMember.statusCode, 201, inviteMember.body);
  const inviteToken = inviteMember.json().token;
  const inviteList = await inject(app, peopleH, 'GET', `/organizations/${orgId}/invite`);
  assert.equal(inviteList.statusCode, 200, inviteList.body);
  assert.ok(inviteList.json().invites.some((i) => i.role === 'member'));

  for (const [role, expectedStatus] of [['admin', 403], ['owner', 400], ['membership_admin', 400]]) {
    const denied = await inject(app, peopleH, 'POST', `/organizations/${orgId}/invite`, { role });
    assert.equal(denied.statusCode, expectedStatus, `role=${role}: ${denied.body}`);
  }
  assert.equal((await inject(app, peopleH, 'DELETE', `/organizations/${orgId}/invite/${inviteToken}`)).statusCode, 200);

  // Direct add: only regular member.
  const directMember = await preparePaidMember();
  const addMember = await inject(app, peopleH, 'POST', `/organizations/${orgId}/members`, {
    accountId: directMember.id, role: 'member', wrappedKey: 'wk',
  });
  assert.equal(addMember.statusCode, 201, addMember.body);
  for (const [role, expectedStatus] of [['admin', 403], ['membership_admin', 403], ['owner', 400]]) {
    const denied = await inject(app, peopleH, 'POST', `/organizations/${orgId}/members`, {
      accountId: directMember.id, role, wrappedKey: 'wk',
    });
    assert.equal(denied.statusCode, expectedStatus, `role=${role}: ${denied.body}`);
  }

  // Cannot change roles.
  for (const body of [{ role: 'admin' }, { role: 'membership_admin' }, { role: 'owner' }, { role: 'member' }]) {
    const res = await inject(app, peopleH, 'PATCH', `/organizations/${orgId}/members/${member.id}`, body);
    assert.equal(res.statusCode, 403, res.body);
  }

  // Cannot remove owner/admin/membership_admin; can remove regular members.
  for (const target of [owner.id, orgAdmin.id, secondAdmin.id, secondPeopleAdmin.id]) {
    const res = await inject(app, peopleH, 'DELETE', `/organizations/${orgId}/members/${target}`);
    assert.equal(res.statusCode, 403, res.body);
  }
  const removeMember = await inject(app, peopleH, 'DELETE', `/organizations/${orgId}/members/${memberToRemove.id}`);
  assert.equal(removeMember.statusCode, 200, removeMember.body);
  assert.equal(
    (await query('SELECT COUNT(*)::int AS c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, memberToRemove.id])).rows[0].c,
    0
  );

  // Workspace access: non-owner roles only.
  const grantEditor = await inject(app, peopleH, 'PUT', `/organizations/${orgId}/workspaces/${wsId}/members/${workspaceTarget.id}`, { role: 'editor' });
  assert.equal(grantEditor.statusCode, 200, grantEditor.body);
  const grantAdmin = await inject(app, peopleH, 'PUT', `/organizations/${orgId}/workspaces/${wsId}/members/${workspaceTarget.id}`, { role: 'admin' });
  assert.equal(grantAdmin.statusCode, 200, grantAdmin.body);
  const grantOwner = await inject(app, peopleH, 'PUT', `/organizations/${orgId}/workspaces/${wsId}/members/${workspaceTarget.id}`, { role: 'owner' });
  assert.equal(grantOwner.statusCode, 403, grantOwner.body);
  const modifyOwner = await inject(app, peopleH, 'PUT', `/organizations/${orgId}/workspaces/${wsId}/members/${owner.id}`, { role: 'admin' });
  assert.equal(modifyOwner.statusCode, 403, modifyOwner.body);
  const removeWorkspaceOwner = await inject(app, peopleH, 'DELETE', `/organizations/${orgId}/workspaces/${wsId}/members/${owner.id}`);
  assert.equal(removeWorkspaceOwner.statusCode, 403, removeWorkspaceOwner.body);
  // An org owner stays protected even when their workspace role is not owner.
  const modifyOrgOwnerEditor = await inject(app, peopleH, 'PUT', `/organizations/${orgId}/workspaces/${wsEditorOwner}/members/${owner.id}`, { role: 'admin' });
  assert.equal(modifyOrgOwnerEditor.statusCode, 403, modifyOrgOwnerEditor.body);
  const removeOrgOwnerEditor = await inject(app, peopleH, 'DELETE', `/organizations/${orgId}/workspaces/${wsEditorOwner}/members/${owner.id}`);
  assert.equal(removeOrgOwnerEditor.statusCode, 403, removeOrgOwnerEditor.body);
  const removeWorkspaceTarget = await inject(app, peopleH, 'DELETE', `/organizations/${orgId}/workspaces/${wsId}/members/${workspaceTarget.id}`);
  assert.equal(removeWorkspaceTarget.statusCode, 200, removeWorkspaceTarget.body);

  // Settings/policy/SSO/billing/branding/org delete remain owner/admin only.
  assert.equal((await inject(app, peopleH, 'PUT', `/organizations/${orgId}/policy`, {
    policy: { 'security.allowExport': false }, revision: 0,
  })).statusCode, 403);
  assert.equal((await inject(app, peopleH, 'GET', `/organizations/${orgId}/sso`)).statusCode, 403);
  assert.equal((await inject(app, peopleH, 'PATCH', `/organizations/${orgId}`, { nameEncrypted: 'hacked' })).statusCode, 403);
  assert.equal((await inject(app, peopleH, 'PUT', `/organizations/${orgId}/image`)).statusCode, 403);
  assert.equal((await inject(app, peopleH, 'DELETE', `/organizations/${orgId}/image`)).statusCode, 403);
  assert.equal((await inject(app, peopleH, 'PATCH', `/organizations/${orgId}/subscription`, { plan: 'free' })).statusCode, 403);
  assert.equal((await inject(app, peopleH, 'DELETE', `/organizations/${orgId}`)).statusCode, 403);
  assert.equal((await inject(app, peopleH, 'GET', `/organizations/${orgId}/activity`)).statusCode, 403);

  // A membership_admin cannot approve an admin invite (would grant admin).
  const adminInvite = await inject(app, ownerH, 'POST', `/organizations/${orgId}/invite`, { role: 'admin', requireApproval: true });
  assert.equal(adminInvite.statusCode, 201, adminInvite.body);
  const approveAdminInvite = await inject(app, peopleH, 'POST', `/organizations/${orgId}/invite/${adminInvite.json().token}/approve`);
  assert.equal(approveAdminInvite.statusCode, 403, approveAdminInvite.body);
});

test('requireSso bootstrap stays narrow for membership_admin and does not widen member data', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-people-sso');
  const owner = await register('enterprise');
  const peopleAdmin = await register('enterprise');
  const member = await register('enterprise');
  await seedOrg(orgId, [
    [owner.id, 'owner'],
    [peopleAdmin.id, 'membership_admin'],
    [member.id, 'member'],
  ]);
  await query(
    `INSERT INTO scope_policies (scope_type, scope_id, policy, revision, updated_by, updated_at)
     VALUES ('org', $1, $2::jsonb, 1, 'test', NOW())`,
    [orgId, JSON.stringify({ values: { 'security.requireSso': true }, locked: ['security.requireSso'] })]
  );

  const peopleH = await authHeaders(peopleAdmin.id);
  const memberH = await authHeaders(member.id);

  // People-admin bootstrap paths remain usable for membership_admin.
  assert.equal((await inject(app, peopleH, 'GET', `/organizations/${orgId}/workspace-access`)).statusCode, 200);
  assert.equal((await inject(app, peopleH, 'GET', `/organizations/${orgId}/invite`)).statusCode, 200);

  // Member-readable data was not added to the bootstrap allowlist.
  const memberData = await inject(app, peopleH, 'GET', `/organizations/${orgId}/members`);
  assert.equal(memberData.statusCode, 403, memberData.body);
  assert.equal(memberData.json().error, 'sso_required');
  const memberMatrix = await inject(app, memberH, 'GET', `/organizations/${orgId}/workspace-access`);
  assert.equal(memberMatrix.statusCode, 403, memberMatrix.body);
  const memberList = await inject(app, memberH, 'GET', `/organizations/${orgId}/members`);
  assert.equal(memberList.statusCode, 403, memberList.body);
  assert.equal(memberList.json().error, 'sso_required');
});

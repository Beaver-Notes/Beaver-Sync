'use strict';

process.env.NODE_ENV = 'test';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { register, authHeaders } = require('./helpers/factory');
const { buildApp } = require('../src/server');

const NOW = () => new Date().toISOString();
const uid = (p) => `${p}-${crypto.randomUUID().slice(0, 8)}`;

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await cleanTestDb(); await close(); });

async function seedOrg(orgId, members, plan = 'enterprise') {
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
     VALUES ($1,$2,$3,'active',25,0,0,$4)`,
    [crypto.randomUUID(), orgId, plan, NOW()]
  );
}

async function seedWorkspace(wsId, ownerId, orgId) {
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,FALSE,$5)',
    [wsId, `cipher-${wsId}`, ownerId, orgId, NOW()]
  );
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [wsId, ownerId, NOW()]);
}

async function inject(app, headers, method, url, payload) {
  const opts = { method, url, headers };
  if (payload !== undefined) opts.payload = payload;
  return app.inject(opts);
}

test('custom org admin roles: builtins, Enterprise/owner CRUD, validation and assignment responses', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-roles');
  const teamOrg = uid('org-roles-team');
  const owner = await register('enterprise');
  const admin = await register('enterprise');
  const member = await register('enterprise');
  const teamOwner = await register('team');
  await seedOrg(orgId, [[owner.id, 'owner'], [admin.id, 'admin'], [member.id, 'member']], 'enterprise');
  await seedOrg(teamOrg, [[teamOwner.id, 'owner']], 'team');

  const ownerH = await authHeaders(owner.id);
  const adminH = await authHeaders(admin.id);
  const memberH = await authHeaders(member.id);
  const teamOwnerH = await authHeaders(teamOwner.id);

  const list = await inject(app, memberH, 'GET', `/organizations/${orgId}/admin-roles`);
  assert.equal(list.statusCode, 403, list.body);

  const listOwner = await inject(app, ownerH, 'GET', `/organizations/${orgId}/admin-roles`);
  assert.equal(listOwner.statusCode, 200, listOwner.body);
  const builtins = listOwner.json().roles;
  assert.equal(builtins.length, 5);
  const bySlug = new Map(builtins.map((r) => [r.slug, r]));
  assert.ok(builtins.every((r) => r.builtin === true), JSON.stringify(builtins));
  assert.equal(bySlug.get('compliance').id, 'builtin:compliance');
  assert.deepEqual([...bySlug.get('compliance').permissions].sort(), ['activity.view', 'policies.manage']);
  assert.deepEqual([...bySlug.get('people').permissions], ['people.manage']);
  assert.deepEqual([...bySlug.get('it').permissions].sort(), ['settings.manage', 'sso.manage']);
  assert.deepEqual([...bySlug.get('analytics').permissions], ['activity.view']);
  assert.deepEqual([...bySlug.get('billing').permissions], ['billing.view']);

  const adminCreate = await inject(app, adminH, 'POST', `/organizations/${orgId}/admin-roles`, { name: 'Nope', permissions: [] });
  assert.equal(adminCreate.statusCode, 403, adminCreate.body);
  assert.equal(adminCreate.json().error, 'org_owner_required');

  const badPerm = await inject(app, ownerH, 'POST', `/organizations/${orgId}/admin-roles`, {
    name: 'Bad', permissions: ['owner.everything'],
  });
  assert.equal(badPerm.statusCode, 400, badPerm.body);
  assert.equal(badPerm.json().error, 'validation_error');

  const emptyName = await inject(app, ownerH, 'POST', `/organizations/${orgId}/admin-roles`, { name: ' ', permissions: [] });
  assert.equal(emptyName.statusCode, 400);

  const created = await inject(app, ownerH, 'POST', `/organizations/${orgId}/admin-roles`, {
    name: 'Support', permissions: ['people.manage', 'activity.view', 'people.manage'],
  });
  assert.equal(created.statusCode, 201, created.body);
  const role = created.json();
  assert.equal(role.name, 'Support');
  assert.equal(role.builtin, false);
  assert.deepEqual(role.permissions, ['people.manage', 'activity.view']);
  assert.ok(role.id);

  const patched = await inject(app, ownerH, 'PATCH', `/organizations/${orgId}/admin-roles/${role.id}`, {
    name: 'Support Plus', permissions: ['people.manage'],
  });
  assert.equal(patched.statusCode, 200, patched.body);
  assert.equal(patched.json().name, 'Support Plus');
  assert.deepEqual(patched.json().permissions, ['people.manage']);

  const teamCreate = await inject(app, teamOwnerH, 'POST', `/organizations/${teamOrg}/admin-roles`, {
    name: 'Team Role', permissions: ['people.manage'],
  });
  assert.equal(teamCreate.statusCode, 403, teamCreate.body);
  assert.equal(teamCreate.json().error, 'enterprise_plan_required');
  const teamPatch = await inject(app, teamOwnerH, 'PATCH', `/organizations/${teamOrg}/admin-roles/${role.id}`, { name: 'X' });
  assert.equal(teamPatch.statusCode, 403);
  assert.equal(teamPatch.json().error, 'enterprise_plan_required');

  // Assignment replaces roles, normalizes builtin slugs, and surfaces adminRoleIds.
  const deniedAssign = await inject(app, adminH, 'PUT', `/organizations/${orgId}/members/${member.id}/admin-roles`, { roleIds: [role.id] });
  assert.equal(deniedAssign.statusCode, 403, deniedAssign.body);
  assert.equal(deniedAssign.json().error, 'org_owner_required');

  const unknownAssign = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/members/${member.id}/admin-roles`, { roleIds: ['missing-role'] });
  assert.equal(unknownAssign.statusCode, 400);

  const assigned = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/members/${member.id}/admin-roles`, {
    roleIds: [role.id, 'analytics'],
  });
  assert.equal(assigned.statusCode, 200, assigned.body);
  assert.deepEqual(assigned.json().roleIds, [role.id, 'builtin:analytics']);
  assert.equal((await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, member.id])).rows[0].role, 'member');

  const members = await inject(app, ownerH, 'GET', `/organizations/${orgId}/members`);
  assert.equal(members.statusCode, 200, members.body);
  const memberView = members.json().find((m) => m.accountId === member.id);
  assert.deepEqual([...memberView.adminRoleIds].sort(), [role.id, 'builtin:analytics'].sort());

  // Deleting a custom role removes it and its assignments.
  const deleted = await inject(app, ownerH, 'DELETE', `/organizations/${orgId}/admin-roles/${role.id}`);
  assert.equal(deleted.statusCode, 200, deleted.body);
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_admin_roles WHERE id=$1', [role.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_admin_role_assignments WHERE role_id=$1', [role.id])).rows[0].c, 0);
  const missingDelete = await inject(app, ownerH, 'DELETE', `/organizations/${orgId}/admin-roles/${role.id}`);
  assert.equal(missingDelete.statusCode, 404);
});

test('custom scoped permissions unlock only their guarded routes and never owner-only actions', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-scoped');
  const owner = await register('enterprise');
  const member = await register('enterprise');
  await seedOrg(orgId, [[owner.id, 'owner'], [member.id, 'member']], 'enterprise');
  const wsId = uid('ws-scoped');
  await seedWorkspace(wsId, owner.id, orgId);

  const ownerH = await authHeaders(owner.id);
  const memberH = await authHeaders(member.id);

  async function createRole(name, permissions) {
    const res = await inject(app, ownerH, 'POST', `/organizations/${orgId}/admin-roles`, { name, permissions });
    assert.equal(res.statusCode, 201, res.body);
    return res.json().id;
  }
  async function assign(roleIds) {
    const res = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/members/${member.id}/admin-roles`, { roleIds });
    assert.equal(res.statusCode, 200, res.body);
  }

  // Baseline member has no scoped permissions.
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/invite`)).statusCode, 403);
  assert.equal((await inject(app, memberH, 'PATCH', `/organizations/${orgId}`, { nameEncrypted: 'x' })).statusCode, 403);

  // people.manage
  const peopleRole = await createRole('People', ['people.manage']);
  await assign([peopleRole]);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/invite`)).statusCode, 200);
  assert.equal((await inject(app, memberH, 'PATCH', `/organizations/${orgId}`, { nameEncrypted: 'x' })).statusCode, 403);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/workspace-access`)).statusCode, 200);

  // settings.manage
  const settingsRole = await createRole('Settings', ['settings.manage']);
  await assign([settingsRole]);
  assert.equal((await inject(app, memberH, 'PATCH', `/organizations/${orgId}`, { nameEncrypted: 'Renamed' })).statusCode, 200);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/invite`)).statusCode, 403);

  // policies.manage
  const policiesRole = await createRole('Policies', ['policies.manage']);
  await assign([policiesRole]);
  const policyPut = await inject(app, memberH, 'PUT', `/organizations/${orgId}/policy`, {
    policy: { 'collaboration.allowGuests': false }, revision: 0,
  });
  assert.equal(policyPut.statusCode, 200, policyPut.body);
  assert.equal((await inject(app, memberH, 'PATCH', `/organizations/${orgId}`, { nameEncrypted: 'x' })).statusCode, 403);

  // sso.manage (org is Enterprise so plan gate passes)
  const ssoRole = await createRole('SSO', ['sso.manage']);
  await assign([ssoRole]);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/sso`)).statusCode, 200);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/activity`)).statusCode, 403);

  // activity.view (builtin analytics via slug)
  await assign(['analytics']);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/activity`)).statusCode, 200);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/subscription`)).statusCode, 403);

  // billing.view (builtin billing)
  await assign(['billing']);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/subscription`)).statusCode, 200);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/activity`)).statusCode, 403);

  // workspaces.manage
  const wsRole = await createRole('Workspaces', ['workspaces.manage']);
  await assign([wsRole]);
  const toggle = await inject(app, memberH, 'PUT', `/organizations/${orgId}/workspaces/${wsId}/default`, { isDefault: true });
  assert.equal(toggle.statusCode, 200, toggle.body);
  assert.equal((await inject(app, memberH, 'PATCH', `/organizations/${orgId}`, { nameEncrypted: 'x' })).statusCode, 403);

  // Custom roles never grant owner-only actions.
  const roleAssign = await inject(app, memberH, 'PUT', `/organizations/${orgId}/members/${member.id}/admin-roles`, { roleIds: [] });
  assert.equal(roleAssign.statusCode, 403, roleAssign.body);
  assert.equal(roleAssign.json().error, 'org_owner_required');
  const roleCreate = await inject(app, memberH, 'POST', `/organizations/${orgId}/admin-roles`, { name: 'X', permissions: ['people.manage'] });
  assert.equal(roleCreate.statusCode, 403, roleCreate.body);
  assert.equal(roleCreate.json().error, 'org_owner_required');
  const roleChange = await inject(app, memberH, 'PATCH', `/organizations/${orgId}/members/${owner.id}`, { role: 'member' });
  assert.equal(roleChange.statusCode, 403, roleChange.body);
  const orgDelete = await inject(app, memberH, 'DELETE', `/organizations/${orgId}`);
  assert.equal(orgDelete.statusCode, 403, orgDelete.body);
  assert.equal((await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, member.id])).rows[0].role, 'member');

  // Clearing assignments revokes scoped access again.
  await assign([]);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/activity`)).statusCode, 403);
  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/subscription`)).statusCode, 403);
});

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

async function seedOrg(orgId, members, plan = 'team', seats = 10) {
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)', [orgId, 'org-cipher', `slug-${orgId}`, NOW()]);
  for (const [accountId, role] of members) {
    await query('INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)', [orgId, accountId, role, NOW()]);
  }
  await query(
    `INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
     VALUES ($1,$2,$3,'active',$4,0,0,$5)`,
    [crypto.randomUUID(), orgId, plan, seats, NOW()]
  );
}

async function seedWs(wsId, ownerId, orgId, members = []) {
  await query(
    `INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, vault_wrapped_keys, emoji, color, storage_used_bytes, created_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,0,$8)`,
    [wsId, `cipher-${wsId}`, ownerId, orgId, 'VAULT-SECRET-XYZ', '📝', '#3B82F6', NOW()]
  );
  for (const [accountId, role] of members) {
    await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)', [wsId, accountId, role, NOW()]);
  }
}

test('org workspace access matrix + direct grants enforce authz and last-owner rules', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = uid('org-access');
  const otherOrgId = uid('org-access-other');
  const ws1 = uid('ws-access1');
  const wsOther = uid('ws-access-other');
  const owner = await register('team');
  const admin = await register('team');
  const member = await register('team');
  const freeMember = await register('free');
  const outsider = await register('team');
  const otherOwner = await register('team');
  await query('UPDATE accounts SET username=$1 WHERE id=$2', ['OrgOwner', owner.id]);
  await query('UPDATE accounts SET username=$1 WHERE id=$2', ['OrgAdmin', admin.id]);
  await query('UPDATE accounts SET username=$1 WHERE id=$2', ['OrgMember', member.id]);
  await query('UPDATE accounts SET username=$1 WHERE id=$2', ['FreeMember', freeMember.id]);
  await seedOrg(orgId, [[owner.id, 'owner'], [admin.id, 'admin'], [member.id, 'member'], [freeMember.id, 'member']]);
  await seedOrg(otherOrgId, [[otherOwner.id, 'owner']]);
  await seedWs(ws1, owner.id, orgId, [[owner.id, 'owner'], [member.id, 'editor']]);
  await seedWs(wsOther, otherOwner.id, otherOrgId, [[otherOwner.id, 'owner']]);
  await query('INSERT INTO workspace_keys (workspace_id, user_id, device_id, wrapped_key, created_at) VALUES ($1,$2,$3,$4,$5)', [ws1, member.id, 'default', 'WORKSPACE-KEY-SECRET', NOW()]);
  await query('INSERT INTO org_keys (org_id, user_id, wrapped_key, created_at) VALUES ($1,$2,$3,$4)', [orgId, owner.id, 'ORG-KEY-SECRET', NOW()]);

  const ownerH = await authHeaders(owner.id);
  const adminH = await authHeaders(admin.id);
  const memberH = await authHeaders(member.id);
  const outsiderH = await authHeaders(outsider.id);

  const matrix = await app.inject({ method: 'GET', url: `/organizations/${orgId}/workspace-access`, headers: ownerH });
  assert.equal(matrix.statusCode, 200, matrix.body);
  const body = matrix.json();
  assert.equal(body.workspaces.length, 1);
  assert.deepEqual(Object.keys(body.workspaces[0]).sort(), ['color', 'emoji', 'id', 'name']);
  assert.equal(body.workspaces[0].id, ws1);
  assert.equal(body.workspaces[0].name, `cipher-${ws1}`);
  assert.equal(body.workspaces[0].emoji, '📝');
  assert.equal(body.workspaces[0].color, '#3B82F6');
  const memberRow = body.members.find((m) => m.accountId === member.id);
  assert.equal(memberRow.username, 'OrgMember');
  assert.equal(memberRow.orgRole, 'member');
  assert.deepEqual(memberRow.roles, { [ws1]: 'editor' });
  assert.deepEqual(body.members.find((m) => m.accountId === admin.id).roles, {});
  for (const secret of ['VAULT-SECRET-XYZ', 'WORKSPACE-KEY-SECRET', 'ORG-KEY-SECRET', wsOther, otherOrgId]) {
    assert.ok(!matrix.body.includes(secret), `matrix must not include ${secret}`);
  }
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/workspace-access`, headers: adminH })).statusCode, 200);
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/workspace-access`, headers: memberH })).statusCode, 403);
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/workspace-access`, headers: outsiderH })).statusCode, 403);

  // Admin can add a non-owner, but not grant/modify/remove an owner.
  const add = await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${ws1}/members/${freeMember.id}`, headers: adminH, payload: { role: 'editor' },
  });
  assert.equal(add.statusCode, 200, add.body);
  assert.deepEqual(add.json(), { workspaceId: ws1, accountId: freeMember.id, role: 'editor' });
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM workspace_invites WHERE workspace_id=$1', [ws1])).rows[0].c, 0, 'no invite created');
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM workspace_keys WHERE workspace_id=$1 AND user_id=$2', [ws1, freeMember.id])).rows[0].c, 0, 'no key minted');
  const change = await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${ws1}/members/${freeMember.id}`, headers: adminH, payload: { role: 'viewer' },
  });
  assert.equal(change.statusCode, 200, change.body);
  assert.equal(change.json().role, 'viewer');

  const adminGrantOwner = await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${ws1}/members/${freeMember.id}`, headers: adminH, payload: { role: 'owner' },
  });
  assert.equal(adminGrantOwner.statusCode, 403, adminGrantOwner.body);
  const adminModifyOwner = await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${ws1}/members/${owner.id}`, headers: adminH, payload: { role: 'admin' },
  });
  assert.equal(adminModifyOwner.statusCode, 403, adminModifyOwner.body);
  const adminRemoveOwner = await app.inject({
    method: 'DELETE', url: `/organizations/${orgId}/workspaces/${ws1}/members/${owner.id}`, headers: adminH,
  });
  assert.equal(adminRemoveOwner.statusCode, 403, adminRemoveOwner.body);

  // Invalid roles, cross-org workspace and non-org target.
  assert.equal((await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${ws1}/members/${member.id}`, headers: ownerH, payload: { role: 'guest' },
  })).statusCode, 400);
  assert.equal((await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${wsOther}/members/${member.id}`, headers: ownerH, payload: { role: 'editor' },
  })).statusCode, 404);
  assert.equal((await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${ws1}/members/${outsider.id}`, headers: ownerH, payload: { role: 'editor' },
  })).statusCode, 404);

  // Only org owner can remove the last workspace owner (and cannot leave it ownerless).
  const demoteLast = await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${ws1}/members/${owner.id}`, headers: ownerH, payload: { role: 'admin' },
  });
  assert.equal(demoteLast.statusCode, 409, demoteLast.body);
  const removeLast = await app.inject({
    method: 'DELETE', url: `/organizations/${orgId}/workspaces/${ws1}/members/${owner.id}`, headers: ownerH,
  });
  assert.equal(removeLast.statusCode, 409, removeLast.body);
  assert.equal((await query("SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2", [ws1, owner.id])).rows[0].role, 'owner');

  // Org owner can assign owner; then admin still cannot remove/modify that owner.
  const ownerGrant = await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${ws1}/members/${member.id}`, headers: ownerH, payload: { role: 'owner' },
  });
  assert.equal(ownerGrant.statusCode, 200, ownerGrant.body);
  assert.equal((await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [ws1, member.id])).rows[0].role, 'owner');
  const adminModifySecondOwner = await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${ws1}/members/${member.id}`, headers: adminH, payload: { role: 'editor' },
  });
  assert.equal(adminModifySecondOwner.statusCode, 403, adminModifySecondOwner.body);

  // Admin can remove non-owner; repeat 404s.
  const removed = await app.inject({
    method: 'DELETE', url: `/organizations/${orgId}/workspaces/${ws1}/members/${freeMember.id}`, headers: adminH,
  });
  assert.equal(removed.statusCode, 200, removed.body);
  assert.deepEqual(removed.json(), { removed: true });
  assert.equal((await app.inject({
    method: 'DELETE', url: `/organizations/${orgId}/workspaces/${ws1}/members/${freeMember.id}`, headers: adminH,
  })).statusCode, 404);
  assert.equal((await app.inject({
    method: 'DELETE', url: `/organizations/${orgId}/workspaces/${wsOther}/members/${member.id}`, headers: ownerH,
  })).statusCode, 404);

  // Org owner can remove an owner as long as another owner remains.
  const removeOwner = await app.inject({
    method: 'DELETE', url: `/organizations/${orgId}/workspaces/${ws1}/members/${owner.id}`, headers: ownerH,
  });
  assert.equal(removeOwner.statusCode, 200, removeOwner.body);

  // Member/outsider cannot grant or remove.
  assert.equal((await app.inject({
    method: 'PUT', url: `/organizations/${orgId}/workspaces/${ws1}/members/${outsider.id}`, headers: memberH, payload: { role: 'editor' },
  })).statusCode, 403);
  assert.equal((await app.inject({
    method: 'DELETE', url: `/organizations/${orgId}/workspaces/${ws1}/members/${member.id}`, headers: outsiderH,
  })).statusCode, 403);
});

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

async function seedOrg(orgId, members, { plan = 'team', seats = 1 } = {}) {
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

async function seedOrgWorkspace(wsId, ownerId, orgId, { isDefault = false, members = [] } = {}) {
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    [wsId, `cipher-${wsId}`, ownerId, orgId, isDefault, NOW()]
  );
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [wsId, ownerId, NOW()]);
  for (const [accountId, role] of members) {
    await query(
      'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
      [wsId, accountId, role, NOW()]
    );
  }
}

async function paidWithKey(plan = 'team') {
  const account = await register(plan);
  await query('UPDATE accounts SET kem_public_key=$1 WHERE id=$2', ['pk-test', account.id]);
  return account;
}

async function inject(app, headers, method, url, payload) {
  const opts = { method, url, headers };
  if (payload !== undefined) opts.payload = payload;
  return app.inject(opts);
}

async function wsRole(workspaceId, accountId) {
  const { rows } = await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [workspaceId, accountId]);
  return rows[0]?.role ?? null;
}

test('default workspaces: toggle, auto-join all defaults, disable cleanup, plan gate and list markers', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-default');
  const owner = await paidWithKey('enterprise');
  const admin = await paidWithKey('enterprise');
  const member = await paidWithKey('enterprise');
  const customMgr = await paidWithKey('enterprise');
  await seedOrg(orgId, [
    [owner.id, 'owner'], [admin.id, 'admin'], [member.id, 'member'], [customMgr.id, 'member'],
  ], { plan: 'enterprise', seats: 20 });

  const wsA = uid('ws-a');
  const wsB = uid('ws-b');
  const wsC = uid('ws-c');
  await seedOrgWorkspace(wsA, owner.id, orgId);
  await seedOrgWorkspace(wsB, owner.id, orgId);
  await seedOrgWorkspace(wsC, owner.id, orgId);

  const ownerH = await authHeaders(owner.id);
  const memberH = await authHeaders(member.id);

  // Custom role with workspaces.manage can toggle defaults.
  const roleRes = await inject(app, ownerH, 'POST', `/organizations/${orgId}/admin-roles`, {
    name: 'Workspace Ops', permissions: ['workspaces.manage'],
  });
  assert.equal(roleRes.statusCode, 201, roleRes.body);
  const customRoleId = roleRes.json().id;
  const assign = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/members/${customMgr.id}/admin-roles`, { roleIds: [customRoleId] });
  assert.equal(assign.statusCode, 200, assign.body);
  const customH = await authHeaders(customMgr.id);

  const enableA = await inject(app, customH, 'PUT', `/organizations/${orgId}/workspaces/${wsA}/default`, { isDefault: true });
  assert.equal(enableA.statusCode, 200, enableA.body);
  assert.deepEqual(enableA.json(), { workspaceId: wsA, isDefault: true });
  assert.equal((await query('SELECT is_default FROM workspaces WHERE id=$1', [wsA])).rows[0].is_default, true);
  for (const [id, role] of [[owner.id, 'owner'], [admin.id, 'editor'], [member.id, 'editor'], [customMgr.id, 'editor']]) {
    assert.equal(await wsRole(wsA, id), role);
  }

  const enableB = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/workspaces/${wsB}/default`, { isDefault: true });
  assert.equal(enableB.statusCode, 200, enableB.body);

  const memberDenied = await inject(app, memberH, 'PUT', `/organizations/${orgId}/workspaces/${wsA}/default`, { isDefault: false });
  assert.equal(memberDenied.statusCode, 403, memberDenied.body);
  assert.equal(memberDenied.json().error, 'org_admin_required');

  const invalidBody = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/workspaces/${wsA}/default`, { isDefault: 'yes' });
  assert.equal(invalidBody.statusCode, 400);

  const orgView = await inject(app, memberH, 'GET', `/organizations/${orgId}`);
  assert.equal(orgView.statusCode, 200, orgView.body);
  const flags = new Map(orgView.json().workspaces.map((w) => [w.id, w.isDefault]));
  assert.equal(flags.get(wsA), true);
  assert.equal(flags.get(wsB), true);
  assert.equal(flags.get(wsC), false);

  const orgWorkspaces = await inject(app, memberH, 'GET', `/organizations/${orgId}/workspaces`);
  assert.equal(orgWorkspaces.statusCode, 200, orgWorkspaces.body);
  const orgWsFlags = new Map(orgWorkspaces.json().workspaces.map((w) => [w.id, w.isDefault]));
  assert.equal(orgWsFlags.get(wsA), true);
  assert.equal(orgWsFlags.get(wsC), false);

  const list = await inject(app, memberH, 'GET', '/workspaces');
  assert.equal(list.statusCode, 200, list.body);
  const listFlags = new Map(list.json().workspaces.map((w) => [w.id, w.isDefault]));
  assert.equal(listFlags.get(wsA), true);
  assert.equal(listFlags.get(wsB), true);
  assert.ok(!listFlags.has(wsC));

  // Disabling removes all non-owner members and keys, keeping the owner intact.
  for (const uid2 of [owner.id, admin.id, member.id, customMgr.id]) {
    await query(
      'INSERT INTO workspace_keys (workspace_id, user_id, wrapped_key, created_at) VALUES ($1,$2,$3,$4)',
      [wsA, uid2, `wk-${uid2}`, NOW()]
    );
  }
  const disableA = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/workspaces/${wsA}/default`, { isDefault: false });
  assert.equal(disableA.statusCode, 200, disableA.body);
  assert.equal((await query('SELECT is_default FROM workspaces WHERE id=$1', [wsA])).rows[0].is_default, false);
  assert.equal(await wsRole(wsA, owner.id), 'owner');
  for (const uid2 of [admin.id, member.id, customMgr.id]) {
    assert.equal(await wsRole(wsA, uid2), null);
    assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_keys WHERE workspace_id=$1 AND user_id=$2', [wsA, uid2])).rows[0].c, 0);
  }
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_keys WHERE workspace_id=$1 AND user_id=$2', [wsA, owner.id])).rows[0].c, 1);

  // Re-enable A: active members are added back; expired temps are not.
  const expiredTemp = await paidWithKey('free');
  await query(
    "INSERT INTO org_members (org_id, account_id, role, expires_at, created_at) VALUES ($1,$2,'temporary_member',NOW() - INTERVAL '1 minute',$3)",
    [orgId, expiredTemp.id, NOW()]
  );
  const reEnableA = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/workspaces/${wsA}/default`, { isDefault: true });
  assert.equal(reEnableA.statusCode, 200, reEnableA.body);
  assert.equal(await wsRole(wsA, member.id), 'editor');
  assert.equal(await wsRole(wsA, expiredTemp.id), null);

  // New invite joiner auto-joins ALL default workspaces as editor, not non-default.
  const joiner = await paidWithKey('team');
  const invite = await inject(app, ownerH, 'POST', `/organizations/${orgId}/invite`, { role: 'member' });
  assert.equal(invite.statusCode, 201, invite.body);
  const joinerH = await authHeaders(joiner.id);
  const joined = await inject(app, joinerH, 'POST', `/organizations/join/${invite.json().token}`);
  assert.equal(joined.statusCode, 201, joined.body);
  assert.equal(await wsRole(wsA, joiner.id), 'editor');
  assert.equal(await wsRole(wsB, joiner.id), 'editor');
  assert.equal(await wsRole(wsC, joiner.id), null);

  // Direct add joiner also auto-joins all default workspaces as editor.
  const addedAcct = await paidWithKey('team');
  const added = await inject(app, ownerH, 'POST', `/organizations/${orgId}/members`, {
    accountId: addedAcct.id, role: 'member', wrappedKey: 'wk',
  });
  assert.equal(added.statusCode, 201, added.body);
  assert.equal(await wsRole(wsA, addedAcct.id), 'editor');
  assert.equal(await wsRole(wsB, addedAcct.id), 'editor');
  assert.equal(await wsRole(wsC, addedAcct.id), null);

  // Free orgs cannot set defaults.
  const freeOrg = uid('org-free');
  const freeOwner = await register('free');
  await seedOrg(freeOrg, [[freeOwner.id, 'owner']], { plan: 'free', seats: 1 });
  const wsFree = uid('ws-free');
  await seedOrgWorkspace(wsFree, freeOwner.id, freeOrg);
  const freeH = await authHeaders(freeOwner.id);
  const freeToggle = await inject(app, freeH, 'PUT', `/organizations/${freeOrg}/workspaces/${wsFree}/default`, { isDefault: true });
  assert.equal(freeToggle.statusCode, 403, freeToggle.body);
  assert.equal(freeToggle.json().error, 'plan_upgrade_required');

  // New org's first workspace is flagged default.
  const creator = await paidWithKey('team');
  const creatorH = await authHeaders(creator.id);
  const created = await inject(app, creatorH, 'POST', '/organizations', {
    nameEncrypted: 'fresh org',
    recipients: [{ userId: creator.id, wrappedKey: 'wk' }],
  });
  assert.equal(created.statusCode, 201, created.body);
  assert.equal(created.json().workspace.isDefault, true);
  const createdRow = (await query('SELECT is_default FROM workspaces WHERE id=$1', [created.json().workspace.id])).rows[0];
  assert.equal(createdRow.is_default, true);
});

test('collaboration.allowGuests policy rejects note invitations while public links stay separate', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-guest-policy');
  const owner = await register('team');
  const targetEmail = `guest-${crypto.randomUUID()}@test.example`;
  const target = await register('team', { email: targetEmail });
  await query('UPDATE accounts SET kem_public_key=$1 WHERE id=$2', [crypto.randomBytes(1184).toString('hex'), target.id]);
  await seedOrg(orgId, [[owner.id, 'owner']], { plan: 'team', seats: 10 });
  const wsId = uid('ws-guest');
  await seedOrgWorkspace(wsId, owner.id, orgId);

  const ownerH = await authHeaders(owner.id);
  const noteId = `note-${crypto.randomUUID()}`;

  const putPolicy = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/policy`, {
    policy: { 'collaboration.allowGuests': false }, revision: 0,
  });
  assert.equal(putPolicy.statusCode, 200, putPolicy.body);
  assert.equal(putPolicy.json().policy['collaboration.allowGuests'], false);

  const invite = await inject(app, ownerH, 'POST', `/collaboration/invite/${noteId}`, {
    email: targetEmail, role: 'editor', workspaceId: wsId,
  });
  assert.equal(invite.statusCode, 403, invite.body);
  assert.equal(invite.json().error, 'guests_disabled');

  // A permissive workspace override cannot weaken the stricter org deny.
  const wsPolicy = await inject(app, ownerH, 'PUT', `/workspaces/${wsId}/policy`, {
    policy: { 'collaboration.allowGuests': true }, revision: 0,
  });
  assert.equal(wsPolicy.statusCode, 200, wsPolicy.body);
  const inviteAgain = await inject(app, ownerH, 'POST', `/collaboration/invite/${noteId}`, {
    email: targetEmail, role: 'editor', workspaceId: wsId,
  });
  assert.equal(inviteAgain.statusCode, 403, inviteAgain.body);
  assert.equal(inviteAgain.json().error, 'guests_disabled');

  // Public link creation is governed by collaboration.allowPublicLinks only.
  const link = await inject(app, ownerH, 'POST', `/collaboration/links/${noteId}`, {
    role: 'editor', workspaceId: wsId,
  });
  assert.equal(link.statusCode, 201, link.body);

  // Re-enabling guests allows the invitation again.
  const enable = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/policy`, {
    policy: { 'collaboration.allowGuests': true }, revision: 1,
  });
  assert.equal(enable.statusCode, 200, enable.body);
  const allowed = await inject(app, ownerH, 'POST', `/collaboration/invite/${noteId}`, {
    email: targetEmail, role: 'editor', workspaceId: wsId,
  });
  assert.equal(allowed.statusCode, 201, allowed.body);
});

test('with no default workspaces new members join the organisation only', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = uid('org-no-default');
  const owner = await paidWithKey('enterprise');
  const newcomer = await paidWithKey('pro');
  await seedOrg(orgId, [[owner.id, 'owner']], { plan: 'enterprise', seats: 10 });
  await seedOrgWorkspace(uid('ws-no-default'), owner.id, orgId, { isDefault: false });

  const res = await inject(app, await authHeaders(owner.id), 'POST', `/organizations/${orgId}/members`, {
    accountId: newcomer.id, role: 'member', wrappedKey: 'wk',
  });
  assert.equal(res.statusCode, 201, res.body);
  const role = (await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, newcomer.id])).rows[0]?.role;
  assert.equal(role, 'member');
  const joined = await query(
    `SELECT COUNT(*)::int AS c FROM workspace_members wm
       JOIN workspaces w ON w.id = wm.workspace_id
      WHERE w.org_id = $1 AND wm.account_id = $2`,
    [orgId, newcomer.id]
  );
  assert.equal(joined.rows[0].c, 0, 'non-default workspaces must not auto-add new members');
});

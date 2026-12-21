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

async function seedOrg(orgId, members, { plan = 'team', seats = 5 } = {}) {
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, 'org-cipher', `slug-${orgId}`, NOW()]
  );
  for (const [accountId, role, expiresAt = null] of members) {
    await query(
      'INSERT INTO org_members (org_id, account_id, role, expires_at, created_at) VALUES ($1,$2,$3,$4,$5)',
      [orgId, accountId, role, expiresAt, NOW()]
    );
  }
  await query(
    `INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
     VALUES ($1,$2,$3,'active',$4,0,0,$5)`,
    [crypto.randomUUID(), orgId, plan, seats, NOW()]
  );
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

test('temporary members are exempt from paid-seat limits, validate expiry and are managed by owner/admin', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-temp');
  const owner = await paidWithKey('team');
  const admin = await paidWithKey('team');
  const member = await paidWithKey('team');
  const normalTarget = await paidWithKey('team');
  const temp = await paidWithKey('free');
  const temp2 = await paidWithKey('free');
  await seedOrg(orgId, [[owner.id, 'owner'], [admin.id, 'admin'], [member.id, 'member']], { plan: 'team', seats: 3 });

  const ownerH = await authHeaders(owner.id);
  const adminH = await authHeaders(admin.id);
  const memberH = await authHeaders(member.id);

  // Cap is full (3 non-temporary members, seats=3): a normal add is refused.
  const normalAdd = await inject(app, ownerH, 'POST', `/organizations/${orgId}/members`, {
    accountId: normalTarget.id, role: 'member', wrappedKey: 'wk',
  });
  assert.equal(normalAdd.statusCode, 403, normalAdd.body);
  assert.equal(normalAdd.json().error, 'seat_limit_reached');

  // A free personal-plan target can still be a temporary member, and expiry is required.
  for (const body of [
    { accountId: temp2.id, role: 'temporary_member', wrappedKey: 'wk' },
    { accountId: temp2.id, role: 'temporary_member', wrappedKey: 'wk', expiresAt: new Date(Date.now() - 60000).toISOString() },
    { accountId: temp2.id, role: 'temporary_member', wrappedKey: 'wk', durationDays: 366 },
    { accountId: temp2.id, role: 'temporary_member', wrappedKey: 'wk', expiresAt: new Date(Date.now() + 400 * 86400000).toISOString() },
    { accountId: temp2.id, role: 'temporary_member', wrappedKey: 'wk', durationDays: 0 },
  ]) {
    const bad = await inject(app, ownerH, 'POST', `/organizations/${orgId}/members`, body);
    assert.equal(bad.statusCode, 400, JSON.stringify(body));
  }

  const added = await inject(app, ownerH, 'POST', `/organizations/${orgId}/members`, {
    accountId: temp.id, role: 'temporary_member', wrappedKey: 'wk', durationDays: 7,
  });
  assert.equal(added.statusCode, 201, added.body);
  const row = (await query('SELECT role, expires_at FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, temp.id])).rows[0];
  assert.equal(row.role, 'temporary_member');
  const deltaDays = (new Date(row.expires_at).getTime() - Date.now()) / 86400000;
  assert.ok(deltaDays > 6.9 && deltaDays <= 7, `expected ~7 days, got ${deltaDays}`);

  const members = await inject(app, memberH, 'GET', `/organizations/${orgId}/members`);
  assert.equal(members.statusCode, 200, members.body);
  const listed = members.json().find((m) => m.accountId === temp.id);
  assert.equal(listed.role, 'temporary_member');
  assert.ok(listed.expiresAt && Number.isFinite(Date.parse(listed.expiresAt)));

  // Owner can change expiry; admin can extend a temp member but cannot touch normal roles.
  const extended = await inject(app, ownerH, 'PATCH', `/organizations/${orgId}/members/${temp.id}`, { durationDays: 30 });
  assert.equal(extended.statusCode, 200, extended.body);
  const row2 = (await query('SELECT expires_at FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, temp.id])).rows[0];
  assert.ok((new Date(row2.expires_at).getTime() - Date.now()) / 86400000 > 29);

  const adminExtend = await inject(app, adminH, 'PATCH', `/organizations/${orgId}/members/${temp.id}`, { durationDays: 10 });
  assert.equal(adminExtend.statusCode, 200, adminExtend.body);
  const adminRoleChange = await inject(app, adminH, 'PATCH', `/organizations/${orgId}/members/${member.id}`, { role: 'admin' });
  assert.equal(adminRoleChange.statusCode, 403, adminRoleChange.body);
  assert.equal(adminRoleChange.json().error, 'org_owner_required');

  const memberPatch = await inject(app, memberH, 'PATCH', `/organizations/${orgId}/members/${temp.id}`, { durationDays: 10 });
  assert.equal(memberPatch.statusCode, 403);

  // Expired temporary membership is auto-revoked on the next authenticated request.
  const wsId = uid('ws-temp');
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,TRUE,$5)',
    [wsId, 'e', owner.id, orgId, NOW()]
  );
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [wsId, owner.id, NOW()]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'editor',$3)", [wsId, temp.id, NOW()]);
  await query("INSERT INTO workspace_keys (workspace_id, user_id, wrapped_key, created_at) VALUES ($1,$2,'wk',$3)", [wsId, temp.id, NOW()]);
  await query("UPDATE org_members SET expires_at = NOW() - INTERVAL '1 minute' WHERE org_id=$1 AND account_id=$2", [orgId, temp.id]);

  const tempH = await authHeaders(temp.id);
  const afterExpiry = await inject(app, tempH, 'GET', `/organizations/${orgId}`);
  assert.equal(afterExpiry.statusCode, 403, afterExpiry.body);

  assert.equal((await query('SELECT COUNT(*)::int c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, temp.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_keys WHERE org_id=$1 AND user_id=$2', [orgId, temp.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsId, temp.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_keys WHERE workspace_id=$1 AND user_id=$2', [wsId, temp.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspaces WHERE id=$1', [wsId])).rows[0].c, 1, 'workspace notes/structure are kept');
});

test('temporary invites stay pending until approval and expiry is measured from acceptance', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-temp-invite');
  const owner = await paidWithKey('team');
  const member = await paidWithKey('team');
  const joiner = await paidWithKey('free');
  await seedOrg(orgId, [[owner.id, 'owner'], [member.id, 'member']], { plan: 'team', seats: 2 });
  const ownerH = await authHeaders(owner.id);
  const joinerH = await authHeaders(joiner.id);

  const badInvite = await inject(app, ownerH, 'POST', `/organizations/${orgId}/invite`, { role: 'temporary_member' });
  assert.equal(badInvite.statusCode, 400);
  assert.equal(badInvite.json().error, 'expires_at_required');

  const created = await inject(app, ownerH, 'POST', `/organizations/${orgId}/invite`, {
    role: 'temporary_member', durationDays: 2, requireApproval: true,
  });
  assert.equal(created.statusCode, 201, created.body);
  const createdJson = created.json();
  assert.equal(createdJson.role, 'temporary_member');
  assert.equal(createdJson.durationDays, 2);
  assert.equal(createdJson.invite.durationDays, 2);
  const token = createdJson.token;

  const pending = await inject(app, joinerH, 'POST', `/organizations/join/${token}`);
  assert.equal(pending.statusCode, 202, pending.body);
  assert.equal(pending.json().pending, true);
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, joiner.id])).rows[0].c, 0);

  const approve = await inject(app, ownerH, 'POST', `/organizations/${orgId}/invite/${token}/approve`);
  assert.equal(approve.statusCode, 200, approve.body);

  const beforeAccept = Date.now();
  const joined = await inject(app, joinerH, 'POST', `/organizations/join/${token}`);
  assert.equal(joined.statusCode, 201, joined.body);
  const body = joined.json();
  assert.equal(body.role, 'temporary_member');
  assert.ok(body.expiresAt);
  const deltaDays = (Date.parse(body.expiresAt) - beforeAccept) / 86400000;
  assert.ok(deltaDays > 1.99 && deltaDays <= 2.01, `expected ~2 days from acceptance, got ${deltaDays}`);
  const row = (await query('SELECT role, expires_at FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, joiner.id])).rows[0];
  assert.equal(row.role, 'temporary_member');
  assert.ok(row.expires_at);
});

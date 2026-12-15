'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
// These fixtures sign in with password credentials, which are opt-in (S-15).
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.NOTE_HMAC_KEY = 'test-note-hmac-key-at-least-32-characters-long';
process.env.ENTERPRISE_MODE = 'false';
delete process.env.PLAN_OVERRIDE;

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { makeAccount, authHeaders } = require('./helpers/factory');
const { buildApp } = require('../src/server');

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
});

test.after(async () => {
  await close();
});

async function inject(app, headers, method, url, payload) {
  const opts = { method, url, headers };
  if (payload !== undefined) opts.payload = payload;
  return app.inject(opts);
}

async function seedOrgWithMembers(orgId, ownerId, others = []) {
  const now = new Date().toISOString();
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, 'e', `slug-${orgId}`, now]
  );
  await query(
    'INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, ownerId, 'owner', now]
  );
  for (const { accountId, role } of others) {
    await query(
      'INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
      [orgId, accountId, role, now]
    );
  }
}

// Org with two workspaces; `memberId` is an editor in both with two device envelopes each.
async function seedOrgWorkspaces(orgId, ownerId, memberId) {
  const now = new Date().toISOString();
  const ws1 = `ws-${crypto.randomUUID().slice(0, 8)}`;
  const ws2 = `ws-${crypto.randomUUID().slice(0, 8)}`;
  for (const ws of [ws1, ws2]) {
    await query(
      'INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1,$2,$3,$4,$5)',
      [ws, 'e', ownerId, orgId, now]
    );
    await query(
      'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
      [ws, ownerId, 'owner', now]
    );
    await query(
      'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
      [ws, memberId, 'editor', now]
    );
    for (const deviceId of ['default', 'laptop']) {
      await query(
        'INSERT INTO workspace_keys (workspace_id, user_id, device_id, wrapped_key, created_at) VALUES ($1,$2,$3,$4,$5)',
        [ws, memberId, deviceId, 'wrapped', now]
      );
    }
  }
  return { ws1, ws2 };
}

test('removing an org member also removes their workspace memberships and envelopes', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('orgrm-owner');
  const member = await makeAccount('orgrm-member');
  await seedOrgWithMembers('org-remove-ws', owner, [{ accountId: member, role: 'member' }]);
  const { ws1, ws2 } = await seedOrgWorkspaces('org-remove-ws', owner, member);

  const ownerHeaders = await authHeaders(owner);
  const res = await inject(app, ownerHeaders, 'DELETE', `/organizations/org-remove-ws/members/${member}`);
  assert.equal(res.statusCode, 200, `expected 200, got ${res.statusCode}: ${res.body}`);

  // Org membership gone.
  const orgRows = (await query(
    'SELECT COUNT(*)::int AS c FROM org_members WHERE org_id=$1 AND account_id=$2',
    ['org-remove-ws', member]
  )).rows[0].c;
  assert.equal(orgRows, 0, 'org membership must be removed');

  // Every workspace in the org loses the member, and every device envelope with it.
  for (const ws of [ws1, ws2]) {
    const membership = (await query(
      'SELECT COUNT(*)::int AS c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2',
      [ws, member]
    )).rows[0].c;
    assert.equal(membership, 0, `workspace_members row must be gone for ${ws}`);

    const envelopes = (await query(
      'SELECT COUNT(*)::int AS c FROM workspace_keys WHERE workspace_id=$1 AND user_id=$2',
      [ws, member]
    )).rows[0].c;
    assert.equal(envelopes, 0, `all per-device envelopes must be gone for ${ws}`);
  }

  // Access is actually denied on a fresh session (org removal revokes the old one).
  const freshMemberHeaders = await authHeaders(member);
  const denied = await inject(app, freshMemberHeaders, 'GET', `/workspaces/${ws1}/members`);
  assert.equal(denied.statusCode, 403, `workspace access must be denied, got ${denied.statusCode}: ${denied.body}`);
});

test('a member who leaves an org loses workspace access too', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('orgleave-owner');
  const member = await makeAccount('orgleave-member');
  await seedOrgWithMembers('org-leave-ws', owner, [{ accountId: member, role: 'member' }]);
  const { ws1 } = await seedOrgWorkspaces('org-leave-ws', owner, member);

  const memberHeaders = await authHeaders(member);
  const res = await inject(app, memberHeaders, 'POST', '/organizations/org-leave-ws/leave');
  assert.equal(res.statusCode, 200, `expected 200, got ${res.statusCode}: ${res.body}`);

  const membership = (await query(
    'SELECT COUNT(*)::int AS c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2',
    [ws1, member]
  )).rows[0].c;
  assert.equal(membership, 0, 'leaving the org must drop workspace membership');

  const denied = await inject(app, memberHeaders, 'GET', `/workspaces/${ws1}/members`);
  assert.equal(denied.statusCode, 403, `workspace access must be denied, got ${denied.statusCode}`);
});

test('an org admin cannot remove the owner', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('orgowner-protect');
  const admin = await makeAccount('orgadmin-actor');
  await seedOrgWithMembers('org-owner-protect', owner, [{ accountId: admin, role: 'admin' }]);

  const adminHeaders = await authHeaders(admin);
  const res = await inject(app, adminHeaders, 'DELETE', `/organizations/org-owner-protect/members/${owner}`);
  assert.ok(res.statusCode >= 400 && res.statusCode < 500, `expected 4xx, got ${res.statusCode}: ${res.body}`);

  const ownerRow = (await query(
    'SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2',
    ['org-owner-protect', owner]
  )).rows[0];
  assert.equal(ownerRow.role, 'owner', 'the owner must remain');
});

test('the last owner cannot be demoted', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('orglast-owner');
  await seedOrgWithMembers('org-last-owner', owner);

  const ownerHeaders = await authHeaders(owner);
  const res = await inject(app, ownerHeaders, 'PATCH', `/organizations/org-last-owner/members/${owner}`, { role: 'admin' });
  assert.ok(res.statusCode >= 400 && res.statusCode < 500, `expected 4xx, got ${res.statusCode}: ${res.body}`);

  const ownerRow = (await query(
    'SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2',
    ['org-last-owner', owner]
  )).rows[0];
  assert.equal(ownerRow.role, 'owner', 'the org must keep an owner');
});

test('a legitimate ownership transfer promotes the target and demotes the previous owner', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('orgxfer-owner');
  const heir = await makeAccount('orgxfer-heir');
  await seedOrgWithMembers('org-xfer', owner, [{ accountId: heir, role: 'member' }]);

  const ownerHeaders = await authHeaders(owner);
  const res = await inject(app, ownerHeaders, 'PATCH', `/organizations/org-xfer/members/${heir}`, { role: 'owner' });
  assert.equal(res.statusCode, 200, `expected 200, got ${res.statusCode}: ${res.body}`);

  const heirRow = (await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', ['org-xfer', heir])).rows[0];
  const oldOwnerRow = (await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', ['org-xfer', owner])).rows[0];
  assert.equal(heirRow.role, 'owner', 'the target must become the owner');
  assert.equal(oldOwnerRow.role, 'admin', 'the previous owner must step down');

  const ownerCount = (await query(
    "SELECT COUNT(*)::int AS c FROM org_members WHERE org_id=$1 AND role='owner'",
    ['org-xfer']
  )).rows[0].c;
  assert.equal(ownerCount, 1, 'exactly one owner after transfer');
});

// SC-3-01: seats drive the team quota (100GB + 25GB × seats), so only billing
// may write them. A client-supplied seats value is rejected outright.
test('PATCH subscription rejects client-supplied seats', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('orgseats-owner');
  await seedOrgWithMembers('org-seats-patch', owner);
  await query(
    'INSERT INTO org_subscriptions (id, org_id, plan, status, seats, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    [`sub-org-seats-patch`, 'org-seats-patch', 'team', 'active', 1, new Date().toISOString()]
  );

  const ownerHeaders = await authHeaders(owner);
  for (const seats of [50, 1, 0, 1000]) {
    const res = await inject(app, ownerHeaders, 'PATCH', '/organizations/org-seats-patch/subscription', { seats });
    assert.equal(res.statusCode, 400, `seats=${seats} must be rejected: ${res.body}`);
    assert.equal(res.json().error, 'seats_not_client_settable');
  }

  const row = (await query('SELECT seats FROM org_subscriptions WHERE org_id=$1', ['org-seats-patch'])).rows[0];
  assert.equal(row.seats, 1, 'seats must be unchanged in the database');
});

// SC-3-01: members may not exceed the provisioned seat count. The cap only
// arms when billing has provisioned seats > 1 — orgs still sitting on the
// default seats=1 keep working (no per-seat checkout exists yet).
test('member add respects the provisioned seat count', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('orgcap-owner');
  const member1 = await makeAccount('orgcap-m1');
  const member2 = await makeAccount('orgcap-m2');
  const member3 = await makeAccount('orgcap-m3');
  await seedOrgWithMembers('org-cap', owner, [{ accountId: member1, role: 'member' }]);
  await query(
    'INSERT INTO org_subscriptions (id, org_id, plan, status, seats, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    ['sub-org-cap', 'org-cap', 'team', 'active', 2, new Date().toISOString()]
  );
  for (const id of [member2, member3]) {
    await query('UPDATE accounts SET kem_public_key=$1 WHERE id=$2', ['pub-key', id]);
    await query(
      'INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)',
      [`sub-${id}`, id, 'starter', 'active', 1000, 0, new Date().toISOString()]
    );
  }

  const ownerHeaders = await authHeaders(owner);
  // 2 seats, 2 members already: the next add is over the cap.
  const capped = await inject(app, ownerHeaders, 'POST', '/organizations/org-cap/members', { accountId: member2, role: 'member', wrappedKey: 'wk' });
  assert.equal(capped.statusCode, 403, `expected 403, got ${capped.statusCode}: ${capped.body}`);
  assert.equal(capped.json().error, 'seat_limit_reached');
  const count = (await query('SELECT COUNT(*)::int AS c FROM org_members WHERE org_id=$1', ['org-cap'])).rows[0].c;
  assert.equal(count, 2, 'no member row was created');
});

test('member add stays open while seats is the untouched default (1)', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('orginert-owner');
  const newcomer = await makeAccount('orginert-new');
  await seedOrgWithMembers('org-inert', owner);
  await query(
    'INSERT INTO org_subscriptions (id, org_id, plan, status, seats, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    ['sub-org-inert', 'org-inert', 'team', 'active', 1, new Date().toISOString()]
  );
  await query('UPDATE accounts SET kem_public_key=$1 WHERE id=$2', ['pub-key', newcomer]);
  await query(
    'INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)',
    [`sub-${newcomer}`, newcomer, 'starter', 'active', 1000, 0, new Date().toISOString()]
  );

  const ownerHeaders = await authHeaders(owner);
  const res = await inject(app, ownerHeaders, 'POST', '/organizations/org-inert/members', { accountId: newcomer, role: 'member', wrappedKey: 'wk' });
  assert.equal(res.statusCode, 201, `unprovisioned seats must not cap member adds: ${res.body}`);
});

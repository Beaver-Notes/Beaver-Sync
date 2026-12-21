'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';
process.env.INVITE_URL_BASE = 'https://invite.test';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { seedAccount } = require('./helpers/factory');
const emailTemplates = require('../src/email');

const sentInviteEmails = [];
const originalSendOrgInviteEmail = emailTemplates.sendOrgInviteEmail;
emailTemplates.sendOrgInviteEmail = (_app, to, data) => {
  sentInviteEmails.push({ to, ...data });
};

const { buildApp } = require('../src/server');
const { createSession } = require('../src/middleware/auth');
const { createEmailHash } = require('../src/lib/crypto');

const now = new Date().toISOString();
const PUBKEY = 'alice-pub-1';
const PUBKEY_2 = 'bob-pub-2';

// Single-use SQL variant without an org subscription row; the models-based
// factory.seedOrg always creates one, which these assertions never had.
async function seedOrg(orgId, ownerId) {
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1, $2, $3, $4)', [orgId, 'org-name', `slug-${orgId}`, now]);
  await query('INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', [orgId, ownerId, 'owner', now]);
}

async function seedPaid(accountId, plan = 'pro') {
  await query(
    'INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1,$2,$3,$4,$5,0,$6)',
    [`${accountId}-sub`, accountId, plan, 'active', 50 * 1024 * 1024 * 1024, now]
  );
}

async function inject(app, session, method, url, payload) {
  const headers = { authorization: `Bearer ${session}` };
  if (payload !== undefined) headers['content-type'] = 'application/json';
  return app.inject({ method, url, headers, payload });
}

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
  await seedAccount('inv-owner', PUBKEY);
  await seedAccount('inv-joiner', PUBKEY_2);
  await seedAccount('inv-joiner2', PUBKEY);
  // Org membership carries the org's plan into every quota gate, so a free account
  // must never be admitted. Joiners below get a paid personal subscription.
  await seedPaid('inv-joiner');
  await seedPaid('inv-joiner2');
  await seedAccount('inv-free-joiner', PUBKEY);
  await seedOrg('org-invite-1', 'inv-owner');
  await seedOrg('org-invite-2', 'inv-owner');
});

test.after(async () => {
  emailTemplates.sendOrgInviteEmail = originalSendOrgInviteEmail;
  await close();
});

test('admin creates an invite that returns a raw token and grants membership on join', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const ownerSession = await createSession('inv-owner', { headers: {} });
  const joinerSession = await createSession('inv-joiner', { headers: {} });

  const create = await inject(app, ownerSession, 'POST', '/organizations/org-invite-1/invite', { role: 'member' });
  assert.equal(create.statusCode, 201);
  const created = create.json();
  assert.ok(created.token && created.token.length === 64);
  assert.equal(created.role, 'member');
  assert.equal(created.requireApproval, false);
  assert.equal(created.maxUses, 0);
  assert.ok(created.invite && created.invite.id === created.id);
  assert.equal(created.invite.role, 'member');
  assert.equal(created.invite.status, 'active');
  assert.ok(!create.body.includes('tokenHash'));
  assert.ok(!create.body.includes('createdBy'));

  const list = await inject(app, ownerSession, 'GET', '/organizations/org-invite-1/invite');
  assert.equal(list.statusCode, 200);
  assert.equal(list.json().invites.length, 1);
  const listedInvite = list.json().invites[0];
  assert.ok(listedInvite.id);
  assert.deepEqual(Object.keys(listedInvite).sort(), [
    'createdAt', 'emailBound', 'expiresAt', 'id', 'maxUses', 'requireApproval', 'role', 'status', 'usedCount',
  ]);
  assert.equal(listedInvite.emailBound, false);
  assert.equal(listedInvite.role, 'member');
  assert.equal(listedInvite.status, 'active');
  for (const secret of [created.token, 'tokenHash', 'createdBy', 'approvedBy', 'inv-created-by']) {
    assert.ok(!list.body.includes(secret), `list must not include ${secret}`);
  }

  const join = await inject(app, joinerSession, 'POST', `/organizations/join/${created.token}`);
  assert.equal(join.statusCode, 201);
  assert.deepEqual(join.json(), { orgId: 'org-invite-1', role: 'member' });
  const membership = (await query('SELECT role FROM org_members WHERE org_id = $1 AND account_id = $2', ['org-invite-1', 'inv-joiner'])).rows[0];
  assert.equal(membership.role, 'member');

  // Plain members cannot list invite metadata; only org owner/admin can.
  const memberList = await inject(app, joinerSession, 'GET', '/organizations/org-invite-1/invite');
  assert.equal(memberList.statusCode, 403, memberList.body);

  const duplicate = await inject(app, joinerSession, 'POST', `/organizations/join/${created.token}`);
  assert.equal(duplicate.statusCode, 409);
  assert.equal(duplicate.json().error, 'already_member');
});

test('a valid invite email is sent the link once; invalid is rejected; omitted sends nothing', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const ownerSession = await createSession('inv-owner', { headers: {} });
  sentInviteEmails.length = 0;

  const create = await inject(app, ownerSession, 'POST', '/organizations/org-invite-1/invite', {
    role: 'member',
    email: 'new-person@example.com',
  });
  assert.equal(create.statusCode, 201, create.body);
  const created = create.json();
  assert.ok(created.token && created.token.length === 64);
  assert.equal(created.inviteUrl, `https://invite.test/join-org/${created.token}`);
  assert.equal(sentInviteEmails.length, 1, 'an explicit address gets exactly one email');
  assert.equal(sentInviteEmails[0].to, 'new-person@example.com');
  assert.equal(sentInviteEmails[0].inviteUrl, created.inviteUrl);
  assert.ok(!create.body.includes('new-person@example.com'), 'the address is not echoed in the response');

  sentInviteEmails.length = 0;
  const invitesBefore = (await query('SELECT COUNT(*)::int AS c FROM org_invites WHERE org_id=$1', ['org-invite-1'])).rows[0].c;
  const invalid = await inject(app, ownerSession, 'POST', '/organizations/org-invite-1/invite', {
    role: 'member',
    email: 'not-an-email',
  });
  assert.equal(invalid.statusCode, 400);
  assert.equal(invalid.json().error, 'invalid_email');
  assert.equal(sentInviteEmails.length, 0, 'an invalid address sends nothing');
  const invitesAfter = (await query('SELECT COUNT(*)::int AS c FROM org_invites WHERE org_id=$1', ['org-invite-1'])).rows[0].c;
  assert.equal(invitesAfter, invitesBefore, 'a rejected address creates no invite');

  sentInviteEmails.length = 0;
  const noEmail = await inject(app, ownerSession, 'POST', '/organizations/org-invite-1/invite', { role: 'member' });
  assert.equal(noEmail.statusCode, 201, noEmail.body);
  assert.ok(noEmail.json().token);
  assert.equal(noEmail.json().inviteUrl, `https://invite.test/join-org/${noEmail.json().token}`);
  assert.equal(sentInviteEmails.length, 0, 'omitting the address sends nothing');
});

test('an email-bound invite stores only the address HMAC and rejects another account', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const suffix = crypto.randomUUID().slice(0, 8);
  const orgId = `org-bound-${suffix}`;
  const boundEmail = 'bound-person@example.com';
  const matchId = `inv-bound-match-${suffix}`;
  const otherId = `inv-bound-other-${suffix}`;
  await seedOrg(orgId, 'inv-owner');
  await seedAccount(matchId, PUBKEY, { email: boundEmail });
  await seedAccount(otherId, PUBKEY_2, { email: `other-${suffix}@example.com` });
  await seedPaid(matchId);
  await seedPaid(otherId);

  const ownerSession = await createSession('inv-owner', { headers: {} });
  const matchSession = await createSession(matchId, { headers: {} });
  const otherSession = await createSession(otherId, { headers: {} });

  const create = await inject(app, ownerSession, 'POST', `/organizations/${orgId}/invite`, {
    role: 'member',
    email: '  Bound-Person@Example.com ',
    requireApproval: true,
  });
  assert.equal(create.statusCode, 201, create.body);
  const created = create.json();
  assert.equal(created.invite.emailBound, true);

  const stored = (await query('SELECT invited_email_hmac FROM org_invites WHERE id=$1', [created.id])).rows[0];
  assert.equal(stored.invited_email_hmac, createEmailHash(boundEmail));
  assert.ok(!create.body.includes(boundEmail), 'the address is not echoed');
  assert.ok(!create.body.includes(stored.invited_email_hmac), 'the HMAC is not echoed');

  const list = await inject(app, ownerSession, 'GET', `/organizations/${orgId}/invite`);
  assert.equal(list.statusCode, 200);
  assert.equal(list.json().invites[0].emailBound, true);
  assert.ok(!list.body.includes(stored.invited_email_hmac), 'the HMAC never leaves the server');

  const denied = await inject(app, otherSession, 'POST', `/organizations/join/${created.token}`);
  assert.equal(denied.statusCode, 403, denied.body);
  assert.deepEqual(denied.json(), {
    error: 'invite_email_mismatch',
    message: 'This invite was sent to a different email address.',
  });
  assert.equal(
    (await query('SELECT COUNT(*)::int AS c FROM org_join_requests WHERE invite_id=$1', [created.id])).rows[0].c,
    0,
    'a mismatched account creates no join request'
  );
  assert.equal(
    (await query('SELECT COUNT(*)::int AS c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, otherId])).rows[0].c,
    0
  );

  // The matching account still goes through the normal approval flow.
  const pending = await inject(app, matchSession, 'POST', `/organizations/join/${created.token}`);
  assert.equal(pending.statusCode, 202, pending.body);
  const approve = await inject(app, ownerSession, 'POST', `/organizations/${orgId}/invite/${created.token}/approve`);
  assert.equal(approve.statusCode, 200);
  const joined = await inject(app, matchSession, 'POST', `/organizations/join/${created.token}`);
  assert.equal(joined.statusCode, 201, joined.body);
  assert.deepEqual(joined.json(), { orgId, role: 'member' });
});

test('an email-less invite stays unbound and shareable', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const suffix = crypto.randomUUID().slice(0, 8);
  const orgId = `org-unbound-${suffix}`;
  const joinerId = `inv-unbound-${suffix}`;
  await seedOrg(orgId, 'inv-owner');
  await seedAccount(joinerId, PUBKEY);
  await seedPaid(joinerId);

  const ownerSession = await createSession('inv-owner', { headers: {} });
  const joinerSession = await createSession(joinerId, { headers: {} });

  const create = await inject(app, ownerSession, 'POST', `/organizations/${orgId}/invite`, { role: 'member' });
  assert.equal(create.statusCode, 201, create.body);
  const created = create.json();
  assert.equal(created.invite.emailBound, false);
  const stored = (await query('SELECT invited_email_hmac FROM org_invites WHERE id=$1', [created.id])).rows[0];
  assert.equal(stored.invited_email_hmac, null);

  const join = await inject(app, joinerSession, 'POST', `/organizations/join/${created.token}`);
  assert.equal(join.statusCode, 201, join.body);
  assert.deepEqual(join.json(), { orgId, role: 'member' });
});

test('a keyless user cannot join via invite and is rejected with 403 keypair_required', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await seedAccount('inv-keyless', null);
  const ownerSession = await createSession('inv-owner', { headers: {} });
  const keylessSession = await createSession('inv-keyless', { headers: {} });

  const create = await inject(app, ownerSession, 'POST', '/organizations/org-invite-1/invite', { role: 'member' });
  assert.equal(create.statusCode, 201);
  const token = create.json().token;

  const join = await inject(app, keylessSession, 'POST', `/organizations/join/${token}`);
  assert.equal(join.statusCode, 403);
  assert.equal(join.json().error, 'keypair_required');
  const membership = (await query('SELECT COUNT(*)::int AS count FROM org_members WHERE org_id = $1 AND account_id = $2', ['org-invite-1', 'inv-keyless'])).rows[0].count;
  assert.equal(membership, 0);
});

test('a require-approval invite is pending until an admin approves it, then join succeeds', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const ownerSession = await createSession('inv-owner', { headers: {} });
  const joinerSession = await createSession('inv-joiner2', { headers: {} });

  const create = await inject(app, ownerSession, 'POST', '/organizations/org-invite-2/invite', { role: 'member', requireApproval: true });
  assert.equal(create.statusCode, 201);
  const token = create.json().token;
  assert.equal(create.json().requireApproval, true);

  const pending = await inject(app, joinerSession, 'POST', `/organizations/join/${token}`);
  assert.equal(pending.statusCode, 202);
  assert.deepEqual(pending.json(), { pending: true, message: 'Join request requires approval.' });
  assert.equal((await query('SELECT COUNT(*)::int AS count FROM org_members WHERE org_id = $1 AND account_id = $2', ['org-invite-2', 'inv-joiner2'])).rows[0].count, 0);

  const approve = await inject(app, ownerSession, 'POST', '/organizations/org-invite-2/invite/' + token + '/approve');
  assert.equal(approve.statusCode, 200);
  assert.deepEqual(approve.json(), { approved: true });

  const join = await inject(app, joinerSession, 'POST', `/organizations/join/${token}`);
  assert.equal(join.statusCode, 201);
  assert.deepEqual(join.json(), { orgId: 'org-invite-2', role: 'member' });
});

test('require-approval is per-user: approving one requester does not unlock the link', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  await seedOrg('org-invite-3', 'inv-owner');
  await seedAccount('inv-requester-a', PUBKEY);
  await seedAccount('inv-requester-b', PUBKEY_2);
  await seedPaid('inv-requester-a');
  await seedPaid('inv-requester-b');

  const ownerSession = await createSession('inv-owner', { headers: {} });
  const aSession = await createSession('inv-requester-a', { headers: {} });
  const bSession = await createSession('inv-requester-b', { headers: {} });

  const create = await inject(app, ownerSession, 'POST', '/organizations/org-invite-3/invite', { role: 'member', requireApproval: true });
  assert.equal(create.statusCode, 201);
  const token = create.json().token;

  const pendingA = await inject(app, aSession, 'POST', `/organizations/join/${token}`);
  assert.equal(pendingA.statusCode, 202, pendingA.body);

  const approve = await inject(app, ownerSession, 'POST', `/organizations/org-invite-3/invite/${token}/approve`);
  assert.equal(approve.statusCode, 200);

  const joinA = await inject(app, aSession, 'POST', `/organizations/join/${token}`);
  assert.equal(joinA.statusCode, 201, joinA.body);

  // A second, different requester must still need their own approval: one
  // approval must not turn the link into an unlimited self-join.
  const pendingB = await inject(app, bSession, 'POST', `/organizations/join/${token}`);
  assert.equal(pendingB.statusCode, 202, `a new requester must not auto-join, got ${pendingB.statusCode}: ${pendingB.body}`);
  const bCount = (await query('SELECT COUNT(*)::int AS count FROM org_members WHERE org_id=$1 AND account_id=$2', ['org-invite-3', 'inv-requester-b'])).rows[0].count;
  assert.equal(bCount, 0, 'requester B must not be a member without their own approval');
});

test('revoked invites are rejected with 404 on join', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const ownerSession = await createSession('inv-owner', { headers: {} });
  const joinerSession = await createSession('inv-joiner', { headers: {} });

  const create = await inject(app, ownerSession, 'POST', '/organizations/org-invite-1/invite', { role: 'member' });
  assert.equal(create.statusCode, 201);
  const token = create.json().token;

  const revoke = await inject(app, ownerSession, 'DELETE', `/organizations/org-invite-1/invite/${token}`);
  assert.equal(revoke.statusCode, 200);
  assert.deepEqual(revoke.json(), { revoked: true });

  const join = await inject(app, joinerSession, 'POST', `/organizations/join/${token}`);
  assert.equal(join.statusCode, 404);
  assert.equal(join.json().error, 'invite_not_found');
});

test('revoking an invite by its listed id works for the organisation admin UI', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const ownerSession = await createSession('inv-owner', { headers: {} });
  const joinerSession = await createSession('inv-joiner', { headers: {} });

  const create = await inject(app, ownerSession, 'POST', '/organizations/org-invite-1/invite', { role: 'member' });
  assert.equal(create.statusCode, 201);
  const { token, id } = create.json();

  const revoke = await inject(app, ownerSession, 'DELETE', `/organizations/org-invite-1/invite/${id}`);
  assert.equal(revoke.statusCode, 200);
  assert.deepEqual(revoke.json(), { revoked: true });

  const join = await inject(app, joinerSession, 'POST', `/organizations/join/${token}`);
  assert.equal(join.statusCode, 404);
  assert.equal(join.json().error, 'invite_not_found');
});

test('public-keys returns only collaborators with keypairs and 403s for outsiders', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  await seedAccount('pk-owner', PUBKEY);
  await seedAccount('pk-user1', PUBKEY_2);
  await seedAccount('pk-user2', null);
  await seedAccount('pk-outsider', PUBKEY);
  const nowRoles = { 'pk-owner': 'editor', 'pk-user1': 'viewer', 'pk-user2': 'editor' };
  for (const uid of ['pk-owner', 'pk-user1', 'pk-user2']) {
    await query(
      'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
      ['note-pubkey-test', uid, 'pk-owner', nowRoles[uid], now]
    );
  }

  const ownerSession = await createSession('pk-owner', { headers: {} });
  const outsiderSession = await createSession('pk-outsider', { headers: {} });

  const response = await inject(app, ownerSession, 'GET', '/collaboration/public-keys/note-pubkey-test');
  assert.equal(response.statusCode, 200);
  // Flat per-device entries carrying the invited role verbatim: a `viewer`
  // must never be reported as `editor`, which would widen their access.
  const expected = [
    { userId: 'pk-owner', username: 'pk-owner', role: 'editor', deviceId: 'default', kemPublicKey: PUBKEY, hasEnvelope: false },
    { userId: 'pk-user1', username: 'pk-user1', role: 'viewer', deviceId: 'default', kemPublicKey: PUBKEY_2, hasEnvelope: false },
  ];
  assert.deepEqual(
    response.json().collaborators.sort((a, b) => a.userId.localeCompare(b.userId)),
    expected.sort((a, b) => a.userId.localeCompare(b.userId))
  );

  const forbidden = await inject(app, outsiderSession, 'GET', '/collaboration/public-keys/note-pubkey-test');
  assert.equal(forbidden.statusCode, 403);
  // The endpoint now bootstraps ownership on first touch; a non-owner's
  // claim is refused with note_ownership_required (still 403).
  assert.equal(forbidden.json().error, 'note_ownership_required');
});

test('a free account cannot join a team org through an invite link', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const ownerSession = await createSession('inv-owner', { headers: {} });
  const freeSession = await createSession('inv-free-joiner', { headers: {} });

  const create = await inject(app, ownerSession, 'POST', '/organizations/org-invite-2/invite', { role: 'member' });
  assert.equal(create.statusCode, 201);

  const join = await inject(app, freeSession, 'POST', `/organizations/join/${create.json().token}`);
  assert.equal(
    join.statusCode, 403,
    'a free account in org_members inherits the org plan for every quota gate, so it must not be admitted');
  assert.equal(join.json().error, 'plan_upgrade_required');

  const { rows } = await query('SELECT 1 FROM org_members WHERE org_id=$1 AND account_id=$2', ['org-invite-2', 'inv-free-joiner']);
  assert.equal(rows.length, 0, 'no membership row may be left behind by a refused join');
});

test('org invite join adds membership to the default org workspace and resolves the org plan for it', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = `org-ws-${crypto.randomBytes(4).toString('hex')}`;
  const defaultWs = `ws-default-${crypto.randomBytes(4).toString('hex')}`;
  const laterWs = `ws-later-${crypto.randomBytes(4).toString('hex')}`;
  const joinerId = `inv-ws-joiner-${crypto.randomBytes(4).toString('hex')}`;
  await seedAccount(joinerId, PUBKEY);
  await seedPaid(joinerId, 'pro');
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)', [orgId, 'org-name', `slug-${orgId}`, now]);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [orgId, 'inv-owner', now]);
  await query("INSERT INTO org_subscriptions (id, org_id, plan, status, seats, created_at) VALUES ($1,$2,'team','active',5,$3)", [`sub-${orgId}`, orgId, now]);
  const earlier = new Date(Date.parse(now) - 1000).toISOString();
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,TRUE,$5)', [defaultWs, '', 'inv-owner', orgId, earlier]);
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,FALSE,$5)', [laterWs, '', 'inv-owner', orgId, now]);
  for (const ws of [defaultWs, laterWs]) {
    await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [ws, 'inv-owner', now]);
  }

  const ownerSession = await createSession('inv-owner', { headers: {} });
  const joinerSession = await createSession(joinerId, { headers: {} });
  const create = await inject(app, ownerSession, 'POST', `/organizations/${orgId}/invite`, { role: 'member' });
  assert.equal(create.statusCode, 201, create.body);
  const { token } = create.json();

  const join = await inject(app, joinerSession, 'POST', `/organizations/join/${token}`);
  assert.equal(join.statusCode, 201, join.body);
  assert.deepEqual(join.json(), { orgId, role: 'member' });

  const orgRole = (await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, joinerId])).rows[0].role;
  assert.equal(orgRole, 'member');
  const wsRole = (await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [defaultWs, joinerId])).rows[0]?.role;
  assert.equal(wsRole, 'editor', 'joiner becomes editor of the default org workspace');
  const laterCount = (await query('SELECT COUNT(*)::int AS c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [laterWs, joinerId])).rows[0].c;
  assert.equal(laterCount, 0, 'only the default org workspace is auto-joined');
  const envelopes = (await query('SELECT COUNT(*)::int AS c FROM workspace_keys WHERE user_id=$1', [joinerId])).rows[0].c;
  assert.equal(envelopes, 0, 'join must not invent workspace key envelopes');

  const plans = await inject(app, joinerSession, 'GET', `/plans?workspaceId=${defaultWs}`);
  assert.equal(plans.statusCode, 200, plans.body);
  assert.equal(plans.json().plan, 'team', 'org-owned workspace plan resolves the org subscription');
  assert.equal(plans.json().seats, 5);
});


test('deleting a zero-workspace org removes org_keys and scope_policies in the same transaction', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const ownerSession = await createSession('inv-owner', { headers: {} });
  const orgId = `org-delete-${crypto.randomUUID().slice(0, 8)}`;
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, 'org-name', `slug-${orgId}`, now]);
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)",
    [orgId, 'inv-owner', now]);
  await query('INSERT INTO org_keys (org_id, user_id, wrapped_key, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, 'inv-owner', 'ORG-KEY-WRAPPED', now]);
  await query(
    `INSERT INTO scope_policies (scope_type, scope_id, policy, revision, updated_by, updated_at)
     VALUES ('org', $1, $2::jsonb, 1, 'test', NOW())`,
    [orgId, JSON.stringify({ values: { 'security.allowExport': false }, locked: [] })]
  );

  const blockedWorld = await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1,$2,$3,$4,$5)',
    [`ws-block-${orgId}`, '', 'inv-owner', orgId, now]).catch(() => null);
  assert.ok(blockedWorld, 'seed workspace for guard check');
  const blocked = await inject(app, ownerSession, 'DELETE', `/organizations/${orgId}`);
  assert.equal(blocked.statusCode, 400, blocked.body);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM org_keys WHERE org_id=$1', [orgId])).rows[0].c, 1);
  assert.equal((await query("SELECT COUNT(*)::int AS c FROM scope_policies WHERE scope_type='org' AND scope_id=$1", [orgId])).rows[0].c, 1);
  await query('DELETE FROM workspaces WHERE org_id=$1', [orgId]);

  const res = await inject(app, ownerSession, 'DELETE', `/organizations/${orgId}`);
  assert.equal(res.statusCode, 200, res.body);
  assert.deepEqual(res.json(), { deleted: true });
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM organizations WHERE id=$1', [orgId])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM org_members WHERE org_id=$1', [orgId])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM org_keys WHERE org_id=$1', [orgId])).rows[0].c, 0);
  assert.equal((await query("SELECT COUNT(*)::int AS c FROM scope_policies WHERE scope_type='org' AND scope_id=$1", [orgId])).rows[0].c, 0);
});

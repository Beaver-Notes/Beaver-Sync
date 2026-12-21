'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long-ws';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.AUTH_RATE_LIMIT_PER_MINUTE = '100';
process.env.LEGACY_AUTH_ENABLED = 'true';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const { Account, Session, RefreshToken, Workspace, WorkspaceMember, Subscription, Organization, OrgMember } = require('../src/models');
const { hashSessionId } = require('../src/lib/crypto');
const mlkem = require('../src/lib/mlkem');

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
  await mlkem.init();
});

test.after(async () => {
  await close();
});

async function makeAccount(email, { username } = {}) {
  const { createEmailHash } = require('../src/lib/crypto');
  const emailHash = createEmailHash(email);
  const kdfSalt = crypto.randomBytes(32).toString('hex');
  const data = {
    emailHmac: emailHash,
    emailSealed: await mlkem.encryptMetadata(email),
    passwordHash: null,
    kdfSalt,
  };
  if (username) data.username = username;
  const account = await Account.create(data);
  await Subscription.create({
    accountId: account.id,
    plan: 'team',
    status: 'active',
    storageQuotaBytes: 50 * 1024 * 1024 * 1024,
    createdAt: new Date(),
  });
  return account;
}

async function makeSession(userId, workspaceId) {
  const rawId = crypto.randomBytes(32).toString('base64url');
  const idHash = hashSessionId(rawId);
  const now = new Date();
  await Session.create({
    idHash,
    accountId: userId,
    workspaceId: workspaceId ?? null,
    deviceLabel: 'Test Device',
    ipSubnet: '127.0.0',
    expiresAt: new Date(now.getTime() + 3600_000),
    lastSeenAt: now,
    revoked: false,
  });
  return { rawId, idHash };
}

async function makeRefreshToken(userId, workspaceId) {
  const idHash = crypto.randomBytes(32).toString('hex');
  const now = new Date();
  await RefreshToken.create({
    idHash,
    accountId: userId,
    workspaceId: workspaceId ?? null,
    deviceLabel: 'Test Device',
    expiresAt: new Date(now.getTime() + 3600_000).toISOString(),
    createdAt: now.toISOString(),
    revoked: 0,
  });
  return { idHash };
}

test('removing a workspace member drops membership without revoking any session', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('owner-ws@example.com');
  const member = await makeAccount('member-ws@example.com');

  const nameEncrypted = await mlkem.encryptMetadata('Test Workspace');
  const workspace = await Workspace.create({
    nameEncrypted,
    ownerId: owner.id,
    createdAt: new Date(),
  });
  await WorkspaceMember.create({
    workspaceId: workspace.id,
    accountId: owner.id,
    role: 'owner',
    createdAt: new Date(),
  });
  await WorkspaceMember.create({
    workspaceId: workspace.id,
    accountId: member.id,
    role: 'editor',
    createdAt: new Date(),
  });

  const wsSession = await makeSession(member.id, workspace.id);
  const accountSession = await makeSession(member.id, null);

  const ownerRawId = crypto.randomBytes(32).toString('base64url');
  const ownerIdHash = hashSessionId(ownerRawId);
  const now = new Date();
  await Session.create({
    idHash: ownerIdHash,
    accountId: owner.id,
    workspaceId: null,
    deviceLabel: 'Owner Device',
    ipSubnet: '127.0.0',
    expiresAt: new Date(now.getTime() + 3600_000),
    lastSeenAt: now,
    revoked: false,
  });

  const res = await app.inject({
    method: 'DELETE',
    url: `/workspaces/${workspace.id}/members/${member.id}`,
    headers: { authorization: `Bearer ${ownerRawId}` },
  });

  assert.equal(res.statusCode, 200, `Expected 200, got ${res.statusCode}: ${res.body}`);

  const wsSessAfter = await Session.findOne({ idHash: wsSession.idHash }).lean();
  const acctSessAfter = await Session.findOne({ idHash: accountSession.idHash }).lean();

  // Workspace removal is membership-only: revoking sessions would log the
  // member out of unrelated workspaces (sessions are account-scoped).
  assert.equal(wsSessAfter.revoked, 0, 'workspace removal must not revoke the member\'s sessions');
  assert.equal(acctSessAfter.revoked, 0, 'account-wide session must NOT be revoked by a workspace removal');
});

test('admin removing a workspace member also drops membership without revoking sessions', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('owner-admin@example.com');
  const member = await makeAccount('member-admin@example.com');

  const nameEncrypted = await mlkem.encryptMetadata('Admin Workspace');
  const workspace = await Workspace.create({
    nameEncrypted,
    ownerId: owner.id,
    createdAt: new Date(),
  });
  await WorkspaceMember.create({
    workspaceId: workspace.id,
    accountId: owner.id,
    role: 'owner',
    createdAt: new Date(),
  });
  await WorkspaceMember.create({
    workspaceId: workspace.id,
    accountId: member.id,
    role: 'editor',
    createdAt: new Date(),
  });

  const wsSession = await makeSession(member.id, workspace.id);
  const accountSession = await makeSession(member.id, null);

  const ownerRawId = crypto.randomBytes(32).toString('base64url');
  const ownerIdHash = hashSessionId(ownerRawId);
  const now = new Date();
  await Session.create({
    idHash: ownerIdHash,
    accountId: owner.id,
    workspaceId: null,
    deviceLabel: 'Owner Device',
    ipSubnet: '127.0.0',
    expiresAt: new Date(now.getTime() + 3600_000),
    lastSeenAt: now,
    revoked: false,
  });

  const res = await app.inject({
    method: 'DELETE',
    url: `/admin/workspaces/${workspace.id}/members/${member.id}`,
    headers: { authorization: `Bearer ${ownerRawId}` },
  });

  assert.equal(res.statusCode, 200, `Expected 200, got ${res.statusCode}: ${res.body}`);

  const wsSessAfter = await Session.findOne({ idHash: wsSession.idHash }).lean();
  const acctSessAfter = await Session.findOne({ idHash: accountSession.idHash }).lean();

  assert.equal(wsSessAfter.revoked, 0, 'admin workspace removal must not revoke the member\'s sessions');
  assert.equal(acctSessAfter.revoked, 0, 'account-wide session must NOT be revoked by a workspace removal');
});

test('admin members endpoint joins username but never email onto each member', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('owner-names@example.com', { username: 'owner-names' });
  const member = await makeAccount('member-names@example.com', { username: 'alice' });

  const nameEncrypted = await mlkem.encryptMetadata('Names Workspace');
  const workspace = await Workspace.create({
    nameEncrypted,
    ownerId: owner.id,
    createdAt: new Date(),
  });
  await WorkspaceMember.create({
    workspaceId: workspace.id,
    accountId: owner.id,
    role: 'owner',
    createdAt: new Date(),
  });
  await WorkspaceMember.create({
    workspaceId: workspace.id,
    accountId: member.id,
    role: 'editor',
    createdAt: new Date(),
  });

  const ownerRawId = crypto.randomBytes(32).toString('base64url');
  await Session.create({
    idHash: hashSessionId(ownerRawId),
    accountId: owner.id,
    workspaceId: null,
    deviceLabel: 'Owner Device',
    ipSubnet: '127.0.0',
    expiresAt: new Date(Date.now() + 3600_000),
    lastSeenAt: new Date(),
    revoked: false,
  });

  const res = await app.inject({
    method: 'GET',
    url: `/admin/workspaces/${workspace.id}/members`,
    headers: { authorization: `Bearer ${ownerRawId}` },
  });

  assert.equal(res.statusCode, 200, `Expected 200, got ${res.statusCode}: ${res.body}`);
  const members = res.json().members;
  const alice = members.find((m) => m.role === 'editor');
  assert.equal(alice.userId, member.id, 'raw id stays available as the stable identifier');
  assert.equal(alice.username, 'alice', 'username is joined for the human identity');
  assert.equal('email' in alice, false, 'member email must never be exposed to owners/admins');
  assert.equal(
    JSON.stringify(members).includes('member-names@example.com'),
    false,
    'the roster response must not contain another member\'s email anywhere',
  );
});

test('removing a member from an organization revokes only that org\'s sessions', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('owner-org-remove@example.com');
  const member = await makeAccount('member-org-remove@example.com');

  await Organization.create({ id: 'org-remove-1', nameEncrypted: 'e', slug: 'org-remove-1', createdAt: new Date() });
  await OrgMember.create({ orgId: 'org-remove-1', accountId: owner.id, role: 'owner', createdAt: new Date() });
  await OrgMember.create({ orgId: 'org-remove-1', accountId: member.id, role: 'member', createdAt: new Date() });
  const workspace = await Workspace.create({
    nameEncrypted: await mlkem.encryptMetadata('Org Workspace'),
    ownerId: owner.id,
    orgId: 'org-remove-1',
    createdAt: new Date(),
  });

  const orgSession = await makeSession(member.id, workspace.id);
  const personalSession = await makeSession(member.id, null);

  const personal = await Workspace.create({
    nameEncrypted: await mlkem.encryptMetadata('Personal Workspace'),
    ownerId: member.id,
    createdAt: new Date(),
  });
  // A session/token bound to a workspace outside the target org must survive,
  // alongside the account-wide (workspace_id NULL) ones.
  const personalWorkspaceSession = await makeSession(member.id, personal.id);
  const orgRefresh = await makeRefreshToken(member.id, workspace.id);
  const personalRefresh = await makeRefreshToken(member.id, personal.id);
  const accountRefresh = await makeRefreshToken(member.id, null);
  const now = new Date().toISOString();
  for (const [workspaceId, noteId] of [[workspace.id, 'note-org-remove'], [personal.id, 'note-personal-remove']]) {
    await query(
      `INSERT INTO yjs_doc_updates (id, workspace_id, note_id, update_data, device_id, clock, ts, created_at)
       VALUES ($1, $2, $3, $4, 'test', 1, $5, $6)`,
      [crypto.randomUUID(), workspaceId, noteId, Buffer.from('x'), Date.now(), now]
    );
    await query(
      `INSERT INTO note_keys (note_id, user_id, device_id, wrapped_key, created_at)
       VALUES ($1, $2, 'default', 'x', $3)`,
      [noteId, member.id, now]
    );
  }

  const ownerRawId = crypto.randomBytes(32).toString('base64url');
  await Session.create({
    idHash: hashSessionId(ownerRawId),
    accountId: owner.id,
    workspaceId: null,
    deviceLabel: 'Owner Device',
    ipSubnet: '127.0',
    expiresAt: new Date(Date.now() + 3600_000),
    lastSeenAt: new Date(),
    revoked: false,
  });

  const res = await app.inject({
    method: 'DELETE',
    url: '/organizations/org-remove-1/members/' + member.id,
    headers: { authorization: `Bearer ${ownerRawId}` },
  });

  assert.equal(res.statusCode, 200, `Expected 200, got ${res.statusCode}: ${res.body}`);
  const orgAfter = await Session.findOne({ idHash: orgSession.idHash }).lean();
  assert.equal(orgAfter.revoked, 1, 'org removal must revoke sessions tied to that org\'s workspaces');
  const personalAfter = await Session.findOne({ idHash: personalSession.idHash }).lean();
  assert.equal(personalAfter.revoked, 0, 'org removal must not log the account out of unrelated workspaces');
  const personalWorkspaceAfter = await Session.findOne({ idHash: personalWorkspaceSession.idHash }).lean();
  assert.equal(personalWorkspaceAfter.revoked, 0, 'a session bound to another workspace must survive');
  assert.equal((await RefreshToken.findOne({ idHash: orgRefresh.idHash }).lean()).revoked, 1, 'org-scoped refresh tokens are revoked');
  assert.equal((await RefreshToken.findOne({ idHash: personalRefresh.idHash }).lean()).revoked, 0, 'other-workspace refresh tokens stay valid');
  assert.equal((await RefreshToken.findOne({ idHash: accountRefresh.idHash }).lean()).revoked, 0, 'account-wide refresh tokens stay valid');
  const { rows: remainingKeys } = await query('SELECT note_id FROM note_keys WHERE user_id = $1', [member.id]);
  assert.deepEqual(remainingKeys.map((r) => r.note_id), ['note-personal-remove'], 'org note-key envelopes are removed, personal ones stay');
});

test('admin cannot revoke another user\'s account-wide (non-workspace) session', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('owner-revoke@example.com');
  const other = await makeAccount('other-revoke@example.com');

  const otherRawId = crypto.randomBytes(32).toString('base64url');
  const otherIdHash = hashSessionId(otherRawId);
  const now = new Date();
  await Session.create({
    idHash: otherIdHash,
    accountId: other.id,
    workspaceId: null,
    deviceLabel: 'Other Device',
    ipSubnet: '127.0.0',
    expiresAt: new Date(now.getTime() + 3600_000),
    lastSeenAt: now,
    revoked: false,
  });

  const ownerRawId = crypto.randomBytes(32).toString('base64url');
  const ownerIdHash = hashSessionId(ownerRawId);
  await Session.create({
    idHash: ownerIdHash,
    accountId: owner.id,
    workspaceId: null,
    deviceLabel: 'Owner Device',
    ipSubnet: '127.0.0',
    expiresAt: new Date(now.getTime() + 3600_000),
    lastSeenAt: now,
    revoked: false,
  });

  const res = await app.inject({
    method: 'DELETE',
    url: `/admin/sessions/${otherIdHash}`,
    headers: { authorization: `Bearer ${ownerRawId}` },
  });

  assert.equal(res.statusCode, 403, 'should forbid revoking account-wide session of another user');
  assert.equal(res.json().error, 'forbidden');

  const sessAfter = await Session.findOne({ idHash: otherIdHash }).lean();
  assert.equal(sessAfter.revoked, 0, 'session should still be active');
});

test('workspace owner can revoke a session issued by their workspace SSO', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await makeAccount('owner-ws-sso@example.com');
  const member = await makeAccount('member-ws-sso@example.com');

  const nameEncrypted = await mlkem.encryptMetadata('SSO Workspace');
  const workspace = await Workspace.create({
    nameEncrypted,
    ownerId: owner.id,
    createdAt: new Date(),
  });
  await WorkspaceMember.create({
    workspaceId: workspace.id,
    accountId: owner.id,
    role: 'owner',
    createdAt: new Date(),
  });
  await WorkspaceMember.create({
    workspaceId: workspace.id,
    accountId: member.id,
    role: 'editor',
    createdAt: new Date(),
  });

  const wsSession = await makeSession(member.id, workspace.id);

  const ownerRawId = crypto.randomBytes(32).toString('base64url');
  const ownerIdHash = hashSessionId(ownerRawId);
  const now = new Date();
  await Session.create({
    idHash: ownerIdHash,
    accountId: owner.id,
    workspaceId: null,
    deviceLabel: 'Owner Device',
    ipSubnet: '127.0.0',
    expiresAt: new Date(now.getTime() + 3600_000),
    lastSeenAt: now,
    revoked: false,
  });

  const res = await app.inject({
    method: 'DELETE',
    url: `/admin/sessions/${wsSession.idHash}`,
    headers: { authorization: `Bearer ${ownerRawId}` },
  });

  assert.equal(res.statusCode, 200, `Expected 200, got ${res.statusCode}: ${res.body}`);
  const sessAfter = await Session.findOne({ idHash: wsSession.idHash }).lean();
  assert.equal(sessAfter.revoked, 1, 'workspace-scoped session should be revoked');
});

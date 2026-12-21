'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';
process.env.INVITE_URL_BASE = 'https://invite.test';
process.env.COOKIE_SECRET = process.env.COOKIE_SECRET || 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = process.env.SESSION_HMAC_KEY || 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = process.env.EMAIL_HMAC_KEY || 'test-email-hmac-key-at-least-32-characters-long';
process.env.NOTE_HMAC_KEY = process.env.NOTE_HMAC_KEY || 'test-note-hmac-key-at-least-32-characters-long';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { register, authHeaders } = require('./helpers/factory');
const { hashSessionId } = require('../src/lib/crypto');
const email = require('../src/email');

const sentEmails = [];
const originalSendWorkspaceInviteEmail = email.sendWorkspaceInviteEmail;
email.sendWorkspaceInviteEmail = (_app, userId, data) => {
  sentEmails.push({ userId, ...data });
};

const { buildApp } = require('../src/server');

const NOW = () => new Date().toISOString();
const uid = (p) => `${p}-${crypto.randomUUID().slice(0, 8)}`;

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => {
  email.sendWorkspaceInviteEmail = originalSendWorkspaceInviteEmail;
  await close();
});

async function seedWorkspace(wsId, ownerId) {
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1,$2,$3,$4)', [wsId, 'ws-name-cipher', ownerId, NOW()]);
  await query("INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [wsId, ownerId, NOW()]);
}

async function addMember(wsId, accountId, role) {
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)', [wsId, accountId, role, NOW()]);
}

async function makeTarget(plan, username, emailAddress) {
  const acct = await register(plan, { email: emailAddress });
  await query('UPDATE accounts SET username=$1, kem_public_key=$2 WHERE id=$3', [username, `kem-${username}`, acct.id]);
  return acct;
}

test('workspace invite list/resend/revoke lifecycle, authz and secret redaction', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  sentEmails.length = 0;

  const wsId = uid('ws-inv');
  const wsOther = uid('ws-inv-other');
  const owner = await register('team');
  const admin = await register('team');
  const editor = await register('team');
  const outsider = await register('team');
  const target = await makeTarget('pro', 'invite-target', 'target-secret@test.example');
  const target2 = await makeTarget('pro', 'invite-target2', 'target2-secret@test.example');
  const target3 = await makeTarget('pro', 'invite-target3', 'target3-secret@test.example');
  await seedWorkspace(wsId, owner.id);
  await seedWorkspace(wsOther, owner.id);
  await addMember(wsId, admin.id, 'admin');
  await addMember(wsId, editor.id, 'editor');

  const ownerH = await authHeaders(owner.id);
  const adminH = await authHeaders(admin.id);
  const editorH = await authHeaders(editor.id);
  const outsiderH = await authHeaders(outsider.id);
  const targetH = await authHeaders(target.id);
  const target2H = await authHeaders(target2.id);
  const target3H = await authHeaders(target3.id);

  const create = await app.inject({
    method: 'POST', url: `/workspaces/${wsId}/members`, headers: ownerH,
    payload: { username: 'invite-target', role: 'editor' },
  });
  assert.equal(create.statusCode, 201, create.body);
  const token = create.json().token;
  assert.ok(token);
  assert.equal(sentEmails.length, 1, 'invite creation sends the invite email');
  assert.equal(sentEmails[0].workspaceName, 'a workspace', 'email must use a neutral label, not ciphertext');
  assert.ok(!JSON.stringify(sentEmails[0]).includes('ws-name-cipher'), 'stored workspace ciphertext must never reach the email payload');

  // Listing: owner/admin only, safe metadata only.
  const deniedEditor = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/invites`, headers: editorH });
  assert.equal(deniedEditor.statusCode, 403, deniedEditor.body);
  assert.equal((await app.inject({ method: 'GET', url: `/workspaces/${wsId}/invites`, headers: outsiderH })).statusCode, 403);
  const listed = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/invites`, headers: adminH });
  assert.equal(listed.statusCode, 200, listed.body);
  const { invites } = listed.json();
  assert.equal(invites.length, 1);
  const entry = invites[0];
  assert.deepEqual(Object.keys(entry).sort(), ['accountId', 'createdAt', 'expiresAt', 'id', 'requireApproval', 'role', 'status', 'username']);
  assert.equal(entry.accountId, target.id);
  assert.equal(entry.username, 'invite-target');
  assert.equal(entry.role, 'editor');
  assert.equal(entry.requireApproval, false);
  assert.equal(entry.status, 'pending');
  assert.ok(entry.id && entry.createdAt && entry.expiresAt);
  assert.ok(!listed.body.includes(token), 'raw token must not leak');
  assert.ok(!listed.body.includes(hashSessionId(token)), 'token hash must not leak');
  assert.ok(!listed.body.includes('target-secret@test.example'), 'email must not leak');
  for (const secret of ['tokenHash', 'token_hash', 'email']) {
    assert.ok(!listed.body.includes(secret));
  }

  // Expired invite remains listed with status expired.
  const createExpired = await app.inject({
    method: 'POST', url: `/workspaces/${wsId}/members`, headers: ownerH,
    payload: { username: 'invite-target2', role: 'viewer' },
  });
  assert.equal(createExpired.statusCode, 201, createExpired.body);
  await query("UPDATE workspace_invites SET expires_at=$1 WHERE workspace_id=$2 AND invited_account_id=$3",
    [new Date(Date.now() - 60_000).toISOString(), wsId, target2.id]);
  const listed2 = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/invites`, headers: ownerH });
  assert.equal(listed2.statusCode, 200, listed2.body);
  const expiredEntry = listed2.json().invites.find((i) => i.accountId === target2.id);
  assert.equal(expiredEntry.status, 'expired');

  // Resend: authz + cross-workspace 404; old token invalid, new emailed one joins.
  assert.equal((await app.inject({ method: 'POST', url: `/workspaces/${wsId}/invites/${entry.id}/resend`, headers: editorH })).statusCode, 403);
  assert.equal((await app.inject({ method: 'POST', url: `/workspaces/${wsId}/invites/${entry.id}/resend`, headers: outsiderH })).statusCode, 403);
  assert.equal((await app.inject({ method: 'POST', url: `/workspaces/${wsOther}/invites/${entry.id}/resend`, headers: ownerH })).statusCode, 404);
  assert.equal((await app.inject({ method: 'DELETE', url: `/workspaces/${wsOther}/invites/${entry.id}`, headers: ownerH })).statusCode, 404);

  sentEmails.length = 0;
  const resent = await app.inject({ method: 'POST', url: `/workspaces/${wsId}/invites/${entry.id}/resend`, headers: adminH });
  assert.equal(resent.statusCode, 200, resent.body);
  const resentBody = resent.json();
  const resentMeta = resentBody.invite || resentBody;
  assert.notEqual(resentMeta.id, entry.id, 'replacement invite gets a fresh id');
  assert.equal(resentMeta.accountId, target.id);
  assert.equal(resentMeta.role, 'editor');
  assert.equal(resentMeta.status, 'pending');
  assert.ok(!resent.body.includes('target-secret@test.example'));
  assert.ok(!resent.body.includes(hashSessionId(token)));
  assert.equal(sentEmails.length, 1, 'resend sends the invite email');
  assert.equal(sentEmails[0].userId, target.id);
  assert.equal(sentEmails[0].workspaceName, 'a workspace');
  assert.ok(!JSON.stringify(sentEmails[0]).includes('ws-name-cipher'));
  const newToken = sentEmails[0].inviteUrl.replace('https://invite.test/join-ws/', '');
  assert.ok(newToken && newToken !== token);
  assert.ok(!resent.body.includes(newToken), 'raw replacement token must not leak');
  assert.ok(!resent.body.includes(hashSessionId(newToken)));

  const oldJoin = await app.inject({ method: 'POST', url: `/workspaces/join/${token}`, headers: targetH });
  assert.equal(oldJoin.statusCode, 404, oldJoin.body);
  const newJoin = await app.inject({ method: 'POST', url: `/workspaces/join/${newToken}`, headers: targetH });
  assert.equal(newJoin.statusCode, 200, newJoin.body);
  assert.equal(newJoin.json().role, 'editor');
  const stored = await query('SELECT * FROM workspace_invites WHERE workspace_id=$1 AND id=$2', [wsId, resentMeta.id]);
  assert.equal(stored.rows.length, 1);
  assert.equal(stored.rows[0].token_hash, hashSessionId(newToken));
  assert.notEqual(stored.rows[0].token_hash, newToken, 'plaintext token is never stored');

  // Revoke: blocks the link and deletes pending approval requests.
  const createApproval = await app.inject({
    method: 'POST', url: `/workspaces/${wsId}/members`, headers: ownerH,
    payload: { username: 'invite-target3', role: 'viewer', requireApproval: true },
  });
  assert.equal(createApproval.statusCode, 201, createApproval.body);
  const approvalToken = createApproval.json().token;
  const pending = await app.inject({ method: 'POST', url: `/workspaces/join/${approvalToken}`, headers: target3H });
  assert.equal(pending.statusCode, 202, pending.body);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM workspace_join_requests WHERE workspace_id=$1', [wsId])).rows[0].c, 1);
  const approvalEntry = (await app.inject({ method: 'GET', url: `/workspaces/${wsId}/invites`, headers: ownerH })).json().invites
    .find((i) => i.accountId === target3.id);
  assert.equal(approvalEntry.requireApproval, true);
  assert.equal((await app.inject({ method: 'DELETE', url: `/workspaces/${wsId}/invites/${approvalEntry.id}`, headers: editorH })).statusCode, 403);
  const revoked = await app.inject({ method: 'DELETE', url: `/workspaces/${wsId}/invites/${approvalEntry.id}`, headers: adminH });
  assert.equal(revoked.statusCode, 200, revoked.body);
  assert.deepEqual(revoked.json(), { revoked: true });
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM workspace_join_requests WHERE workspace_id=$1', [wsId])).rows[0].c, 0);
  const joinRevoked = await app.inject({ method: 'POST', url: `/workspaces/join/${approvalToken}`, headers: target3H });
  assert.equal(joinRevoked.statusCode, 404, joinRevoked.body);
  const listedAfterRevoke = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/invites`, headers: ownerH });
  assert.ok(!listedAfterRevoke.json().invites.some((i) => i.id === approvalEntry.id));
  assert.equal((await app.inject({ method: 'DELETE', url: `/workspaces/${wsId}/invites/no-such-id`, headers: ownerH })).statusCode, 404);
});

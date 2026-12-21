'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.ACCOUNT_DELETE_RATE_LIMIT_PER_MINUTE = '100';

const bcrypt = require('bcrypt');
const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const { createSession, createRefreshToken } = require('../src/middleware/auth');
const { purgeDueAccountDeletions } = require('../src/lib/account-lifecycle');
const { createEmailHash } = require('../src/lib/crypto');
const r2 = require('../src/services/r2');

const quietLog = { info() {}, warn() {}, error() {} };
const PASSWORD = 'correct horse battery staple';

async function seedAccount(id, email, { kemPublicKey = null } = {}) {
  await query(
    `INSERT INTO accounts (id, username, email_hmac, email_sealed, password_hash, kdf_salt, created_at, email_verified, kem_public_key)
     VALUES ($1,$2,$3,$4,$5,$6,$7,true,$8)`,
    [id, id, createEmailHash(email), 'e', await bcrypt.hash(PASSWORD, 10), 'salt', new Date().toISOString(), kemPublicKey]
  );
}

async function seedWorkspace(id, ownerId, { orgId = null, isDefault = false } = {}) {
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    [id, `enc-${id}`, ownerId, orgId, isDefault, new Date().toISOString()]
  );
  await query(
    "INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)",
    [id, ownerId, new Date().toISOString()]
  );
}

async function addMember(workspaceId, accountId, role) {
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
    [workspaceId, accountId, role, new Date().toISOString()]
  );
}

function auth(token) {
  return { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
}

let origListKeys, origDel;
function stubR2(store) {
  origListKeys = r2.listKeys;
  origDel = r2.del;
  r2.listKeys = async (prefix) => [...store.keys()].filter((k) => k.startsWith(prefix));
  r2.del = async (key) => { store.delete(key); return true; };
}
function restoreR2() {
  if (origListKeys) r2.listKeys = origListKeys;
  if (origDel) r2.del = origDel;
}

test.before(async () => { await setupTestDb(); });
test.after(async () => { restoreR2(); await close(); });

test('a deletion request keeps the account and data, revokes credentials, blocks login and restores', async (t) => {
  await cleanTestDb();
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const accountId = 'acct-request';
  const wsId = 'ws-request';
  await seedAccount(accountId, 'request@test.example');
  await seedWorkspace(wsId, accountId);

  const session = await createSession(accountId, { headers: {} });
  const refresh = await createRefreshToken(accountId, session, { headers: {} });

  const res = await app.inject({
    method: 'DELETE', url: '/account', headers: auth(session),
    payload: { password: PASSWORD, workspaceActions: [{ workspaceId: wsId, action: 'delete' }] },
  });
  assert.equal(res.statusCode, 200, res.body);
  const body = res.json();
  assert.equal(body.pendingDeletion, true);
  assert.equal(typeof body.restoreToken, 'string');
  assert.ok(body.restoreToken.length >= 32);
  const purgeAfter = new Date(body.purgeAfter).getTime();
  assert.ok(purgeAfter > Date.now() + 29 * 24 * 3600 * 1000, 'retention is 30 days');

  // Nothing is deleted yet.
  assert.equal((await query('SELECT COUNT(*)::int c FROM accounts WHERE id=$1', [accountId])).rows[0].c, 1);
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspaces WHERE id=$1', [wsId])).rows[0].c, 1);
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_members WHERE workspace_id=$1', [wsId])).rows[0].c, 1);
  // Only the hash is stored.
  const stored = await query('SELECT restore_token_hash FROM account_deletions WHERE account_id=$1', [accountId]);
  assert.ok(stored.rows[0].restore_token_hash);
  assert.notEqual(stored.rows[0].restore_token_hash, body.restoreToken);

  // Credentials are revoked.
  assert.equal((await query('SELECT COUNT(*)::int c FROM sessions WHERE account_id=$1 AND revoked=0', [accountId])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM refresh_tokens WHERE account_id=$1 AND revoked=0', [accountId])).rows[0].c, 0);

  // Password login and refresh rotation are blocked with a stable error.
  const login = await app.inject({
    method: 'POST', url: '/auth/token', headers: { 'content-type': 'application/json' },
    payload: { email: 'request@test.example', password: PASSWORD },
  });
  assert.equal(login.statusCode, 403, login.body);
  assert.equal(login.json().error, 'account_pending_deletion');

  const refreshed = await app.inject({
    method: 'POST', url: '/auth/refresh', headers: { 'content-type': 'application/json' },
    payload: { refreshToken: refresh },
  });
  assert.equal(refreshed.statusCode, 403, refreshed.body);
  assert.equal(refreshed.json().error, 'account_pending_deletion', refreshed.body);

  // Wrong token is rejected, the right one restores.
  const bad = await app.inject({ method: 'POST', url: '/account/restore', headers: { 'content-type': 'application/json' }, payload: { token: 'x'.repeat(43) } });
  assert.equal(bad.statusCode, 401);
  const restored = await app.inject({ method: 'POST', url: '/account/restore', headers: { 'content-type': 'application/json' }, payload: { token: body.restoreToken } });
  assert.equal(restored.statusCode, 200, restored.body);
  assert.equal(restored.json().restored, true);
  assert.equal((await query('SELECT COUNT(*)::int c FROM account_deletions WHERE account_id=$1', [accountId])).rows[0].c, 0);

  const loginAgain = await app.inject({
    method: 'POST', url: '/auth/token', headers: { 'content-type': 'application/json' },
    payload: { email: 'request@test.example', password: PASSWORD },
  });
  assert.equal(loginAgain.statusCode, 200, loginAgain.body);
});

test('an expired restore token is rejected without deleting the pending row', async (t) => {
  await cleanTestDb();
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const accountId = 'acct-expired';
  await seedAccount(accountId, 'expired@test.example');
  const session = await createSession(accountId, { headers: {} });
  const res = await app.inject({
    method: 'DELETE', url: '/account', headers: auth(session),
    payload: { password: PASSWORD, workspaceActions: [] },
  });
  assert.equal(res.statusCode, 200, res.body);
  await query("UPDATE account_deletions SET purge_after = NOW() - interval '1 second' WHERE account_id=$1", [accountId]);

  const restored = await app.inject({
    method: 'POST', url: '/account/restore', headers: { 'content-type': 'application/json' },
    payload: { token: res.json().restoreToken },
  });
  assert.equal(restored.statusCode, 400, restored.body);
  assert.equal(restored.json().error, 'restore_expired');
  assert.equal((await query('SELECT COUNT(*)::int c FROM account_deletions WHERE account_id=$1', [accountId])).rows[0].c, 1);
});

test('the purge worker applies delete and transfer exactly, then deletes the account', async (t) => {
  await cleanTestDb();
  const store = new Map();
  stubR2(store);
  t.after(() => restoreR2());
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const accountId = 'acct-purge';
  const heirId = 'acct-heir';
  const otherId = 'acct-other';
  const wsDelete = 'ws-delete';
  const wsTransfer = 'ws-transfer';
  const wsOther = 'ws-other';
  const wsShared = 'ws-shared';
  const orgOther = 'org-other';

  await seedAccount(accountId, 'purge@test.example');
  await seedAccount(heirId, 'heir@test.example');
  await seedAccount(otherId, 'other@test.example');

  await seedWorkspace(wsDelete, accountId);
  await seedWorkspace(wsTransfer, accountId);
  await addMember(wsTransfer, heirId, 'admin');
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)',
    [orgOther, 'other-org', 'other-org', new Date().toISOString()]
  );
  await query("INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)", [orgOther, otherId, new Date().toISOString()]);
  await seedWorkspace(wsOther, otherId, { orgId: orgOther });
  // A workspace the deleting account belongs to but does not own.
  await seedWorkspace(wsShared, otherId);
  await addMember(wsShared, accountId, 'editor');

  store.set(`${accountId}/commits/c1.json`, 'x');
  store.set(`yjs/${wsDelete}/note/1.yjs`, 'x');
  store.set(`yjs/${wsTransfer}/note/1.yjs`, 'x');
  store.set(`yjs/${wsOther}/note/1.yjs`, 'x');
  store.set(`yjs/${wsShared}/note/1.yjs`, 'x');

  const session = await createSession(accountId, { headers: {} });
  const res = await app.inject({
    method: 'DELETE', url: '/account', headers: auth(session),
    payload: {
      password: PASSWORD,
      workspaceActions: [
        { workspaceId: wsDelete, action: 'delete' },
        { workspaceId: wsTransfer, action: 'transfer', newOwnerId: heirId },
      ],
    },
  });
  assert.equal(res.statusCode, 200, res.body);

  // Not due yet: the worker leaves everything untouched.
  const early = await purgeDueAccountDeletions({ log: quietLog });
  assert.equal(early.length, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM accounts WHERE id=$1', [accountId])).rows[0].c, 1);
  assert.equal((await query('SELECT COUNT(*)::int c FROM account_deletions WHERE account_id=$1', [accountId])).rows[0].c, 1);

  await query("UPDATE account_deletions SET purge_after = NOW() - interval '1 second' WHERE account_id=$1", [accountId]);
  const purged = await purgeDueAccountDeletions({ log: quietLog });
  assert.equal(purged.length, 1);

  // Deleted workspace is gone.
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspaces WHERE id=$1', [wsDelete])).rows[0].c, 0);
  // Transferred workspace survives with the new owner and an owner membership.
  const transferred = await query('SELECT owner_id FROM workspaces WHERE id=$1', [wsTransfer]);
  assert.equal(transferred.rows[0].owner_id, heirId);
  assert.equal((await query("SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2", [wsTransfer, heirId])).rows[0].role, 'owner');
  // Account is gone, pending row cascaded.
  assert.equal((await query('SELECT COUNT(*)::int c FROM accounts WHERE id=$1', [accountId])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM account_deletions WHERE account_id=$1', [accountId])).rows[0].c, 0);
  // Unrelated org/workspace data is untouched.
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspaces WHERE id=$1', [wsOther])).rows[0].c, 1);
  assert.equal((await query('SELECT COUNT(*)::int c FROM organizations WHERE id=$1', [orgOther])).rows[0].c, 1);
  assert.equal((await query('SELECT COUNT(*)::int c FROM accounts WHERE id=$1', [otherId])).rows[0].c, 1);

  // R2: account objects and the deleted workspace's snapshots are gone; the
  // transferred workspace keeps its snapshots.
  assert.equal(store.has(`${accountId}/commits/c1.json`), false);
  assert.equal(store.has(`yjs/${wsDelete}/note/1.yjs`), false);
  assert.equal(store.has(`yjs/${wsTransfer}/note/1.yjs`), true, 'transferred workspace snapshots must survive');
  assert.equal(store.has(`yjs/${wsOther}/note/1.yjs`), true);
  assert.equal(store.has(`yjs/${wsShared}/note/1.yjs`), true, 'a workspace the leaver only belonged to must survive');
  assert.equal(
    (await query('SELECT key_rotation_needed FROM workspaces WHERE id=$1', [wsShared])).rows[0].key_rotation_needed,
    true,
    'remaining members must be told to rotate after the leaver envelope is dropped'
  );
});

test('deletion request validation matrix rejects bad plans without creating a row', async (t) => {
  await cleanTestDb();
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const accountId = 'acct-validate';
  const memberId = 'acct-validate-member';
  const wsId = 'ws-validate';
  await seedAccount(accountId, 'validate@test.example');
  await seedAccount(memberId, 'member@test.example');
  await seedWorkspace(wsId, accountId);
  await addMember(wsId, memberId, 'editor');

  const session = await createSession(accountId, { headers: {} });
  const attempt = (workspaceActions) => app.inject({
    method: 'DELETE', url: '/account', headers: auth(session),
    payload: { password: PASSWORD, ...(workspaceActions === undefined ? {} : { workspaceActions }) },
  });

  const cases = [
    [undefined, 'workspace_action_required'],
    [{}, 'invalid_workspace_actions'],
    [[{ workspaceId: 'ws-nope', action: 'delete' }], 'unknown_workspace'],
    [[{ workspaceId: wsId, action: 'delete' }, { workspaceId: wsId, action: 'delete' }], 'duplicate_workspace_action'],
    [[{ workspaceId: wsId, action: 'shred' }], 'invalid_action'],
    [[{ workspaceId: wsId, action: 'transfer' }], 'invalid_transfer_target'],
    [[{ workspaceId: wsId, action: 'transfer', newOwnerId: accountId }], 'invalid_transfer_target'],
    [[{ workspaceId: wsId, action: 'transfer', newOwnerId: 'acct-not-a-member' }], 'invalid_transfer_target'],
  ];
  for (const [workspaceActions, expected] of cases) {
    const res = await attempt(workspaceActions);
    assert.equal(res.statusCode, 400, `${JSON.stringify(workspaceActions)}: ${res.body}`);
    assert.equal(res.json().error, expected);
  }
  assert.equal((await query('SELECT COUNT(*)::int c FROM account_deletions WHERE account_id=$1', [accountId])).rows[0].c, 0);

  // A valid transfer is accepted (target need not be owner yet; purge promotes).
  const ok = await attempt([{ workspaceId: wsId, action: 'transfer', newOwnerId: memberId }]);
  assert.equal(ok.statusCode, 200, ok.body);
});

test('deletion preview lists owned workspaces with counts and the pending window', async (t) => {
  await cleanTestDb();
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const accountId = 'acct-preview';
  const wsId = 'ws-preview';
  await seedAccount(accountId, 'preview@test.example');
  await seedAccount('acct-preview-editor', 'preview-editor@test.example');
  await seedWorkspace(wsId, accountId);
  await addMember(wsId, 'acct-preview-editor', 'editor');
  const session = await createSession(accountId, { headers: {} });

  const fresh = await app.inject({ method: 'GET', url: '/account/deletion-preview', headers: auth(session) });
  assert.equal(fresh.statusCode, 200, fresh.body);
  assert.equal(fresh.json().pendingDeletion, false);
  assert.equal(fresh.json().purgeAfter, null);
  assert.deepEqual(fresh.json().workspaces, [{
    id: wsId,
    nameEncrypted: `enc-${wsId}`,
    memberCount: 2,
    ownerCount: 1,
    members: [{ id: 'acct-preview-editor', username: 'acct-preview-editor', role: 'editor' }],
  }]);

  // A pending row (however it got there) surfaces the purge date.
  const purgeAfter = new Date(Date.now() + 86400000);
  await query(
    "INSERT INTO account_deletions (account_id, requested_at, purge_after, plan, restore_token_hash, created_at) VALUES ($1,NOW(),$2,'{\"workspaceActions\":[]}'::jsonb,$3,NOW())",
    [accountId, purgeAfter.toISOString(), 'a'.repeat(64)]
  );
  const pending = await app.inject({ method: 'GET', url: '/account/deletion-preview', headers: auth(session) });
  assert.equal(pending.statusCode, 200, pending.body);
  assert.equal(pending.json().pendingDeletion, true);
  assert.equal(new Date(pending.json().purgeAfter).getTime(), purgeAfter.getTime());
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..');

process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.LEGACY_AUTH_ENABLED = 'true';

const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const { close, query } = require('../src/db');
const models = require('../src/models');
const r2 = require('../src/services/r2');
const mlkem = require('../src/lib/mlkem');
const { hashSessionId } = require('../src/lib/crypto');

const users = {
  owner: 'sync-owner',
  member: 'sync-member',
  outsider: 'sync-outsider',
  invitee: 'sync-invitee',
};

async function seedDatabase() {
  const now = new Date().toISOString();
  for (const id of Object.values(users)) {
    await query('INSERT INTO accounts (id, email_hmac, created_at) VALUES ($1, $2, $3)', [id, `${id}-email`, now]);
  }
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1, $2, $3, $4)', ['sync-workspace', 'encrypted-name', users.owner, now]);
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', ['sync-workspace', users.owner, 'owner', now]);
  await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)', ['sync-workspace', users.member, 'editor', now]);
  await query('INSERT INTO sync_workspace_state (workspace_id, status, generation, updated_at) VALUES ($1, $2, $3, $4)', ['sync-workspace', 'empty', 0, now]);
}

async function resetWorkspaceState() {
  const now = new Date().toISOString();
  await query('DELETE FROM sync_document_state WHERE workspace_id = $1', ['sync-workspace']);
  // Journal rows are state too: a test that seeds one would otherwise leak a
  // document into the next test's `/sync/state` reading.
  await query('DELETE FROM yjs_doc_updates WHERE workspace_id = $1', ['sync-workspace']);
  await query(`
    UPDATE sync_workspace_state
    SET status = 'empty', generation = 0, initialization_token = NULL,
        initialization_expires_at = NULL, updated_at = $1
    WHERE workspace_id = $2
  `, [now, 'sync-workspace']);
}

function authFor(userId) {
  const rawId = crypto.randomBytes(32).toString('base64url');
  const sessionIdHash = hashSessionId(rawId);
  models.Session.findOne = async ({ idHash }) => idHash === sessionIdHash ? {
    idHash,
    accountId: userId,
    revoked: false,
    expiresAt: new Date(Date.now() + 3600_000),
    createdAt: new Date(),
    save: async () => {},
  } : null;
  return `Bearer ${rawId}`;
}

async function request(app, method, url, userId, payload) {
  return app.inject({
    method,
    url,
    headers: {
      authorization: authFor(userId),
      ...(payload ? { 'content-type': 'application/json' } : {}),
    },
    ...(payload ? { payload } : {}),
  });
}

async function unauthenticatedRequest(app, method, url, payload) {
  return app.inject({
    method,
    url,
    ...(payload ? { headers: { 'content-type': 'application/json' }, payload } : {}),
  });
}

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
  await seedDatabase();
});
test.beforeEach(async () => {
  await resetWorkspaceState();
});

test.after(async () => {
  await close();
});

test('a workspace member can read sync state', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const response = await request(app, 'GET', '/sync/state?workspaceId=sync-workspace', users.member);
  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.json(), {
    workspaceId: 'sync-workspace',
    status: 'empty',
    generation: 0,
    initializationExpired: false,
    documents: [],
    vault: null,
  });
});

test('a non-member cannot read sync state', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const response = await request(app, 'GET', '/sync/state?workspaceId=sync-workspace', users.outsider);
  assert.equal(response.statusCode, 403);
});

test('an invited non-member can presign only an invited note snapshot, not workspace state', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const now = new Date().toISOString();
  const snapshotKey = 'yjs/sync-workspace/invited-snapshot-note/3.yjs';
  const originalPresignGet = r2.presignGet;
  const signedKeys = [];
  r2.presignGet = async (key) => {
    signedKeys.push(key);
    return `https://storage.invalid/${key}`;
  };
  t.after(() => { r2.presignGet = originalPresignGet; });

  await models.NoteInvitation.create({
    noteId: 'invited-snapshot-note',
    userId: users.invitee,
    invitedBy: users.owner,
    role: 'viewer',
    workspaceId: 'sync-workspace',
    createdAt: now,
  });
  await query(`
    INSERT INTO sync_document_state
      (workspace_id, note_id, snapshot_generation, snapshot_key, snapshot_ts, updated_at)
    VALUES ($1, $2, $3, $4, $5, $6)
  `, ['sync-workspace', 'invited-snapshot-note', 3, snapshotKey, 1234, now]);

  const state = await request(app, 'GET', '/sync/state?workspaceId=sync-workspace', users.invitee);
  assert.equal(state.statusCode, 403);
  assert.equal(state.json().documents, undefined);

  const allowed = await request(app, 'POST', '/sync/snapshot-download-urls', users.invitee, {
    workspaceId: 'sync-workspace',
    noteIds: ['invited-snapshot-note'],
  });
  assert.equal(allowed.statusCode, 200, allowed.body);
  assert.deepEqual(allowed.json(), {
    urls: {
      'invited-snapshot-note': {
        url: `https://storage.invalid/${snapshotKey}`,
        snapshotTs: 1234,
      },
    },
  });
  assert.deepEqual(signedKeys, [snapshotKey]);

  const member = await request(app, 'POST', '/sync/snapshot-download-urls', users.member, {
    workspaceId: 'sync-workspace',
    noteIds: ['invited-snapshot-note'],
  });
  assert.equal(member.statusCode, 200, member.body);
  assert.equal(member.json().generation, 3);

  const unrelated = await request(app, 'POST', '/sync/snapshot-download-urls', users.invitee, {
    workspaceId: 'sync-workspace',
    noteIds: ['invited-snapshot-note', 'not-invited-note'],
  });
  assert.equal(unrelated.statusCode, 403);
  assert.equal(unrelated.json().urls, undefined);

  await models.NoteInvitation.create({
    noteId: 'meta',
    userId: users.invitee,
    invitedBy: users.owner,
    role: 'viewer',
    workspaceId: 'sync-workspace',
    createdAt: now,
  });
  await query(`
    INSERT INTO sync_document_state
      (workspace_id, note_id, snapshot_generation, snapshot_key, snapshot_ts, updated_at)
    VALUES ($1, $2, $3, $4, $5, $6)
  `, ['sync-workspace', 'meta', 1, 'yjs/sync-workspace/meta/1.yjs', 1, now]);
  const meta = await request(app, 'POST', '/sync/snapshot-download-urls', users.invitee, {
    workspaceId: 'sync-workspace',
    noteIds: ['meta'],
  });
  assert.equal(meta.statusCode, 403);
  assert.equal(meta.json().urls, undefined);
  assert.equal(signedKeys.every((key) => !key.includes('/meta/')), true);
});

test('an invited note snapshot URL is refused when its binding belongs to another workspace', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const now = new Date().toISOString();
  const otherWorkspaceId = 'sync-snapshot-foreign';
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1, $2, $3, $4)',
    [otherWorkspaceId, 'encrypted-name', users.owner, now]
  );
  await models.NoteInvitation.create({
    noteId: 'foreign-snapshot-note',
    userId: users.invitee,
    invitedBy: users.owner,
    role: 'viewer',
    workspaceId: otherWorkspaceId,
    createdAt: now,
  });
  await query(`
    INSERT INTO sync_document_state
      (workspace_id, note_id, snapshot_generation, snapshot_key, snapshot_ts, updated_at)
    VALUES ($1, $2, $3, $4, $5, $6)
  `, [otherWorkspaceId, 'foreign-snapshot-note', 1, 'yjs/sync-snapshot-foreign/foreign-snapshot-note/1.yjs', 5678, now]);

  const response = await request(app, 'POST', '/sync/snapshot-download-urls', users.invitee, {
    workspaceId: 'sync-workspace',
    noteIds: ['foreign-snapshot-note'],
  });
  assert.equal(response.statusCode, 403);
  assert.equal(response.json().error, 'note_workspace_mismatch');
  assert.equal(response.json().urls, undefined);
});

// A workspace created before every creation path provisioned
// `sync_workspace_state` (or one whose row was lost to a partial restore) has
// journal rows but no state row. Answering 404 there made the client skip both
// the pull and the seed, so the workspace never reached a second device.
test('a workspace with journal rows but no state row still reports its documents', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  await query('DELETE FROM sync_workspace_state WHERE workspace_id = $1', ['sync-workspace']);
  await query(`
    INSERT INTO yjs_doc_updates (id, workspace_id, note_id, update_data, update_encrypted, device_id, clock, ts, created_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
  `, ['legacy-row', 'sync-workspace', 'legacy-note', Buffer.from('x'), 1, 'device-a', 1, 10, new Date().toISOString()]);

  const response = await request(app, 'GET', '/sync/state?workspaceId=sync-workspace', users.member);
  assert.equal(response.statusCode, 200);
  const state = response.json();
  assert.equal(state.status, 'empty');
  assert.equal(state.generation, 0);
  assert.deepEqual(state.documents.map((document) => document.noteId), ['legacy-note']);

  // The claim must re-provision the missing row, or the workspace can never be
  // seeded and keeps reporting `empty` forever.
  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  assert.equal(claim.statusCode, 200);
  const { rows } = await query('SELECT status FROM sync_workspace_state WHERE workspace_id = $1', ['sync-workspace']);
  assert.equal(rows[0]?.status, 'initializing');
});

test('unauthenticated state, claim, and complete requests are rejected', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  assert.equal((await unauthenticatedRequest(app, 'GET', '/sync/state?workspaceId=sync-workspace')).statusCode, 401);
  assert.equal((await unauthenticatedRequest(app, 'POST', '/sync/initialize/claim', {
    workspaceId: 'sync-workspace',
  })).statusCode, 401);
  assert.equal((await unauthenticatedRequest(app, 'POST', '/sync/initialize/complete', {
    workspaceId: 'sync-workspace', token: 'token', generation: 1, documents: [],
  })).statusCode, 401);
});

test('only the owner can claim initialization and a second claim is rejected', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const memberResponse = await request(app, 'POST', '/sync/initialize/claim', users.member, { workspaceId: 'sync-workspace' });
  assert.equal(memberResponse.statusCode, 403);

  const first = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  assert.equal(first.statusCode, 200);
  assert.match(first.json().token, /^[A-Za-z0-9_-]{40,}$/);
  assert.equal(new Date(first.json().expiresAt).getTime() - Date.now() > 4 * 60_000, true);

  const second = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  assert.equal(second.statusCode, 409);
  assert.equal(second.json().error, 'sync_already_initialized');
});

test('an expired claim can be reclaimed', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  await query('UPDATE sync_workspace_state SET initialization_expires_at = $1 WHERE workspace_id = $2', [new Date(Date.now() - 1_000).toISOString(), 'sync-workspace']);
  const response = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  assert.equal(response.statusCode, 200);
});

test('state flags an expired in-flight initialization so clients can reclaim it', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  assert.equal(claim.statusCode, 200);

  const fresh = await request(app, 'GET', '/sync/state?workspaceId=sync-workspace', users.member);
  assert.equal(fresh.json().status, 'initializing');
  assert.equal(fresh.json().initializationExpired, false);

  await query('UPDATE sync_workspace_state SET initialization_expires_at = $1 WHERE workspace_id = $2', [new Date(Date.now() - 1_000).toISOString(), 'sync-workspace']);

  const expired = await request(app, 'GET', '/sync/state?workspaceId=sync-workspace', users.member);
  assert.equal(expired.json().status, 'initializing');
  assert.equal(expired.json().initializationExpired, true);
});

test('completion rejects documents from a different snapshot generation', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  const response = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace', token: claim.json().token, generation: 3,
    documents: [{ noteId: 'note-1', snapshotGeneration: 2 }],
  });
  assert.equal(response.statusCode, 400);
  assert.equal(response.json().error, 'validation_error');
});

test('completion rejects a missing or invalid declared snapshot object', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  const response = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace', token: claim.json().token, generation: 1,
    documents: [{ noteId: 'note-1', snapshotGeneration: 1, snapshotKey: 'not-a-snapshot-key' }],
  });
  assert.equal(response.statusCode, 400);
  assert.equal(response.json().error, 'invalid_snapshot_key');
});

test('completion rejects a declared snapshot absent from object storage', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  const response = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace', token: claim.json().token, generation: 1,
    documents: [{ noteId: 'note-1', snapshotGeneration: 1, snapshotKey: 'yjs/sync-workspace/note-1/1.yjs' }],
  });
  assert.equal(response.statusCode, 400);
  assert.equal(response.json().error, 'snapshot_missing');
});

test('completion rejects invalid document fields and generations', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const invalidDocuments = [
    { noteId: '', snapshotGeneration: 1 },
    { noteId: 'note-1', snapshotGeneration: -1 },
    { noteId: 'note-1', snapshotGeneration: 1.5 },
    { noteId: 'note-1', snapshotGeneration: 1, checkpointTs: -1 },
  ];
  for (const document of invalidDocuments) {
    const response = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
      workspaceId: 'sync-workspace', token: 'unused', generation: 1, documents: [document],
    });
    assert.equal(response.statusCode, 400);
    assert.equal(response.json().error, 'validation_error');
  }
});

test('an expired completion claim is rejected and leaves the workspace initializing', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  await query('UPDATE sync_workspace_state SET initialization_expires_at = $1 WHERE workspace_id = $2', [new Date(Date.now() - 1_000).toISOString(), 'sync-workspace']);
  const response = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace', token: claim.json().token, generation: 1, documents: [],
  });
  assert.equal(response.statusCode, 403);
  assert.equal(response.json().error, 'initialization_token_expired');
  assert.equal((await query('SELECT status FROM sync_workspace_state WHERE workspace_id = $1', ['sync-workspace'])).rows[0].status, 'initializing');
});

test('completion accepts more than 500 asset keys (seed path may upload >500 assets)', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  const assets = Array.from({ length: 501 }, (_, i) => `assets--note-${i}--file.png`);

  // None of these exist in storage, so the route must return asset_missing —
  // NOT validation_error. A validation_error means the schema still caps at 500.
  const response = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace',
    token: claim.json().token,
    generation: 1,
    documents: [],
    assets,
  });
  assert.equal(response.statusCode, 400);
  assert.equal(response.json().error, 'asset_missing');
});

test('completion has no asset-count cap; a much larger key set is still verified', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  const assets = Array.from({ length: 2000 }, (_, i) => `assets--note-${i}--file.png`);

  const response = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace',
    token: claim.json().token,
    generation: 1,
    documents: [],
    assets,
  });
  assert.equal(response.statusCode, 400);
  assert.equal(response.json().error, 'asset_missing');
});

test('a completion database failure rolls back document rows and initialization', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  await query(`CREATE OR REPLACE FUNCTION fail_sync_document_insert() RETURNS trigger AS $$
    BEGIN
      IF NEW.note_id = 'note-2' THEN
        RAISE EXCEPTION 'forced completion failure';
      END IF;
      RETURN NEW;
    END; $$ LANGUAGE plpgsql`);
  await query(`CREATE TRIGGER fail_sync_document_insert
    BEFORE INSERT ON sync_document_state
    FOR EACH ROW EXECUTE FUNCTION fail_sync_document_insert()`);
  try {
    const response = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
      workspaceId: 'sync-workspace', token: claim.json().token, generation: 1,
      documents: [
        { noteId: 'note-1', snapshotGeneration: 1 },
        { noteId: 'note-2', snapshotGeneration: 1 },
      ],
    });
    assert.equal(response.statusCode, 400);
  } finally {
    await query('DROP TRIGGER IF EXISTS fail_sync_document_insert ON sync_document_state');
    await query('DROP FUNCTION IF EXISTS fail_sync_document_insert()');
  }
  assert.equal((await query('SELECT COUNT(*)::int AS count FROM sync_document_state WHERE workspace_id = $1', ['sync-workspace'])).rows[0].count, 0);
  assert.equal((await query('SELECT status FROM sync_workspace_state WHERE workspace_id = $1', ['sync-workspace'])).rows[0].status, 'initializing');
});

test('state reads include persisted workspace and document mappings', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  await query(`
    INSERT INTO sync_document_state
      (workspace_id, note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, updated_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7)
  `, ['sync-workspace', 'persisted-note', 4, 'snapshot-key', 123, 9, new Date().toISOString()]);
  await query(`
    UPDATE sync_workspace_state
    SET status = 'initialized', generation = 4, updated_at = $1
    WHERE workspace_id = $2
  `, [new Date().toISOString(), 'sync-workspace']);

  const response = await request(app, 'GET', '/sync/state?workspaceId=sync-workspace', users.member);
  assert.equal(response.statusCode, 200);
  assert.equal(response.json().status, 'initialized');
  assert.equal(response.json().generation, 4);
  assert.deepEqual(response.json().documents, [{
    noteId: 'persisted-note', snapshotGeneration: 4, snapshotKey: 'snapshot-key',
    checkpointTs: 123, checkpointSequence: 9, snapshotTs: 0,
  }]);
});

test('completion rejects the wrong token and atomically initializes an empty mapping', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  await query('UPDATE sync_workspace_state SET initialization_expires_at = $1 WHERE workspace_id = $2', [new Date(Date.now() - 1_000).toISOString(), 'sync-workspace']);
  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  const { token } = claim.json();
  const wrong = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace', token: 'wrong-token', generation: 1, documents: [],
  });
  assert.equal(wrong.statusCode, 403);

  const complete = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace', token, generation: 1, documents: [],
  });
  assert.equal(complete.statusCode, 200);

  const state = await request(app, 'GET', '/sync/state?workspaceId=sync-workspace', users.member);
  assert.equal(state.json().status, 'initialized');
  assert.equal(state.json().generation, 1);
  assert.deepEqual(state.json().documents, []);
});

test('reset requires explicit confirmation, clears sync state, and keeps vault key params', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const now = new Date().toISOString();
  const vaultId = `reset-vault-${crypto.randomUUID()}`;
  const vaultBlob = 'encrypted-key-params-that-must-survive-reset';
  t.after(async () => {
    await query('DELETE FROM vault_key_params WHERE id = $1', [vaultId]);
  });
  await query(
    `INSERT INTO vault_key_params
       (id, workspace_id, owner_id, passphrase_hash, key_params_blob, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [vaultId, 'sync-workspace', users.owner, 'bcrypt-proof-hash', vaultBlob, now, now]
  );
  await query(`
    INSERT INTO sync_document_state
      (workspace_id, note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, updated_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7)
  `, ['sync-workspace', 'doomed-note', 7, 'snapshot-key', 0, 0, now]);
  await query(`
    INSERT INTO yjs_doc_updates (id, workspace_id, note_id, update_data, update_encrypted, device_id, clock, ts, created_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
  `, ['doomed-update', 'sync-workspace', 'doomed-note', Buffer.from('x'), 1, 'device-a', 1, 10, now]);
  await query('UPDATE sync_workspace_state SET status = $1, generation = $2, updated_at = $3 WHERE workspace_id = $4',
    ['initialized', 7, now, 'sync-workspace']);

  // No confirmation flag: refused, nothing cleared.
  const noConfirm = await request(app, 'POST', '/sync/initialize/reset', users.owner, { workspaceId: 'sync-workspace' });
  assert.equal(noConfirm.statusCode, 400, noConfirm.body);
  assert.equal((await query('SELECT generation FROM sync_workspace_state WHERE workspace_id = $1', ['sync-workspace'])).rows[0].generation, 7);

  // Confirmation flag but the wrong typed id: refused.
  const wrongId = await request(app, 'POST', '/sync/initialize/reset', users.owner, {
    workspaceId: 'sync-workspace', confirm: true, confirmWorkspaceId: 'not-this-workspace',
  });
  assert.equal(wrongId.statusCode, 400, wrongId.body);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM sync_document_state WHERE workspace_id = $1', ['sync-workspace'])).rows[0].c, 1);

  // Explicit confirmation with the typed workspace id: sync state cleared.
  const ok = await request(app, 'POST', '/sync/initialize/reset', users.owner, {
    workspaceId: 'sync-workspace', confirm: true, confirmWorkspaceId: 'sync-workspace',
  });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM sync_document_state WHERE workspace_id = $1', ['sync-workspace'])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int AS c FROM yjs_doc_updates WHERE workspace_id = $1', ['sync-workspace'])).rows[0].c, 0);
  assert.equal((await query('SELECT generation FROM sync_workspace_state WHERE workspace_id = $1', ['sync-workspace'])).rows[0].generation, 0);

  // Members need the vault key params after a reset to rejoin the workspace.
  assert.deepEqual(
    (await query('SELECT id, key_params_blob FROM vault_key_params WHERE workspace_id = $1', ['sync-workspace'])).rows,
    [{ id: vaultId, key_params_blob: vaultBlob }]
  );
  const state = await request(app, 'GET', '/sync/state?workspaceId=sync-workspace', users.member);
  assert.equal(state.json().vault?.id, vaultId);

  // The cleared generation is audited.
  await new Promise((resolve) => setTimeout(resolve, 150));
  const auditRows = (await query(
    "SELECT action FROM audit_logs WHERE workspace_id = $1 AND action = 'sync_state_reset'",
    ['sync-workspace']
  )).rows;
  assert.equal(auditRows.length, 1, 'reset must write an audit record');
});

test('the initialization-path pre-claim purge is audited like the push path', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  // The snapshot existence check is not what this test exercises: satisfy it so
  // completion reaches the pre-claim reconciliation.
  const originalStat = r2.stat;
  r2.stat = async () => ({ sizeBytes: 1 });
  t.after(() => { r2.stat = originalStat; });

  const noteId = 'note-preclaim-init';
  // A non-member squatted an editor invitation while the note was unpushed.
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1,$2,$3,$4,$5)',
    [noteId, users.outsider, users.outsider, 'editor', new Date().toISOString()]
  );

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  const response = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace',
    token: claim.json().token,
    generation: 1,
    documents: [{ noteId, snapshotGeneration: 1, snapshotKey: `yjs/sync-workspace/${noteId}/1.yjs` }],
  });
  assert.equal(response.statusCode, 200, response.body);

  await new Promise((resolve) => setTimeout(resolve, 200));
  const rows = (await query(
    "SELECT workspace_id, metadata_sealed FROM audit_logs WHERE action = 'note_preclaim_purged'"
  )).rows;
  assert.equal(rows.length, 1, 'the initialization purge must write an audit record');
  assert.equal(rows[0].workspace_id, 'sync-workspace');
  const meta = JSON.parse(await mlkem.decryptMetadata(rows[0].metadata_sealed));
  assert.equal(meta.workspaceId, 'sync-workspace');
  assert.ok(Array.isArray(meta.purged) && meta.purged.length === 1, 'the purged counts are recorded');
  assert.equal(meta.purged[0].noteId, noteId);
  assert.equal(meta.purged[0].invitations, 1);
});

test('snapshot-urls returns presigned URLs for batch upload', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  assert.equal(claim.statusCode, 200);
  const { token } = claim.json();

  const response = await request(app, 'POST', '/sync/initialize/snapshot-urls', users.owner, {
    workspaceId: 'sync-workspace',
    token,
    noteIds: ['meta', 'note-1', 'note-2'],
  });
  assert.equal(response.statusCode, 200);
  const body = response.json();
  assert.equal(body.generation, 1);
  assert.ok(body.urls);
  assert.ok(body.urls['meta']);
  assert.ok(body.urls['note-1']);
  assert.ok(body.urls['note-2']);
  assert.ok(body.urls['meta'].url.includes('X-Amz'));
  assert.ok(body.urls['meta'].key.startsWith('yjs/sync-workspace/meta/'));
});

test('stale initialization uploads cannot overwrite the completed generation', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const original = { presignPut: r2.presignPut, stat: r2.stat };
  const objects = new Map();
  r2.presignPut = async (key) => `https://storage.test/${encodeURIComponent(key)}`;
  r2.stat = async (key) => objects.has(key) ? { sizeBytes: objects.get(key).length } : null;
  t.after(() => Object.assign(r2, original));

  const firstClaim = await request(app, 'POST', '/sync/initialize/claim', users.owner, {
    workspaceId: 'sync-workspace',
  });
  const firstUrls = await request(app, 'POST', '/sync/initialize/snapshot-urls', users.owner, {
    workspaceId: 'sync-workspace',
    token: firstClaim.json().token,
    noteIds: ['racing-note'],
  });
  const firstUpload = firstUrls.json().urls['racing-note'];

  await query('UPDATE sync_workspace_state SET initialization_expires_at = $1 WHERE workspace_id = $2', [
    new Date(Date.now() - 1_000).toISOString(), 'sync-workspace',
  ]);
  const secondClaim = await request(app, 'POST', '/sync/initialize/claim', users.owner, {
    workspaceId: 'sync-workspace',
  });
  const secondUrls = await request(app, 'POST', '/sync/initialize/snapshot-urls', users.owner, {
    workspaceId: 'sync-workspace',
    token: secondClaim.json().token,
    noteIds: ['racing-note'],
  });
  const secondUpload = secondUrls.json().urls['racing-note'];
  assert.notEqual(firstUpload.key, secondUpload.key, 'each initialization claim needs an isolated object key');

  const completedBytes = Buffer.from('snapshot-from-current-claim');
  objects.set(secondUpload.key, completedBytes);
  const complete = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace',
    token: secondClaim.json().token,
    generation: 1,
    documents: [{ noteId: 'racing-note', snapshotGeneration: 1, snapshotKey: secondUpload.key }],
  });
  assert.equal(complete.statusCode, 200, complete.body);

  // The first client's still-valid presigned PUT completes after initialization.
  objects.set(firstUpload.key, Buffer.from('stale-snapshot-from-expired-claim'));
  const row = (await query(
    'SELECT snapshot_key FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2',
    ['sync-workspace', 'racing-note']
  )).rows[0];
  assert.equal(row.snapshot_key, secondUpload.key);
  assert.deepEqual(objects.get(row.snapshot_key), completedBytes);
});

test('snapshot-urls rejects invalid token', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });

  const response = await request(app, 'POST', '/sync/initialize/snapshot-urls', users.owner, {
    workspaceId: 'sync-workspace',
    token: 'wrong-token',
    noteIds: ['meta'],
  });
  assert.equal(response.statusCode, 403);
  assert.equal(response.json().error, 'invalid_initialization_token');
});

test('snapshot-urls rejects non-owner', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  const { token } = claim.json();

  const response = await request(app, 'POST', '/sync/initialize/snapshot-urls', users.member, {
    workspaceId: 'sync-workspace',
    token,
    noteIds: ['meta'],
  });
  assert.equal(response.statusCode, 403);
});


test('same-generation snapshot promotion cannot overwrite the authoritative object', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const originals = { put: r2.put, stat: r2.stat, del: r2.del };
  const objects = new Map();
  r2.put = async (key, body) => { objects.set(key, Buffer.from(body)); };
  r2.stat = async (key) => objects.has(key) ? { sizeBytes: objects.get(key).length } : null;
  r2.del = async (key) => { objects.delete(key); };
  t.after(() => Object.assign(r2, originals));

  const firstBytes = Buffer.from('snapshot-from-device-a');
  const secondBytes = Buffer.from('stale-snapshot-from-device-b');
  const payload = (bytes) => ({
    workspaceId: 'sync-workspace',
    noteId: 'same-generation-note',
    generation: 1,
    snapshotTs: 100,
    data: bytes.toString('base64'),
  });

  const first = await request(app, 'POST', '/sync/snapshot-promote', users.owner, payload(firstBytes));
  assert.equal(first.statusCode, 200, first.body);
  const firstKey = first.json().key;

  const staleRetry = await request(app, 'POST', '/sync/snapshot-promote', users.owner, payload(secondBytes));
  assert.equal(staleRetry.statusCode, 200, staleRetry.body);
  assert.equal(staleRetry.json().key, firstKey, 'the response should identify the snapshot still recorded by the server');
  assert.deepEqual(objects.get(firstKey), firstBytes, 'a stale same-generation upload must not replace the stored snapshot');
  const state = await query(
    'SELECT snapshot_generation, snapshot_key FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2',
    ['sync-workspace', 'same-generation-note']
  );
  assert.deepEqual(state.rows[0], { snapshot_generation: 1, snapshot_key: firstKey });
});



test('initialization completion refuses to bind a note already owned by another workspace', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const foreignWorkspaceId = `sync-foreign-${crypto.randomUUID()}`;
  const noteId = 'initialization-cross-workspace-note';
  const now = new Date().toISOString();
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1, $2, $3, $4)',
    [foreignWorkspaceId, 'encrypted-name', users.owner, now]
  );
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
    [foreignWorkspaceId, users.owner, 'owner', now]
  );
  await query(
    `INSERT INTO sync_document_state
       (workspace_id, note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, updated_at)
     VALUES ($1, $2, 1, 'existing-snapshot', 0, 0, $3)`,
    [foreignWorkspaceId, noteId, now]
  );

  const originalStat = r2.stat;
  r2.stat = async () => ({ sizeBytes: 1 });
  t.after(() => { r2.stat = originalStat; });

  const claim = await request(app, 'POST', '/sync/initialize/claim', users.owner, { workspaceId: 'sync-workspace' });
  const response = await request(app, 'POST', '/sync/initialize/complete', users.owner, {
    workspaceId: 'sync-workspace',
    token: claim.json().token,
    generation: 1,
    documents: [{
      noteId,
      snapshotGeneration: 1,
      snapshotKey: `yjs/sync-workspace/${noteId}/1.yjs`,
    }],
  });

  assert.equal(response.statusCode, 409);
  assert.equal(response.json().error, 'note_workspace_mismatch');
  assert.equal((await query(
    'SELECT COUNT(*)::int AS count FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2',
    ['sync-workspace', noteId]
  )).rows[0].count, 0);
  assert.equal((await query(
    'SELECT status FROM sync_workspace_state WHERE workspace_id = $1',
    ['sync-workspace']
  )).rows[0].status, 'initializing');
});


test('snapshot promotion refuses to create a second workspace binding for a note', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const foreignWorkspaceId = `sync-promote-foreign-${crypto.randomUUID()}`;
  const noteId = 'snapshot-promote-cross-workspace-note';
  const now = new Date().toISOString();
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1, $2, $3, $4)',
    [foreignWorkspaceId, 'encrypted-name', users.owner, now]
  );
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
    [foreignWorkspaceId, users.owner, 'owner', now]
  );
  const original = { put: r2.put, stat: r2.stat, del: r2.del };
  const objects = new Map();
  r2.put = async (key, body) => { objects.set(key, Buffer.from(body)); };
  r2.stat = async (key) => objects.has(key) ? { sizeBytes: objects.get(key).length } : null;
  r2.del = async (key) => { objects.delete(key); };
  t.after(() => Object.assign(r2, original));
  await query(
    `INSERT INTO sync_document_state
       (workspace_id, note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, updated_at)
     VALUES ('sync-workspace', $1, 1, 'existing-snapshot', 0, 0, $2)`,
    [noteId, now]
  );

  const response = await request(app, 'POST', '/sync/snapshot-promote', users.owner, {
    workspaceId: foreignWorkspaceId,
    noteId,
    generation: 2,
    data: Buffer.from('foreign-snapshot').toString('base64'),
  });

  assert.equal(response.statusCode, 409);
  assert.equal(response.json().error, 'note_workspace_mismatch');
  assert.equal((await query(
    'SELECT COUNT(*)::int AS count FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2',
    [foreignWorkspaceId, noteId]
  )).rows[0].count, 0);
  assert.equal((await query(
    'SELECT snapshot_key FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2',
    ['sync-workspace', noteId]
  )).rows[0].snapshot_key, 'existing-snapshot');
});

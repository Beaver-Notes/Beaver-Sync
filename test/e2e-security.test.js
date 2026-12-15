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

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { seedAccount, seedWorkspace } = require('./helpers/factory');
const { buildApp } = require('../src/server');
const { createSession } = require('../src/middleware/auth');
const { createMlKem768 } = require('mlkem');

const now = new Date().toISOString();

async function makeKeypair() {
  const k = await createMlKem768();
  const [pk, sk] = k.generateKeyPair();
  return { pk: Buffer.from(pk).toString('hex'), sk: Buffer.from(sk).toString('hex') };
}

let app;
let alice;
let aliceSession, nokeySession;

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();

  alice = await makeKeypair();

  await seedAccount('alice', alice.pk);
  await seedAccount('nokey', null);
  await seedWorkspace('ws-1', 'alice', { nameEncrypted: '' });

  app = await buildApp();
  await app.ready();
  aliceSession = await createSession('alice', {});
  nokeySession = await createSession('nokey', {});
});

test.after(async () => {
  await app.close();
  close();
});

function post(session, url, payload) {
  return app.inject({
    method: 'POST',
    url,
    headers: { authorization: `Bearer ${session}`, 'content-type': 'application/json' },
    payload,
  });
}

test('note join-link: keyless joiner records membership for later fan-out', async () => {
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  await query(
    'INSERT INTO note_invite_links (id, note_id, created_by, token_hash, role, require_approval, revoked, created_at) VALUES ($1, $2, $3, $4, $5, 0, 0, $6)',
    [crypto.randomUUID(), 'join-note', 'alice', tokenHash, 'editor', now]
  );

  // Membership is recorded even without a keypair so the owner can wrap the
  // note key once the joiner publishes one; no envelope exists yet.
  const res = await post(nokeySession, `/collaboration/join/${token}`, {});
  assert.equal(res.statusCode, 201);
  const { rows } = await query(
    'SELECT user_id FROM note_invitations WHERE note_id = $1 AND user_id = $2',
    ['join-note', 'nokey']
  );
  assert.equal(rows.length, 1, 'keyless join must record membership');
});

test('workspace join gate: keyless joiner is rejected with keypair_required', async () => {
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHmac('sha256', process.env.SESSION_HMAC_KEY).update(token).digest('hex');
  const future = new Date(Date.now() + 60 * 60 * 1000).toISOString();
  await query(
    'INSERT INTO workspace_invites (token_hash, workspace_id, role, expires_at, max_uses, used_count, created_at) VALUES ($1, $2, $3, $4, 0, 0, $5)',
    [tokenHash, 'ws-1', 'editor', future, now]
  );

  const res = await post(nokeySession, `/workspaces/join/${token}`, {});
  assert.equal(res.statusCode, 403);
  assert.equal(res.json().error, 'keypair_required');
});

test('singular recipient gate: keyless collaborator is rejected with keypair_required', async () => {
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['rec-note-gate-check', 'alice', 'alice', 'editor', now]
  );
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['rec-note-gate-check', 'nokey', 'alice', 'editor', now]
  );

  const res = await post(aliceSession, '/collaboration/keys/rec-note-gate-check/recipient', {
    recipientUserId: 'nokey',
    wrappedKey: '{"kemCt":"abc","ct":"def","tag":"ghi"}',
  });
  assert.equal(res.statusCode, 403);
  assert.equal(res.json().error, 'keypair_required');
});

test('plural recipients gate: keyless collaborator is rejected with keypair_required', async () => {
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['recs-note-gate-check', 'alice', 'alice', 'editor', now]
  );
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['recs-note-gate-check', 'nokey', 'alice', 'editor', now]
  );

  const res = await post(aliceSession, '/collaboration/keys/recs-note-gate-check/recipients', {
    recipients: [{ userId: 'nokey', wrappedKey: '{"kemCt":"abc","ct":"def","tag":"ghi"}' }],
  });
  assert.equal(res.statusCode, 403);
  assert.equal(res.json().error, 'keypair_required');
});

// SC-3-07: on a KEYLESS note a viewer must not be able to pre-poison the first
// envelope (writes are add-only, so the poison row could never be overwritten).
test('singular recipient gate: viewer cannot provision the first envelope of a keyless note', async () => {
  const bob = await makeKeypair();
  const carol = await makeKeypair();
  await seedAccount('sc7-bob', bob.pk);
  await seedAccount('sc7-carol', carol.pk);
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['sc7-keyless-note', 'alice', 'alice', 'editor', now]
  );
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['sc7-keyless-note', 'sc7-bob', 'alice', 'viewer', now]
  );
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['sc7-keyless-note', 'sc7-carol', 'alice', 'editor', now]
  );
  const bobSession = await createSession('sc7-bob', {});

  const res = await post(bobSession, '/collaboration/keys/sc7-keyless-note/recipient', {
    recipientUserId: 'sc7-carol',
    wrappedKey: '{"kemCt":"poison","ct":"poison","tag":"poison"}',
  });
  assert.equal(res.statusCode, 403);
  const { rows } = await query('SELECT user_id FROM note_keys WHERE note_id = $1', ['sc7-keyless-note']);
  assert.equal(rows.length, 0, 'no envelope may be inserted by a viewer');

  // The owner (bootstrap row is role editor) still provisions normally.
  const ok = await post(aliceSession, '/collaboration/keys/sc7-keyless-note/recipient', {
    recipientUserId: 'sc7-carol',
    wrappedKey: '{"kemCt":"real","ct":"real","tag":"real"}',
  });
  assert.equal(ok.statusCode, 200);
  assert.equal(ok.json().stored, true);
});

// SC-3-10: the bootstrap invitation row IS the note owner's access; deleting it
// (and its key envelopes with it) locks the owner out of their own note.
test('invitation delete protects the bootstrap owner row', async () => {
  const bob = await makeKeypair();
  const carol = await makeKeypair();
  await seedAccount('sc10-bob', bob.pk);
  await seedAccount('sc10-carol', carol.pk);
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['sc10-owner-protect-note', 'alice', 'alice', 'editor', now]
  );
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['sc10-owner-protect-note', 'sc10-bob', 'alice', 'editor', now]
  );
  await query(
    'INSERT INTO note_invitations (note_id, user_id, invited_by, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['sc10-owner-protect-note', 'sc10-carol', 'alice', 'viewer', now]
  );
  await query(
    'INSERT INTO note_keys (note_id, user_id, device_id, wrapped_key, created_at) VALUES ($1, $2, $3, $4, $5)',
    ['sc10-owner-protect-note', 'alice', 'default', 'wrapped-owner', now]
  );
  const bobSession = await createSession('sc10-bob', {});

  const del = await app.inject({
    method: 'DELETE',
    url: '/collaboration/invite/sc10-owner-protect-note/alice',
    headers: { authorization: `Bearer ${bobSession}`, 'content-type': 'application/json' },
  });
  assert.equal(del.statusCode, 403);
  assert.equal(del.json().error, 'owner_invitation_protected');

  const ownerRows = await query(
    'SELECT user_id FROM note_invitations WHERE note_id = $1 AND user_id = $2',
    ['sc10-owner-protect-note', 'alice']
  );
  assert.equal(ownerRows.rows.length, 1, 'the owner invitation row must survive');
  const ownerKeys = await query(
    'SELECT user_id FROM note_keys WHERE note_id = $1 AND user_id = $2',
    ['sc10-owner-protect-note', 'alice']
  );
  assert.equal(ownerKeys.rows.length, 1, 'the owner envelopes must survive');

  // The guard is not overbroad: a regular member row is still removable.
  const normal = await app.inject({
    method: 'DELETE',
    url: '/collaboration/invite/sc10-owner-protect-note/sc10-carol',
    headers: { authorization: `Bearer ${bobSession}`, 'content-type': 'application/json' },
  });
  assert.equal(normal.statusCode, 200, `deleting a regular invitee must still work: ${normal.body}`);
});

test('slug collision: second org create with the same slug returns 409 slug_taken', async () => {
  const payload = {
    nameEncrypted: 'cipher',
    recipients: [{ userId: 'alice', wrappedKey: 'wrapped' }],
    slug: 'dup-slug',
  };

  const first = await post(aliceSession, '/organizations/', payload);
  assert.equal(first.statusCode, 201);
  assert.equal(first.json().slug, 'dup-slug');

  const second = await post(aliceSession, '/organizations/', payload);
  assert.equal(second.statusCode, 409);
  assert.equal(second.json().error, 'slug_taken');
});

test('registration stores empty encrypted names for personal org and workspace', async () => {
  const { pk } = await makeKeypair();
  const previousMode = process.env.ENTERPRISE_MODE;
  process.env.ENTERPRISE_MODE = 'true';
  try {
    const res = await app.inject({
      method: 'POST',
      url: '/auth/register',
      headers: { 'content-type': 'application/json', 'x-device-id': 'test-device' },
      payload: {
        email: 'reg-e2e@example.com',
        password: 'correct horse battery staple',
        kemPublicKey: pk,
      },
    });
    assert.equal(res.statusCode, 201);
    const { organization, workspace } = res.json();
    assert.ok(organization, 'paid registration should provision a personal org');
    assert.equal(organization.nameEncrypted, '');
    assert.equal(workspace.nameEncrypted, '');

    const org = (await query('SELECT name_encrypted FROM organizations WHERE id = $1', [organization.id])).rows[0];
    assert.equal(org.name_encrypted, '');
    const personalWs = (await query('SELECT name_encrypted FROM workspaces WHERE id = $1', [workspace.id])).rows[0];
    assert.equal(personalWs.name_encrypted, '');
  } finally {
    process.env.ENTERPRISE_MODE = previousMode;
  }
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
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
const now = new Date().toISOString();
function slotUpdate(noteId, ts, sequence = 1) {
  return { key: noteId + '~~device-a~~' + ts + '~~' + sequence + '.yjs.json', data: 'eA==', deviceId: 'device-a', sequence, ts };
}
async function request(app, session, url, payload) {
  return app.inject({
    method: 'POST', url,
    headers: { authorization: 'Bearer ' + session, 'content-type': 'application/json', 'x-device-id': 'device-a', 'x-workspace-id': 'workspace-1' },
    payload,
  });
}
test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
  await seedAccount('account-1');
  await seedWorkspace('workspace-1', 'account-1');
});
test.after(async () => { await close(); });

test('DELETE /note removes named chunk slots without touching a real note whose id ends in _c1', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const session = await createSession('account-1', { headers: {} });
  const base = 'f4-delete-base';
  const slot = 'f4-delete-base_c0';
  const manifest = 'f4-delete-base_manifest';
  const literal = 'f4-unrelated_c1';

  for (const id of [base, slot, manifest, literal]) {
    const res = await request(app, session, '/yjs/push-batch', {
      workspaceId: 'workspace-1',
      notes: [{ noteId: id, updates: [slotUpdate(id, 30)] }],
    });
    assert.equal(res.statusCode, 201, 'seed push for ' + id);
  }
  const count = async (id) => (await query('SELECT COUNT(*)::int AS n FROM yjs_doc_updates WHERE workspace_id = $1 AND note_id = $2', ['workspace-1', id])).rows[0].n;
  for (const id of [base, slot, manifest, literal]) assert.equal(await count(id), 1, 'seeded ' + id);

  const del = await app.inject({
    method: 'DELETE',
    url: '/yjs/note',
    headers: { authorization: 'Bearer ' + session, 'content-type': 'application/json' },
    payload: { workspaceId: 'workspace-1', noteId: base, slotIds: [slot, manifest] },
  });
  assert.equal(del.statusCode, 200);

  assert.equal(await count(base), 0, 'base journal purged');
  assert.equal(await count(slot), 0, 'chunk slot journal purged');
  assert.equal(await count(manifest), 0, 'manifest slot journal purged');
  assert.equal(await count(literal), 1, 'a real note ending in _c1 must survive');
});

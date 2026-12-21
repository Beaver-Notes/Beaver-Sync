'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { register, authHeaders } = require('./helpers/factory');
const { buildApp } = require('../src/server');

const NOW = () => new Date().toISOString();
const uid = (p) => `${p}-${crypto.randomUUID().slice(0, 8)}`;
const JPEG = Buffer.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
  0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9,
]);

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await close(); });

async function seedOrg(orgId, members) {
  await query('INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)', [orgId, 'org-cipher', `slug-${orgId}`, NOW()]);
  for (const [accountId, role] of members) {
    await query('INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)', [orgId, accountId, role, NOW()]);
  }
  await query(
    `INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
     VALUES ($1,$2,'team','active',5,0,0,$3)`,
    [crypto.randomUUID(), orgId, NOW()]
  );
}

async function seedWs(wsId, ownerId, orgId, members = []) {
  await query('INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1,$2,$3,$4,$5)',
    [wsId, 'ws-cipher', ownerId, orgId, NOW()]);
  for (const [accountId, role] of members) {
    await query('INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
      [wsId, accountId, role, NOW()]);
  }
}

async function imageHeaders(accountId) {
  const h = await authHeaders(accountId);
  return { ...h, 'content-type': 'image/jpeg' };
}

test('image endpoints validate JPEG bytes/size and enforce per-resource authz', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = uid('org-img');
  const orgWs = uid('ws-img');
  const owner = await register('team');
  const admin = await register('team');
  const member = await register('team');
  const editor = await register('team');
  const outsider = await register('team');
  await seedOrg(orgId, [[owner.id, 'owner'], [admin.id, 'admin'], [member.id, 'member']]);
  await seedWs(orgWs, owner.id, orgId, [[owner.id, 'owner'], [editor.id, 'editor']]);
  await query('INSERT INTO workspace_keys (workspace_id, user_id, device_id, wrapped_key, created_at) VALUES ($1,$2,$3,$4,$5)',
    [orgWs, owner.id, 'default', 'IMG-WORKSPACE-KEY-SECRET', NOW()]);
  await query('INSERT INTO org_keys (org_id, user_id, wrapped_key, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, owner.id, 'IMG-ORG-KEY-SECRET', NOW()]);

  const ownerH = await authHeaders(owner.id);
  const adminH = await authHeaders(admin.id);
  const memberH = await authHeaders(member.id);
  const editorH = await authHeaders(editor.id);
  const outsiderH = await authHeaders(outsider.id);
  const ownerImgH = await imageHeaders(owner.id);
  const editorImgH = await imageHeaders(editor.id);
  const adminImgH = await imageHeaders(admin.id);
  const memberImgH = await imageHeaders(member.id);
  const outsiderImgH = await imageHeaders(outsider.id);

  // ---- Account image ----
  const accountPut = await app.inject({ method: 'PUT', url: '/account/image', headers: ownerImgH, payload: JPEG });
  assert.equal(accountPut.statusCode, 200, accountPut.body);
  assert.equal(accountPut.json().hasImage, true);
  assert.equal(typeof accountPut.json().updatedAt, 'string');
  for (const secret of ['IMG-WORKSPACE-KEY-SECRET', 'IMG-ORG-KEY-SECRET', 'image_jpeg']) {
    assert.ok(!accountPut.body.includes(secret));
  }
  const accountGet = await app.inject({ method: 'GET', url: `/accounts/${owner.id}/image`, headers: adminH });
  assert.equal(accountGet.statusCode, 200, accountGet.body);
  assert.equal(accountGet.headers['content-type'], 'image/jpeg');
  assert.equal(accountGet.headers['x-content-type-options'], 'nosniff');
  assert.match(accountGet.headers['cache-control'], /private/);
  assert.match(accountGet.headers['cache-control'], /no-store/);
  assert.ok(accountGet.rawPayload.equals(JPEG), 'bytes round-trip');

  const selfGet = await app.inject({ method: 'GET', url: `/accounts/${owner.id}/image`, headers: ownerH });
  assert.equal(selfGet.statusCode, 200, selfGet.body);
  assert.ok(selfGet.rawPayload.equals(JPEG), 'the account can fetch its own avatar');

  // The editor shares the org workspace but not the organisation; the admin
  // shares the organisation. Both may see the avatar, a stranger may not.
  const workspacePeerGet = await app.inject({ method: 'GET', url: `/accounts/${owner.id}/image`, headers: editorH });
  assert.equal(workspacePeerGet.statusCode, 200, workspacePeerGet.body);
  assert.ok(workspacePeerGet.rawPayload.equals(JPEG), 'workspace co-members can fetch the avatar');
  const strangerGet = await app.inject({ method: 'GET', url: `/accounts/${owner.id}/image`, headers: outsiderH });
  assert.ok([403, 404].includes(strangerGet.statusCode), `stranger must be refused, got ${strangerGet.statusCode}`);
  assert.notEqual(strangerGet.headers['content-type'], 'image/jpeg');
  assert.ok(!strangerGet.rawPayload.equals(JPEG), 'a stranger receives no image bytes');

  assert.equal((await app.inject({ method: 'GET', url: `/accounts/${owner.id}/image` })).statusCode, 401);
  assert.equal((await app.inject({ method: 'GET', url: `/accounts/${outsider.id}/image`, headers: adminH })).statusCode, 404);

  // Validation: magic bytes, SVG/other content type, 512 KiB cap and ~600 KiB body limit.
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.equal((await app.inject({ method: 'PUT', url: '/account/image', headers: ownerImgH, payload: png })).statusCode, 400);
  assert.equal((await app.inject({ method: 'PUT', url: '/account/image', headers: ownerImgH, payload: Buffer.from('<svg></svg>') })).statusCode, 400);
  const svgRes = await app.inject({
    method: 'PUT', url: '/account/image',
    headers: { ...ownerH, 'content-type': 'image/svg+xml' },
    payload: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>'),
  });
  assert.ok([400, 415].includes(svgRes.statusCode), `SVG must be rejected, got ${svgRes.statusCode}: ${svgRes.body}`);
  assert.ok(!svgRes.body.includes('<svg'));
  const tooBig = Buffer.alloc(512 * 1024 + 1);
  tooBig[0] = 0xff; tooBig[1] = 0xd8; tooBig[2] = 0xff;
  assert.equal((await app.inject({ method: 'PUT', url: '/account/image', headers: ownerImgH, payload: tooBig })).statusCode, 413);
  const overBodyLimit = Buffer.alloc(620 * 1024);
  overBodyLimit[0] = 0xff; overBodyLimit[1] = 0xd8; overBodyLimit[2] = 0xff;
  assert.equal((await app.inject({ method: 'PUT', url: '/account/image', headers: ownerImgH, payload: overBodyLimit })).statusCode, 413);
  const exactMax = Buffer.alloc(512 * 1024);
  exactMax[0] = 0xff; exactMax[1] = 0xd8; exactMax[2] = 0xff;
  assert.equal((await app.inject({ method: 'PUT', url: '/account/image', headers: ownerImgH, payload: exactMax })).statusCode, 200);
  assert.equal((await app.inject({ method: 'PUT', url: '/account/image', headers: ownerImgH, payload: JPEG })).statusCode, 200);

  const accountDel = await app.inject({ method: 'DELETE', url: '/account/image', headers: ownerH });
  assert.equal(accountDel.statusCode, 200, accountDel.body);
  assert.equal(accountDel.json().hasImage, false);
  assert.equal(typeof accountDel.json().updatedAt, 'string');
  assert.equal((await app.inject({ method: 'GET', url: `/accounts/${owner.id}/image`, headers: adminH })).statusCode, 404);

  // ---- Workspace image ----
  assert.equal((await app.inject({ method: 'PUT', url: `/workspaces/${orgWs}/image`, headers: editorImgH, payload: JPEG })).statusCode, 403);
  assert.equal((await app.inject({ method: 'PUT', url: `/workspaces/${orgWs}/image`, headers: memberImgH, payload: JPEG })).statusCode, 403);
  assert.equal((await app.inject({ method: 'PUT', url: `/workspaces/${orgWs}/image`, headers: outsiderImgH, payload: JPEG })).statusCode, 403);
  assert.equal((await app.inject({ method: 'PUT', url: `/workspaces/${orgWs}/image`, headers: { ...ownerImgH, authorization: '' }, payload: JPEG })).statusCode, 401);

  const wsPut = await app.inject({ method: 'PUT', url: `/workspaces/${orgWs}/image`, headers: ownerImgH, payload: JPEG });
  assert.equal(wsPut.statusCode, 200, wsPut.body);
  assert.equal(wsPut.json().hasImage, true);
  assert.ok(!wsPut.body.includes('IMG-WORKSPACE-KEY-SECRET'));
  const wsGetByEditor = await app.inject({ method: 'GET', url: `/workspaces/${orgWs}/image`, headers: editorH });
  assert.equal(wsGetByEditor.statusCode, 200, wsGetByEditor.body);
  assert.ok(wsGetByEditor.rawPayload.equals(JPEG));
  assert.equal(wsGetByEditor.headers['content-type'], 'image/jpeg');
  assert.equal(wsGetByEditor.headers['x-content-type-options'], 'nosniff');
  assert.match(wsGetByEditor.headers['cache-control'], /private/);
  const wsGetByOrgMember = await app.inject({ method: 'GET', url: `/workspaces/${orgWs}/image`, headers: memberH });
  assert.equal(wsGetByOrgMember.statusCode, 200, wsGetByOrgMember.body);
  assert.ok(wsGetByOrgMember.rawPayload.equals(JPEG));
  assert.equal((await app.inject({ method: 'GET', url: `/workspaces/${orgWs}/image`, headers: outsiderH })).statusCode, 403);
  assert.equal((await app.inject({ method: 'GET', url: `/workspaces/${orgWs}/image` })).statusCode, 401);

  // Org admin (not a workspace member) may manage an org-workspace image.
  const adminWsPut = await app.inject({ method: 'PUT', url: `/workspaces/${orgWs}/image`, headers: adminImgH, payload: JPEG });
  assert.equal(adminWsPut.statusCode, 200, adminWsPut.body);
  const adminWsDel = await app.inject({ method: 'DELETE', url: `/workspaces/${orgWs}/image`, headers: adminH });
  assert.equal(adminWsDel.statusCode, 200, adminWsDel.body);
  assert.equal(adminWsDel.json().hasImage, false);
  assert.equal((await app.inject({ method: 'GET', url: `/workspaces/${orgWs}/image`, headers: ownerH })).statusCode, 404);
  assert.equal((await app.inject({ method: 'DELETE', url: `/workspaces/${orgWs}/image`, headers: editorH })).statusCode, 403);

  // ---- Organization image ----
  assert.equal((await app.inject({ method: 'PUT', url: `/organizations/${orgId}/image`, headers: memberImgH, payload: JPEG })).statusCode, 403);
  assert.equal((await app.inject({ method: 'PUT', url: `/organizations/${orgId}/image`, headers: outsiderImgH, payload: JPEG })).statusCode, 403);
  const orgPut = await app.inject({ method: 'PUT', url: `/organizations/${orgId}/image`, headers: adminImgH, payload: JPEG });
  assert.equal(orgPut.statusCode, 200, orgPut.body);
  assert.equal(orgPut.json().hasImage, true);
  assert.ok(!orgPut.body.includes('IMG-ORG-KEY-SECRET'));
  const orgGet = await app.inject({ method: 'GET', url: `/organizations/${orgId}/image`, headers: memberH });
  assert.equal(orgGet.statusCode, 200, orgGet.body);
  assert.ok(orgGet.rawPayload.equals(JPEG));
  assert.equal(orgGet.headers['content-type'], 'image/jpeg');
  assert.equal(orgGet.headers['x-content-type-options'], 'nosniff');
  assert.match(orgGet.headers['cache-control'], /private/);
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/image`, headers: outsiderH })).statusCode, 403);
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/image` })).statusCode, 401);
  assert.equal((await app.inject({ method: 'DELETE', url: `/organizations/${orgId}/image`, headers: memberH })).statusCode, 403);
  const orgDel = await app.inject({ method: 'DELETE', url: `/organizations/${orgId}/image`, headers: ownerH });
  assert.equal(orgDel.statusCode, 200, orgDel.body);
  assert.equal(orgDel.json().hasImage, false);
  assert.equal((await app.inject({ method: 'GET', url: `/organizations/${orgId}/image`, headers: memberH })).statusCode, 404);
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('node:crypto');

const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long-e2e';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long-e2e';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long-e2e';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';

const { close } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { register, seedOrg } = require('./helpers/factory');
const { buildApp } = require('../src/server');
const models = require('../src/models');
const { signToken } = require('../src/middleware/auth');

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await close(); });

const authHeader = (account) => ({ authorization: `Bearer ${signToken(account.id)}` });

function createPayload(orgId, recipients) {
  return {
    nameEncrypted: 'enc-workspace-name',
    orgId,
    recipients,
  };
}

test('POST /workspaces persists vaultWrappedKeys and serves it to every member', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await register('pro');
  const orgId = `org-vk-1-${crypto.randomBytes(4).toString('hex')}`;
  await seedOrg(orgId, owner.id, 'team');

  const member = await register('pro');

  const envelope = JSON.stringify({ v: 5, meta: {}, iv: 'iv-b64', enc: 'enc-b64' });
  const res = await app.inject({
    method: 'POST',
    url: '/workspaces',
    headers: { ...authHeader(owner), 'content-type': 'application/json' },
    payload: {
      ...createPayload(orgId, [{ userId: owner.id, wrappedKey: 'wrapped-owner' }]),
      vaultWrappedKeys: envelope,
    },
  });
  assert.equal(res.statusCode, 201);
  const created = res.json();
  assert.equal(created.vaultWrappedKeys, envelope);

  const row = await models.Workspace.findById(created.id).lean();
  assert.equal(row.vaultWrappedKeys, envelope);

  // A second member who joins later must see the same envelope via GET.
  await models.WorkspaceMember.create({ workspaceId: created.id, accountId: member.id, role: 'editor', createdAt: new Date() });

  const listRes = await app.inject({ method: 'GET', url: '/workspaces', headers: authHeader(member) });
  assert.equal(listRes.statusCode, 200);
  const ws = listRes.json().workspaces.find((w) => w.id === created.id);
  assert.ok(ws, 'second member should see the workspace');
  assert.equal(ws.vaultWrappedKeys, envelope);
});

test('POST /workspaces without vaultWrappedKeys stores NULL and GET returns null', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await register('starter');
  const orgId = `org-vk-2-${crypto.randomBytes(4).toString('hex')}`;
  await seedOrg(orgId, owner.id, 'team');

  const res = await app.inject({
    method: 'POST',
    url: '/workspaces',
    headers: { ...authHeader(owner), 'content-type': 'application/json' },
    payload: createPayload(orgId, [{ userId: owner.id, wrappedKey: 'wrapped-owner' }]),
  });
  assert.equal(res.statusCode, 201);
  assert.equal(res.json().vaultWrappedKeys, null);

  const row = await models.Workspace.findById(res.json().id).lean();
  assert.equal(row.vaultWrappedKeys, null);

  const listRes = await app.inject({ method: 'GET', url: '/workspaces', headers: authHeader(owner) });
  assert.equal(listRes.statusCode, 200);
  const ws = listRes.json().workspaces.find((w) => w.id === res.json().id);
  assert.ok(ws);
  assert.equal(ws.vaultWrappedKeys, null);
});

test('POST /workspaces rejects a non-string vaultWrappedKeys', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await register('starter');
  const orgId = `org-vk-3-${crypto.randomBytes(4).toString('hex')}`;
  await seedOrg(orgId, owner.id, 'team');

  for (const bad of [123, { iv: 'x' }, '']) {
    const res = await app.inject({
      method: 'POST',
      url: '/workspaces',
      headers: { ...authHeader(owner), 'content-type': 'application/json' },
      payload: {
        ...createPayload(orgId, [{ userId: owner.id, wrappedKey: 'wrapped-owner' }]),
        vaultWrappedKeys: bad,
      },
    });
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error, 'validation_error');
  }
});

// A workspace provisioned before the account had a vault key is wrapped for
// devices only: reinstalling strands its key. The owner's key-holding device
// publishes the passphrase-recoverable copy on the existing row.
test('PATCH /workspaces/:id publishes the vault-wrapped key once', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await register('starter');
  const orgId = `org-vk-4-${crypto.randomBytes(4).toString('hex')}`;
  await seedOrg(orgId, owner.id, 'team');

  const created = await app.inject({
    method: 'POST',
    url: '/workspaces',
    headers: { ...authHeader(owner), 'content-type': 'application/json' },
    payload: createPayload(orgId, [{ userId: owner.id, wrappedKey: 'wrapped-owner' }]),
  });
  assert.equal(created.statusCode, 201);
  const workspaceId = created.json().id;
  // Provisioned without a vault key: nothing recoverable yet.
  assert.equal(created.json().vaultWrappedKeys, null);

  const envelope = JSON.stringify({ v: 5, meta: { device: 'beaver-vault' }, iv: 'iv-b64', enc: 'enc-b64' });
  const patch = await app.inject({
    method: 'PATCH',
    url: `/workspaces/${workspaceId}`,
    headers: { ...authHeader(owner), 'content-type': 'application/json' },
    payload: { vaultWrappedKeys: envelope },
  });
  assert.equal(patch.statusCode, 200);
  assert.equal(patch.json().vaultWrappedKeys, envelope);
  assert.equal((await models.Workspace.findById(workspaceId).lean()).vaultWrappedKeys, envelope);

  // Republishing the same copy is a no-op, not a conflict.
  const again = await app.inject({
    method: 'PATCH',
    url: `/workspaces/${workspaceId}`,
    headers: { ...authHeader(owner), 'content-type': 'application/json' },
    payload: { vaultWrappedKeys: envelope },
  });
  assert.equal(again.statusCode, 200);

  // A different copy must never replace the vault's own workspace key.
  const other = JSON.stringify({ v: 5, meta: { device: 'beaver-vault' }, iv: 'iv-2', enc: 'enc-2' });
  const conflict = await app.inject({
    method: 'PATCH',
    url: `/workspaces/${workspaceId}`,
    headers: { ...authHeader(owner), 'content-type': 'application/json' },
    payload: { vaultWrappedKeys: other },
  });
  assert.equal(conflict.statusCode, 409);
  assert.equal((await models.Workspace.findById(workspaceId).lean()).vaultWrappedKeys, envelope);

  // The envelope is readable by a device that unlocks the vault: GET serves it.
  const listRes = await app.inject({ method: 'GET', url: '/workspaces', headers: authHeader(owner) });
  const ws = listRes.json().workspaces.find((w) => w.id === workspaceId);
  assert.equal(ws.vaultWrappedKeys, envelope);

  // Validation and authorization still gate the write.
  const bad = await app.inject({
    method: 'PATCH',
    url: `/workspaces/${workspaceId}`,
    headers: { ...authHeader(owner), 'content-type': 'application/json' },
    payload: { vaultWrappedKeys: '' },
  });
  assert.equal(bad.statusCode, 400);

  const stranger = await register('starter');
  const denied = await app.inject({
    method: 'PATCH',
    url: `/workspaces/${workspaceId}`,
    headers: { ...authHeader(stranger), 'content-type': 'application/json' },
    payload: { vaultWrappedKeys: 'other-envelope' },
  });
  assert.equal(denied.statusCode, 403);
});

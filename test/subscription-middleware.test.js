'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
// These fixtures sign in with password credentials, which are opt-in (S-15).
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long-e2e';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long-e2e';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long-e2e';
process.env.ENTERPRISE_MODE = 'false';
process.env.SESSION_HMAC_KEY = process.env.SESSION_HMAC_KEY || 'test-session-hmac-key-at-least-32-characters-long';

const { close } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const models = require('../src/models');
const crypto = require('node:crypto');

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
});

test.after(async () => {
  await close();
});

async function makeAccountWithPlan(plan, orgPlan, seats) {
  const account = await models.Account.create({
    emailHmac: crypto.createHmac('sha256', process.env.EMAIL_HMAC_KEY)
      .update(`${plan}-${crypto.randomBytes(6).toString('hex')}@test.example`)
      .digest('hex'),
    emailSealed: 'e',
    passwordHash: '$2b$12$test',
    kdfSalt: crypto.randomBytes(32).toString('hex'),
  });
  await models.Subscription.create({
    accountId: account.id, plan, status: 'active',
    storageQuotaBytes: plan === 'free' ? 0 : 1024, storageUsedBytes: 0,
    createdAt: new Date(),
  });
  if (orgPlan) {
    const orgId = crypto.randomUUID();
    await models.Organization.create({ id: orgId, nameEncrypted: '', slug: `org-${crypto.randomUUID()}`, createdAt: new Date() });
    await models.OrgMember.create({ orgId, accountId: account.id, role: 'owner', createdAt: new Date() });
    await models.OrgSubscription.create({ id: crypto.randomUUID(), orgId, plan: orgPlan, status: 'active', seats, createdAt: new Date() });
  }
  return account;
}

test('requireActiveSync rejects grace_period with a renew prompt', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const account = await makeAccountWithPlan('pro');
  await models.Subscription.updateOne(
    { accountId: account.id },
    { $set: { status: 'grace_period' } }
  );

  const req = { userId: account.id };
  const reply = { status: () => ({ send: (body) => { reply._sent = body; } }) };

  await app.requireActiveSync(req, reply);
  assert.equal(reply._sent?.error, 'sync_inactive');
  assert.equal(reply._sent?.upgradeUrl, 'https://beaver.app/sync');
});

test('requirePaidWrite rejects free plan with 402', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const account = await makeAccountWithPlan('free');

  const req = { userId: account.id, subscription: { plan: 'free' } };
  const reply = { status: () => ({ send: (body) => { reply._sent = body; } }) };

  await app.requirePaidWrite(req, reply);
  assert.equal(reply._sent.error, 'plan_upgrade_required');
});

test('requirePaidWrite allows starter', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const account = await makeAccountWithPlan('starter');

  const req = { userId: account.id, subscription: { plan: 'starter' } };
  const reply = { status: () => ({ send: (body) => { reply._sent = body; } }) };

  await app.requirePaidWrite(req, reply);
  assert.equal(reply._sent, undefined);
});

test('checkDeviceLimit allows unlimited devices on starter (limit removed)', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const account = await makeAccountWithPlan('starter');
  await models.Subscription.updateOne(
    { accountId: account.id },
    { $set: { storageQuotaBytes: 10 * 1024 ** 3 } }
  );

  for (let i = 0; i < 5; i++) {
    await models.Device.create({ accountId: account.id, deviceId: `dev-${i}`, lastSeen: new Date(), createdAt: new Date() });
  }

  const sub = await models.Subscription.findOne({ accountId: account.id }).lean();
  const req = { userId: account.id, subscription: sub, headers: { 'x-device-id': 'new-device' } };
  const reply = { status: () => ({ send: (body) => { reply._sent = body; } }) };
  await app.checkDeviceLimit(req, reply);
  assert.equal(reply._sent, undefined);
});

test('requirePaidWrite allows a free personal sub when the org is paid', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const req = {
    userId: 'any',
    subscription: { plan: 'free' },
    orgSubscription: { plan: 'team', seats: 5 },
  };
  const reply = { status: () => ({ send: (body) => { reply._sent = body; } }) };
  await app.requirePaidWrite(req, reply);
  assert.equal(reply._sent, undefined);
});

test('checkDeviceLimit uses the org plan first (team is unlimited)', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const account = await makeAccountWithPlan('starter', 'team', 5);

  for (let i = 0; i < 6; i++) {
    await models.Device.create({ accountId: account.id, deviceId: `dev-${i}`, lastSeen: new Date(), createdAt: new Date() });
  }

  const sub = await models.Subscription.findOne({ accountId: account.id }).lean();
  const req = { userId: account.id, subscription: sub, orgSubscription: { plan: 'team', seats: 5 }, headers: { 'x-device-id': 'new-device' } };
  const reply = { status: () => ({ send: (body) => { reply._sent = body; } }) };
  await app.checkDeviceLimit(req, reply);
  assert.equal(reply._sent, undefined);
});

test('PLAN_OVERRIDE makes a free personal sub pass requirePaidWrite', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const prevOverride = process.env.PLAN_OVERRIDE;
  process.env.PLAN_OVERRIDE = 'team';
  try {
    const req = { userId: 'any', subscription: { plan: 'free' }, orgSubscription: null };
    const reply = { status: () => ({ send: (body) => { reply._sent = body; } }) };
    await app.requirePaidWrite(req, reply);
    assert.equal(reply._sent, undefined);
  } finally {
    if (prevOverride === undefined) delete process.env.PLAN_OVERRIDE;
    else process.env.PLAN_OVERRIDE = prevOverride;
  }
});

test('requireActiveSync resolves the org from a workspaceId in the body', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const account = await makeAccountWithPlan('free', 'team', 5);

  const orgMember = await models.OrgMember.findOne({ accountId: account.id }).lean();
  const ws = await models.Workspace.create({ nameEncrypted: 'e', ownerId: account.id, orgId: orgMember.orgId, createdAt: new Date() });

  const req = { userId: account.id, body: { workspaceId: ws.id } };
  const reply = { status: () => ({ send: () => {} }) };
  await app.requireActiveSync(req, reply);
  assert.equal(req.orgSubscription?.plan, 'team');
});

test('checkStorageQuota accepts a personal plan with workspaceId and no org subscription', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const account = await makeAccountWithPlan('starter');
  await models.Subscription.updateOne(
    { accountId: account.id },
    { $set: { storageQuotaBytes: 10 * 1024 ** 3 } }
  );
  const ws = await models.Workspace.create({ nameEncrypted: 'e', ownerId: account.id, createdAt: new Date() });
  await models.WorkspaceMember.create({ workspaceId: ws.id, accountId: account.id, role: 'owner', createdAt: new Date() });

  const sub = await models.Subscription.findOne({ accountId: account.id }).lean();
  const req = {
    userId: account.id,
    subscription: sub,
    orgSubscription: null,
    body: { workspaceId: ws.id, sizeBytes: 128 },
    headers: {},
  };
  const reply = { status: () => ({ send: (body) => { reply._sent = body; } }) };

  await app.checkStorageQuota(req, reply);

  assert.equal(reply._sent, undefined);
  assert.equal(req.workspaceId, ws.id);
});

test('checkStorageQuota meters a header-only workspaceId against the workspace ledger (S-36)', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const account = await makeAccountWithPlan('starter');
  const ws = await models.Workspace.create({ nameEncrypted: 'e', ownerId: account.id, createdAt: new Date() });
  await models.WorkspaceMember.create({ workspaceId: ws.id, accountId: account.id, role: 'owner', createdAt: new Date() });

  // One byte under the starter quota: the binary `PUT /assets/:key` this
  // middleware guards carries no JSON body, so the workspace id arrives only in
  // the header and the account-level bucket is empty. Reading the body alone
  // answered "allowed" and the upload pushed the workspace over its quota.
  const quota = 10 * 1024 ** 3;
  await models.Workspace.updateOne({ _id: ws.id }, { $set: { storageUsedBytes: quota - 1 } });

  const sub = await models.Subscription.findOne({ accountId: account.id }).lean();
  const req = {
    userId: account.id,
    subscription: sub,
    orgSubscription: null,
    headers: { 'x-workspace-id': ws.id, 'content-length': '2' },
  };
  const reply = { status: () => ({ send: (body) => { reply._sent = body; } }) };

  // Fastify calls a preHandler as `(request, reply, done)`: the third argument
  // is the hook's callback, and reading it as a byte count made
  // `used + function` a string, so the comparison never tripped.
  await app.checkStorageQuota(req, reply, () => {});

  assert.equal(reply._sent?.error, 'storage_quota_exceeded');
  assert.equal(reply._sent.storageQuotaBytes, quota);
});


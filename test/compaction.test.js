'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('crypto');

const repoRoot = path.resolve(__dirname, '..');

process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.AUTH_RATE_LIMIT_PER_MINUTE = '100';
process.env.LEGACY_AUTH_ENABLED = 'true';

const { close } = require('../src/db');
const { setupTestDb } = require('./helpers/db');
const { authHeaderFor } = require('./helpers/factory');
const { buildApp } = require('../src/server');
const models = require('../src/models');
const r2 = require('../src/services/r2');

const originalMethods = {
  CompactionLock: {
    findOneAndUpdate: models.CompactionLock.findOneAndUpdate,
    deleteOne: models.CompactionLock.deleteOne,
  },
  Subscription: {
    findOne: models.Subscription.findOne,
    updateOne: models.Subscription.updateOne,
  },
  CommitMeta: {
    find: models.CommitMeta.find,
    deleteMany: models.CommitMeta.deleteMany,
  },
  Device: {
    findOneAndUpdate: models.Device.findOneAndUpdate,
    countDocuments: models.Device.countDocuments,
  },
  Session: {
    findOne: models.Session.findOne,
  },
  r2: {
    put: r2.put,
    stat: r2.stat,
  },
};

function chain(value) {
  return {
    sort() { return this; },
    limit() { return this; },
    lean: () => value,
  };
}

function resetStubs() {
  models.CompactionLock.findOneAndUpdate = async () => null;
  models.CompactionLock.deleteOne = async () => ({ deletedCount: 1 });
  models.Subscription.findOne = () => chain({
    accountId: '507f1f77bcf86cd799439011',
    plan: 'starter',
    status: 'active',
    storageUsedBytes: 0,
    storageQuotaBytes: 4 * 1024 * 1024 * 1024,
  });
  models.Subscription.updateOne = async () => ({ modifiedCount: 1 });
  models.CommitMeta.find = () => chain([]);
  models.CommitMeta.deleteMany = async () => ({ deletedCount: 0 });
  models.Device.findOneAndUpdate = async () => ({ id: 'dev-id' });
  models.Device.countDocuments = async () => 0;
  models.Session.findOne = async () => null;
  r2.put = async () => {};
  r2.stat = async () => null;
}

test.before(async () => {
  await setupTestDb();
});

test.after(() => {
  Object.assign(models.CompactionLock, originalMethods.CompactionLock);
  Object.assign(models.Subscription, originalMethods.Subscription);
  Object.assign(models.CommitMeta, originalMethods.CommitMeta);
  Object.assign(models.Device, originalMethods.Device);
  Object.assign(models.Session, originalMethods.Session);
  Object.assign(r2, originalMethods.r2);
  return close();
});

async function makeApp() {
  resetStubs();
  return buildApp();
}

test('concurrent compaction requests: first succeeds, second returns 409', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  let locked = false;
  models.CompactionLock.findOneAndUpdate = () => {
    if (locked) return null;
    locked = true;
    return { id: '507f1f77bcf86cd799439011', lockedAt: new Date(), expiresAt: new Date(Date.now() + 300_000) };
  };

  const auth = await authHeaderFor();

  const first = await app.inject({
    method: 'POST',
    url: '/snapshot',
    headers: {
      'content-type': 'application/json',
      authorization: auth,
    },
    payload: JSON.stringify({ snapshot: 'data' }),
  });

  const second = await app.inject({
    method: 'POST',
    url: '/snapshot',
    headers: {
      'content-type': 'application/json',
      authorization: auth,
    },
    payload: JSON.stringify({ snapshot: 'data' }),
  });

  assert.equal(first.statusCode, 201);
  assert.equal(second.statusCode, 409);
  assert.equal(second.json().error, 'compaction_in_progress');
});

test('lock is released after compaction completes', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  let deleted = false;
  models.CompactionLock.findOneAndUpdate = async () => ({
    id: '507f1f77bcf86cd799439011',
    lockedAt: new Date(),
    expiresAt: new Date(Date.now() + 300_000),
  });
  models.CompactionLock.deleteOne = async () => {
    deleted = true;
    return { deletedCount: 1 };
  };

  const auth = await authHeaderFor();

  const response = await app.inject({
    method: 'POST',
    url: '/snapshot',
    headers: {
      'content-type': 'application/json',
      authorization: auth,
    },
    payload: JSON.stringify({ snapshot: 'data' }),
  });

  assert.equal(response.statusCode, 201);
  assert.equal(deleted, true);
});

test('compaction deletes commit metadata before objects (S-08)', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  const origDelMany = r2.delMany;
  const origDeleteMany = models.CommitMeta.deleteMany;
  let metaDeleted = false;
  let orderOk = false;
  models.CommitMeta.deleteMany = async () => { metaDeleted = true; return { deletedCount: 1 }; };
  r2.delMany = async () => { orderOk = metaDeleted; return { deleted: 1 }; };
  models.CommitMeta.find = () => chain([{ sizeBytes: 0, workspaceId: null }]);
  models.CompactionLock.findOneAndUpdate = async () => ({
    id: '507f1f77bcf86cd799439011', lockedAt: new Date(), expiresAt: new Date(Date.now() + 300_000),
  });

  try {
    const auth = await authHeaderFor();
    const response = await app.inject({
      method: 'POST',
      url: '/snapshot',
      headers: { 'content-type': 'application/json', authorization: auth, 'x-compacted-commits': '1700000000000-device_a-1' },
      payload: JSON.stringify({ snapshot: 'data' }),
    });
    assert.equal(response.statusCode, 201, response.body);
    assert.equal(orderOk, true, 'objects must not be deleted before commit metadata');
  } finally {
    r2.delMany = origDelMany;
    models.CommitMeta.deleteMany = origDeleteMany;
  }
});

test('compaction debits the ledger the compacted commits were credited to', async (t) => {
  const app = await makeApp();
  t.after(async () => { await app.close(); });

  process.env.PLAN_OVERRIDE = 'team';
  const origFindById = models.Workspace.findById;
  const origMemberFindOne = models.WorkspaceMember.findOne;
  const origWorkspaceUpdate = models.Workspace.updateOne;
  const origSubUpdate = models.Subscription.updateOne;
  models.CompactionLock.findOneAndUpdate = async () => ({
    id: '507f1f77bcf86cd799439011', lockedAt: new Date(), expiresAt: new Date(Date.now() + 300_000),
  });
  models.Workspace.findById = () => chain({ storageUsedBytes: 0, orgId: null });
  models.WorkspaceMember.findOne = () => chain({ role: 'owner' });
  const calls = { workspace: [], subscription: [] };
  models.Workspace.updateOne = async (filter, update) => { calls.workspace.push(update); return { modifiedCount: 1 }; };
  models.Subscription.updateOne = async (filter, update) => { calls.subscription.push(update); return { modifiedCount: 1 }; };
  // Account-credited commit (see POST /commits), 300 bytes.
  models.CommitMeta.find = () => chain([{ sizeBytes: 300, workspaceId: null }]);

  try {
    const auth = await authHeaderFor();
    const response = await app.inject({
      method: 'POST',
      url: '/snapshot',
      headers: {
        'content-type': 'application/json',
        authorization: auth,
        'x-workspace-id': 'ws-ledger',
        'x-compacted-commits': '1700000000000-device_a-1',
      },
      payload: JSON.stringify({ snapshot: 'data' }),
    });
    assert.equal(response.statusCode, 201, response.body);

    const subDebit = calls.subscription.find((u) => u.$inc && u.$inc.storageUsedBytes < 0);
    assert.ok(subDebit, 'the account ledger that credited the commits must be debited');
    assert.equal(subDebit.$inc.storageUsedBytes, -300);

    for (const update of calls.workspace) {
      assert.ok(
        !update.$inc || update.$inc.storageUsedBytes >= 0,
        'the workspace ledger must not be debited for account-credited commits'
      );
    }
  } finally {
    models.Workspace.findById = origFindById;
    models.WorkspaceMember.findOne = origMemberFindOne;
    models.Workspace.updateOne = origWorkspaceUpdate;
    models.Subscription.updateOne = origSubUpdate;
    delete process.env.PLAN_OVERRIDE;
  }
});

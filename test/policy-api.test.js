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
const models = require('../src/models');
const mlkem = require('../src/lib/mlkem');

const NOW = () => new Date().toISOString();

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await close(); });

function unique(prefix) {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
}

async function seedOrg(orgId, members) {
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1, $2, $3, $4)',
    [orgId, 'e', `slug-${orgId}`, NOW()]
  );
  for (const [accountId, role] of members) {
    await query(
      'INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
      [orgId, accountId, role, NOW()]
    );
  }
}

async function seedWorkspace(wsId, ownerId, orgId, members = []) {
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at) VALUES ($1, $2, $3, $4, $5)',
    [wsId, 'e', ownerId, orgId, NOW()]
  );
  for (const [accountId, role] of members) {
    await query(
      'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
      [wsId, accountId, role, NOW()]
    );
  }
}

async function putPolicy(app, url, headers, payload, extraHeaders = {}) {
  return app.inject({
    method: 'PUT',
    url,
    headers: { ...headers, ...extraHeaders },
    payload,
  });
}

async function waitForAudit(action, { workspaceId, predicate, timeoutMs = 3000 }) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const { rows } = workspaceId
      ? await query(
        'SELECT id, metadata_sealed FROM audit_logs WHERE workspace_id = $1 AND action = $2 ORDER BY created_at DESC',
        [workspaceId, action]
      )
      : await query(
        'SELECT id, metadata_sealed FROM audit_logs WHERE workspace_id IS NULL AND action = $1 ORDER BY created_at DESC',
        [action]
      );
    for (const row of rows) {
      let meta = null;
      try {
        meta = JSON.parse(await mlkem.decryptMetadata(row.metadata_sealed));
      } catch {
        continue;
      }
      if (!predicate || predicate(meta)) return { row, meta };
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`Timed out waiting for audit event ${action}`);
}

test('policy endpoints enforce org and workspace read/write permissions and return the documented shape', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = unique('org-perm');
  const wsId = unique('ws-perm');
  const owner = await register('team');
  const orgAdmin = await register('team');
  const orgMember = await register('team');
  const editor = await register('team');
  const viewer = await register('team');
  const outsider = await register('team');

  await seedOrg(orgId, [[owner.id, 'owner'], [orgAdmin.id, 'admin'], [orgMember.id, 'member']]);
  await seedWorkspace(wsId, owner.id, orgId, [
    [owner.id, 'owner'],
    [orgAdmin.id, 'admin'],
    [editor.id, 'editor'],
    [viewer.id, 'viewer'],
  ]);

  const ownerHeaders = await authHeaders(owner.id);
  const adminHeaders = await authHeaders(orgAdmin.id);
  const memberHeaders = await authHeaders(orgMember.id);
  const editorHeaders = await authHeaders(editor.id);
  const viewerHeaders = await authHeaders(viewer.id);
  const outsiderHeaders = await authHeaders(outsider.id);

  // Organization policy: members read, owner/admin write.
  for (const headers of [ownerHeaders, adminHeaders, memberHeaders]) {
    const res = await app.inject({ method: 'GET', url: `/organizations/${orgId}/policy`, headers });
    assert.equal(res.statusCode, 200, res.body);
    assert.deepEqual(res.json(), { policy: {}, locked: [], revision: 0, updatedAt: null });
    assert.equal(res.headers.etag, '"0"');
  }
  for (const headers of [editorHeaders, outsiderHeaders]) {
    const res = await app.inject({ method: 'GET', url: `/organizations/${orgId}/policy`, headers });
    assert.equal(res.statusCode, 403, res.body);
    assert.equal(res.json().policy, undefined);
  }
  const orgWrite = await putPolicy(app, `/organizations/${orgId}/policy`, adminHeaders, {
    policy: { 'branding.organizationName': 'Acme' },
    revision: 0,
  });
  assert.equal(orgWrite.statusCode, 200, orgWrite.body);
  assert.equal(orgWrite.json().revision, 1);
  assert.equal(orgWrite.json().policy['branding.organizationName'], 'Acme');

  for (const [account, expectedError] of [[orgMember, 'org_admin_required'], [outsider, 'not_org_member']]) {
    const headers = await authHeaders(account.id);
    const res = await putPolicy(app, `/organizations/${orgId}/policy`, headers, {
      policy: { 'branding.organizationName': 'Nope' },
      revision: 1,
    });
    assert.equal(res.statusCode, 403, res.body);
    assert.equal(res.json().error, expectedError);
  }

  // Organization effective policy: members only.
  const orgEffective = await app.inject({ method: 'GET', url: `/organizations/${orgId}/effective-policy`, headers: memberHeaders });
  assert.equal(orgEffective.statusCode, 200, orgEffective.body);
  assert.deepEqual(orgEffective.json().policy['branding.organizationName'], { value: 'Acme', locked: false, source: 'org' });
  assert.deepEqual(orgEffective.json().policy['security.requireSso'], { value: false, locked: false, source: 'default' });
  const orgEffectiveOutsider = await app.inject({ method: 'GET', url: `/organizations/${orgId}/effective-policy`, headers: outsiderHeaders });
  assert.equal(orgEffectiveOutsider.statusCode, 403, orgEffectiveOutsider.body);

  // Workspace policy: any workspace member reads, only owner/admin writes.
  for (const headers of [ownerHeaders, adminHeaders, editorHeaders, viewerHeaders]) {
    const res = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/policy`, headers });
    assert.equal(res.statusCode, 200, res.body);
    assert.deepEqual(res.json(), { policy: {}, locked: [], revision: 0, updatedAt: null });
  }
  for (const headers of [memberHeaders, outsiderHeaders]) {
    const res = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/policy`, headers });
    assert.equal(res.statusCode, 403, res.body);
  }
  const missing = await app.inject({ method: 'GET', url: `/workspaces/${unique('missing-ws')}/policy`, headers: ownerHeaders });
  assert.equal(missing.statusCode, 404, missing.body);

  for (const headers of [editorHeaders, viewerHeaders, memberHeaders, outsiderHeaders]) {
    const res = await putPolicy(app, `/workspaces/${wsId}/policy`, headers, {
      policy: { 'branding.workspaceName': 'Nope' },
      revision: 0,
    });
    assert.equal(res.statusCode, 403, res.body);
  }
  const wsWriteAdmin = await putPolicy(app, `/workspaces/${wsId}/policy`, adminHeaders, {
    policy: { 'branding.workspaceName': 'Team A' },
    revision: 0,
  });
  assert.equal(wsWriteAdmin.statusCode, 200, wsWriteAdmin.body);
  assert.equal(wsWriteAdmin.json().revision, 1);
  const wsWriteOwner = await putPolicy(app, `/workspaces/${wsId}/policy`, ownerHeaders, {
    policy: { 'branding.workspaceName': 'Team B' },
    revision: 1,
  });
  assert.equal(wsWriteOwner.statusCode, 200, wsWriteOwner.body);
  assert.equal(wsWriteOwner.json().revision, 2);

  // Workspace effective policy: workspace members only.
  for (const headers of [viewerHeaders, editorHeaders]) {
    const res = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/effective-policy`, headers });
    assert.equal(res.statusCode, 200, res.body);
    assert.deepEqual(res.json().policy['branding.workspaceName'], { value: 'Team B', locked: false, source: 'workspace' });
  }
  for (const headers of [memberHeaders, outsiderHeaders]) {
    const res = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/effective-policy`, headers });
    assert.equal(res.statusCode, 403, res.body);
  }
});

test('policy PUT validates the allowlist/types and enforces optimistic concurrency and the 8KB body limit', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = unique('org-valid');
  const wsId = unique('ws-valid');
  const owner = await register('team');
  await seedOrg(orgId, [[owner.id, 'owner']]);
  await seedWorkspace(wsId, owner.id, orgId, [[owner.id, 'owner']]);
  const headers = await authHeaders(owner.id);
  const orgUrl = `/organizations/${orgId}/policy`;

  const missingRevision = await putPolicy(app, orgUrl, headers, { policy: {} });
  assert.equal(missingRevision.statusCode, 400, missingRevision.body);
  assert.equal(missingRevision.json().error, 'revision_required');

  const badIfMatch = await putPolicy(app, orgUrl, headers, { policy: {} }, { 'if-match': '*' });
  assert.equal(badIfMatch.statusCode, 400, badIfMatch.body);

  const mismatch = await putPolicy(app, orgUrl, headers, { policy: {}, revision: 2 }, { 'if-match': '"1"' });
  assert.equal(mismatch.statusCode, 400, mismatch.body);

  const invalidBodies = [
    { policy: {}, revision: 0, extra: true },
    { policy: { 'notes.content': 'not allowed' }, revision: 0 },
    { policy: { 'keys.workspaceKey': 'wrapped' }, revision: 0 },
    { policy: { 'security.allowExport': 'false' }, revision: 0 },
    { policy: { 'branding.workspaceName': 'x'.repeat(101) }, revision: 0 },
    { policy: { 'branding.workspaceName': 'bad\nname' }, revision: 0 },
    { policy: { 'security.allowExport': false }, locked: ['security.requireSso'], revision: 0 },
    { policy: { 'security.allowExport': false }, locked: ['security.allowExport', 'security.allowExport'], revision: 0 },
    { policy: {}, revision: 0, reason: 'x'.repeat(201) },
    { policy: {}, revision: '0' },
  ];
  for (const payload of invalidBodies) {
    const res = await putPolicy(app, orgUrl, headers, payload);
    assert.equal(res.statusCode, 400, `payload ${JSON.stringify(payload)} -> ${res.body}`);
    assert.equal(res.json().error, 'validation_error');
  }
  const stillEmpty = await app.inject({ method: 'GET', url: orgUrl, headers });
  assert.equal(stillEmpty.json().revision, 0);
  assert.deepEqual(stillEmpty.json().policy, {});

  // Initial write at revision 0, then stale revisions conflict without overwriting.
  const first = await putPolicy(app, orgUrl, headers, {
    policy: { 'collaboration.allowPublicLinks': false },
    revision: 0,
    reason: 'initial policy',
  });
  assert.equal(first.statusCode, 200, first.body);
  assert.equal(first.json().revision, 1);
  assert.ok(first.json().updatedAt);
  assert.equal(first.headers.etag, '"1"');

  const stale = await putPolicy(app, orgUrl, headers, {
    policy: { 'collaboration.allowPublicLinks': true },
    revision: 0,
  });
  assert.equal(stale.statusCode, 409, stale.body);
  assert.equal(stale.json().error, 'revision_conflict');
  assert.equal(stale.json().revision, 1);

  const withIfMatch = await putPolicy(app, orgUrl, headers, {
    policy: { 'collaboration.allowPublicLinks': false, 'security.requireSso': true },
  }, { 'if-match': 'W/"1"' });
  assert.equal(withIfMatch.statusCode, 200, withIfMatch.body);
  assert.equal(withIfMatch.json().revision, 2);

  const staleIfMatch = await putPolicy(app, orgUrl, headers, {
    policy: { 'collaboration.allowPublicLinks': true },
  }, { 'if-match': '"1"' });
  assert.equal(staleIfMatch.statusCode, 409, staleIfMatch.body);
  assert.equal(staleIfMatch.json().revision, 2);

  const current = await app.inject({ method: 'GET', url: orgUrl, headers });
  assert.equal(current.json().revision, 2);
  assert.deepEqual(current.json().policy, {
    'collaboration.allowPublicLinks': false,
    'security.requireSso': true,
  });

  // Concurrent first writes: exactly one wins, the other sees revision 1.
  const wsUrl = `/workspaces/${wsId}/policy`;
  const [a, b] = await Promise.all([
    putPolicy(app, wsUrl, headers, { policy: { 'branding.workspaceName': 'First' }, revision: 0 }),
    putPolicy(app, wsUrl, headers, { policy: { 'branding.workspaceName': 'Second' }, revision: 0 }),
  ]);
  assert.deepEqual([a.statusCode, b.statusCode].sort(), [200, 409]);
  const loser = a.statusCode === 409 ? a : b;
  assert.equal(loser.json().error, 'revision_conflict');
  assert.equal(loser.json().revision, 1);
  const wsAfterRace = await app.inject({ method: 'GET', url: wsUrl, headers });
  assert.equal(wsAfterRace.json().revision, 1);

  // 8KB body limit rejects oversized payloads before validation or writes.
  const oversized = await putPolicy(app, orgUrl, headers, {
    policy: { 'branding.workspaceName': 'a'.repeat(9000) },
    revision: 2,
  });
  assert.equal(oversized.statusCode, 413, oversized.body);
  const afterOversized = await app.inject({ method: 'GET', url: orgUrl, headers });
  assert.equal(afterOversized.json().revision, 2);
});

test('effective policy merges org into workspace with stricter booleans, org locks and per-workspace org verification', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const org1 = unique('org-merge1');
  const org2 = unique('org-merge2');
  const ws1 = unique('ws-merge1');
  const ws2 = unique('ws-merge2');
  const wsPersonal = unique('ws-personal');
  const owner1 = await register('team');
  const owner2 = await register('team');
  await seedOrg(org1, [[owner1.id, 'owner']]);
  await seedOrg(org2, [[owner2.id, 'owner']]);
  await seedWorkspace(ws1, owner1.id, org1, [[owner1.id, 'owner']]);
  await seedWorkspace(ws2, owner2.id, org2, [[owner2.id, 'owner']]);
  await seedWorkspace(wsPersonal, owner1.id, null, [[owner1.id, 'owner']]);

  const headers1 = await authHeaders(owner1.id);
  const headers2 = await authHeaders(owner2.id);

  const org1Put = await putPolicy(app, `/organizations/${org1}/policy`, headers1, {
    policy: {
      'branding.organizationName': 'Org One',
      'branding.workspaceName': 'Org One Default',
      'collaboration.allowPublicLinks': false,
      'collaboration.requireInviteApproval': true,
      'security.allowExport': true,
    },
    locked: ['branding.organizationName'],
    revision: 0,
  });
  assert.equal(org1Put.statusCode, 200, org1Put.body);

  const org2Put = await putPolicy(app, `/organizations/${org2}/policy`, headers2, {
    policy: {
      'branding.organizationName': 'Org Two',
      'security.requireSso': true,
    },
    locked: ['branding.organizationName'],
    revision: 0,
  });
  assert.equal(org2Put.statusCode, 200, org2Put.body);

  const orgEffective = await app.inject({ method: 'GET', url: `/organizations/${org1}/effective-policy`, headers: headers1 });
  assert.equal(orgEffective.statusCode, 200, orgEffective.body);
  assert.deepEqual(orgEffective.json().policy['branding.organizationName'], { value: 'Org One', locked: true, source: 'org' });
  assert.deepEqual(orgEffective.json().policy['security.allowExport'], { value: true, locked: false, source: 'org' });
  assert.deepEqual(orgEffective.json().policy['security.requireSso'], { value: false, locked: false, source: 'default' });

  const ws1Put = await putPolicy(app, `/workspaces/${ws1}/policy`, headers1, {
    policy: {
      'branding.organizationName': 'Workspace Rename Attempt',
      'branding.workspaceName': 'Workspace Actual',
      'collaboration.allowPublicLinks': true,
      'collaboration.requireInviteApproval': false,
      'security.allowExport': false,
      'security.requireSso': true,
    },
    locked: ['security.allowExport', 'security.requireSso'],
    revision: 0,
  });
  assert.equal(ws1Put.statusCode, 200, ws1Put.body);

  const ws1Effective = await app.inject({ method: 'GET', url: `/workspaces/${ws1}/effective-policy`, headers: headers1 });
  assert.equal(ws1Effective.statusCode, 200, ws1Effective.body);
  const merged = ws1Effective.json().policy;
  assert.deepEqual(merged['branding.organizationName'], { value: 'Org One', locked: true, source: 'org' });
  assert.deepEqual(merged['branding.workspaceName'], { value: 'Workspace Actual', locked: false, source: 'workspace' });
  assert.deepEqual(merged['collaboration.allowPublicLinks'], { value: false, locked: false, source: 'org' });
  assert.deepEqual(merged['collaboration.requireInviteApproval'], { value: true, locked: false, source: 'org' });
  assert.deepEqual(merged['security.allowExport'], { value: false, locked: true, source: 'workspace' });
  assert.deepEqual(merged['security.requireSso'], { value: true, locked: true, source: 'workspace' });

  // A personal workspace has no org policy even though its owner owns an org.
  const personalEffective = await app.inject({ method: 'GET', url: `/workspaces/${wsPersonal}/effective-policy`, headers: headers1 });
  assert.equal(personalEffective.statusCode, 200, personalEffective.body);
  assert.deepEqual(personalEffective.json().policy['branding.organizationName'], { value: null, locked: false, source: 'default' });
  assert.deepEqual(personalEffective.json().policy['security.requireSso'], { value: false, locked: false, source: 'default' });

  // Another org's policy never merges into this workspace.
  const ws2Effective = await app.inject({ method: 'GET', url: `/workspaces/${ws2}/effective-policy`, headers: headers2 });
  assert.equal(ws2Effective.statusCode, 200, ws2Effective.body);
  assert.deepEqual(ws2Effective.json().policy['branding.organizationName'], { value: 'Org Two', locked: true, source: 'org' });
  assert.deepEqual(ws2Effective.json().policy['security.requireSso'], { value: true, locked: false, source: 'org' });
  assert.deepEqual(ws2Effective.json().policy['collaboration.allowPublicLinks'], { value: true, locked: false, source: 'default' });
  assert.deepEqual(ws2Effective.json().policy['branding.workspaceName'], { value: null, locked: false, source: 'default' });

  // Cross-org admin cannot read/update the other org's policy or workspace policy.
  const crossOrgPut = await putPolicy(app, `/organizations/${org1}/policy`, headers2, {
    policy: {},
    revision: 1,
  });
  assert.equal(crossOrgPut.statusCode, 403, crossOrgPut.body);
  const crossWsGet = await app.inject({ method: 'GET', url: `/workspaces/${ws1}/policy`, headers: headers2 });
  assert.equal(crossWsGet.statusCode, 403, crossWsGet.body);
});

test('policy updates emit org/workspace audit events and workspace Activity without leaking values', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = unique('org-audit');
  const wsId = unique('ws-audit');
  const owner = await register('team');
  await models.Account.updateOne({ _id: owner.id }, { username: 'Maya' });
  await seedOrg(orgId, [[owner.id, 'owner']]);
  await seedWorkspace(wsId, owner.id, orgId, [[owner.id, 'owner']]);
  const headers = await authHeaders(owner.id);

  const orgSecret = 'TopSecretOrgDisplayName';
  const wsSecret = 'TopSecretWorkspaceDisplayName';

  const orgPut = await putPolicy(app, `/organizations/${orgId}/policy`, headers, {
    policy: { 'branding.organizationName': orgSecret },
    revision: 0,
    reason: 'brand refresh',
  });
  assert.equal(orgPut.statusCode, 200, orgPut.body);

  const orgAudit = await waitForAudit('org_policy_updated', {
    predicate: (meta) => meta.scopeId === orgId && meta.revision === 1,
  });
  assert.equal(orgAudit.meta.scopeType, 'org');
  assert.equal(orgAudit.meta.scopeId, orgId);
  assert.deepEqual(orgAudit.meta.changedKeys, ['branding.organizationName']);
  assert.equal(orgAudit.meta.revision, 1);
  assert.equal(orgAudit.meta.reason, 'brand refresh');
  assert.equal(orgAudit.meta.actorUsername, 'Maya');
  assert.equal(orgAudit.meta.policy, undefined);
  assert.equal(orgAudit.meta.values, undefined);
  assert.ok(!JSON.stringify(orgAudit.meta).includes(orgSecret), 'org audit metadata must not contain policy values');
  assert.ok(!(await mlkem.decryptMetadata(orgAudit.row.metadata_sealed)).includes(orgSecret));

  // Changing only the lock set still counts as a policy change and audits the key.
  const orgLockPut = await putPolicy(app, `/organizations/${orgId}/policy`, headers, {
    policy: { 'branding.organizationName': orgSecret },
    locked: ['branding.organizationName'],
    revision: 1,
  });
  assert.equal(orgLockPut.statusCode, 200, orgLockPut.body);
  const lockAudit = await waitForAudit('org_policy_updated', {
    predicate: (meta) => meta.scopeId === orgId && meta.revision === 2,
  });
  assert.deepEqual(lockAudit.meta.changedKeys, ['branding.organizationName']);
  assert.ok(!JSON.stringify(lockAudit.meta).includes(orgSecret));

  const wsPut = await putPolicy(app, `/workspaces/${wsId}/policy`, headers, {
    policy: { 'branding.workspaceName': wsSecret },
    revision: 0,
    reason: 'rename workspace',
  });
  assert.equal(wsPut.statusCode, 200, wsPut.body);

  const wsAudit = await waitForAudit('workspace_policy_updated', {
    workspaceId: wsId,
    predicate: (meta) => meta.scopeId === wsId && meta.revision === 1,
  });
  assert.equal(wsAudit.meta.scopeType, 'workspace');
  assert.equal(wsAudit.meta.scopeId, wsId);
  assert.equal(wsAudit.meta.workspaceId, wsId);
  assert.deepEqual(wsAudit.meta.changedKeys, ['branding.workspaceName']);
  assert.equal(wsAudit.meta.revision, 1);
  assert.equal(wsAudit.meta.reason, 'rename workspace');
  assert.equal(wsAudit.meta.actorUsername, 'Maya');
  assert.ok(!(await mlkem.decryptMetadata(wsAudit.row.metadata_sealed)).includes(wsSecret));

  const activityRes = await app.inject({
    method: 'GET',
    url: `/workspaces/${wsId}/activity`,
    headers,
  });
  assert.equal(activityRes.statusCode, 200, activityRes.body);
  const entries = activityRes.json().activity.filter((item) => item.event === 'workspace.policy_updated');
  assert.equal(entries.length, 1);
  assert.equal(entries[0].description, 'Maya updated workspace policy');
  assert.equal(entries[0].actorUsername, 'Maya');
  for (const forbidden of [orgSecret, wsSecret, 'branding.workspaceName', 'workspace_policy_updated', 'org_policy_updated', 'rename workspace']) {
    assert.ok(!activityRes.body.includes(forbidden), `activity response must not expose ${forbidden}`);
  }
});

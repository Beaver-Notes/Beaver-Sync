'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';
process.env.EXPORT_RATE_LIMIT_PER_MINUTE = '200';
process.env.INVITE_URL_BASE = 'https://invite.test';
process.env.AUTH_RATE_LIMIT_PER_MINUTE = '100';
process.env.RECOVERY_RATE_LIMIT_PER_MINUTE = '100';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { register, authHeaders, makeAccount } = require('./helpers/factory');
const { buildApp } = require('../src/server');
const { ensureSchema } = require('../src/db/migrate-postgres');
const { hashSessionId } = require('../src/lib/crypto');
const { createSession, createRefreshToken, validateSession } = require('../src/middleware/auth');

const NOW = () => new Date().toISOString();
const VALID_KEM_PUBKEY = 'a'.repeat(1184 * 2);

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await close(); });

function unique(prefix) {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
}

function uniqueEmail(prefix) {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}@test.example`;
}

async function seedOrg(orgId, members, { plan = 'team', seats = 10 } = {}) {
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1, $2, $3, $4)',
    [orgId, 'org-ciphertext', `slug-${orgId}`, NOW()]
  );
  for (const [accountId, role] of members) {
    await query(
      'INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
      [orgId, accountId, role, NOW()]
    );
  }
  await query(
    `INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
     VALUES ($1, $2, $3, 'active', $4, 0, 0, $5)`,
    [crypto.randomUUID(), orgId, plan, seats, NOW()]
  );
}

async function seedWorkspace(wsId, ownerId, orgId, members = [], { emoji = '📝', color = '#22C55E' } = {}) {
  await query(
    `INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, emoji, color, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [wsId, `cipher-${wsId}`, ownerId, orgId, emoji, color, NOW()]
  );
  for (const [accountId, role] of members) {
    await query(
      'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, $3, $4)',
      [wsId, accountId, role, NOW()]
    );
  }
}

async function seedNoteInvitation(noteId, userId, workspaceId, role = 'editor') {
  await query(
    `INSERT INTO note_invitations (note_id, user_id, invited_by, role, workspace_id, created_at)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [noteId, userId, userId, role, workspaceId, NOW()]
  );
}

async function setAccountKey(accountId) {
  await query('UPDATE accounts SET kem_public_key = $1 WHERE id = $2', [VALID_KEM_PUBKEY, accountId]);
}

async function putPolicy(app, url, headers, policy, { locked = [], revision = 0 } = {}) {
  const res = await app.inject({
    method: 'PUT',
    url,
    headers,
    payload: { policy, locked, revision },
  });
  assert.equal(res.statusCode, 200, res.body);
  return res.json();
}

test('security.allowExport=false blocks account export using effective merge and safe defaults', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = unique('org-export');
  const wsId = unique('ws-export');
  const owner = await register('team');
  await seedOrg(orgId, [[owner.id, 'owner']]);
  await seedWorkspace(wsId, owner.id, orgId, [[owner.id, 'owner']]);
  const headers = await authHeaders(owner.id);
  const orgUrl = `/organizations/${orgId}/policy`;
  const wsUrl = `/workspaces/${wsId}/policy`;

  // No policy rows: default allows export.
  const baseline = await app.inject({ method: 'GET', url: '/account/export', headers });
  assert.equal(baseline.statusCode, 200, baseline.body);
  assert.equal(baseline.json().profile.id, owner.id);

  // Workspace policy false blocks before building the manifest.
  await putPolicy(app, wsUrl, headers, { 'security.allowExport': false }, { revision: 0 });
  const wsBlocked = await app.inject({ method: 'GET', url: '/account/export', headers });
  assert.equal(wsBlocked.statusCode, 403, wsBlocked.body);
  assert.deepEqual(wsBlocked.json(), {
    error: 'policy_forbidden',
    message: 'Account export is disabled by organization policy.',
  });
  assert.equal(wsBlocked.json().profile, undefined);

  // Workspace re-enables, but org false is stricter and cannot be weakened.
  await putPolicy(app, wsUrl, headers, { 'security.allowExport': true }, { revision: 1 });
  await putPolicy(app, orgUrl, headers, { 'security.allowExport': false }, { revision: 0 });
  const orgBlocked = await app.inject({ method: 'GET', url: '/account/export', headers });
  assert.equal(orgBlocked.statusCode, 403, orgBlocked.body);
  assert.equal(orgBlocked.json().error, 'policy_forbidden');

  // Locking org false still wins over a workspace attempt to unlock it.
  await putPolicy(app, orgUrl, headers, { 'security.allowExport': false }, {
    locked: ['security.allowExport'],
    revision: 1,
  });
  await putPolicy(app, wsUrl, headers, { 'security.allowExport': true }, {
    locked: ['security.allowExport'],
    revision: 2,
  });
  const lockedBlocked = await app.inject({ method: 'GET', url: '/account/export', headers });
  assert.equal(lockedBlocked.statusCode, 403, lockedBlocked.body);
  assert.equal(lockedBlocked.json().error, 'policy_forbidden');

  // An org lock on true is enforced verbatim even if workspace says false.
  await putPolicy(app, orgUrl, headers, { 'security.allowExport': true }, {
    locked: ['security.allowExport'],
    revision: 2,
  });
  await putPolicy(app, wsUrl, headers, { 'security.allowExport': false }, { revision: 3 });
  const allowed = await app.inject({ method: 'GET', url: '/account/export', headers });
  assert.equal(allowed.statusCode, 200, allowed.body);
  assert.equal(allowed.json().profile.id, owner.id);
  assert.equal(allowed.json().url, undefined, 'export is a manifest, not a stored archive');

  // A workspace-only policy on a personal workspace also governs the manifest.
  const wsPersonal = unique('ws-export-personal');
  await seedWorkspace(wsPersonal, owner.id, null, [[owner.id, 'owner']]);
  await putPolicy(app, `/workspaces/${wsPersonal}/policy`, headers, { 'security.allowExport': false }, { revision: 0 });
  const personalBlocked = await app.inject({ method: 'GET', url: '/account/export', headers });
  assert.equal(personalBlocked.statusCode, 403, personalBlocked.body);
  assert.equal(personalBlocked.json().error, 'policy_forbidden');
});

test('workspace-scoped policy enforces approval and public-link rules without an org policy', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const wsId = unique('ws-scope');
  const noteId = `note-scope-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('team');
  const joiner = await register('team');
  const inviteeEmail = uniqueEmail('scope-invitee');
  const invitee = await register('team', { email: inviteeEmail });
  await setAccountKey(joiner.id);
  await setAccountKey(invitee.id);

  await seedWorkspace(wsId, owner.id, null, [[owner.id, 'owner']]);
  await seedNoteInvitation(noteId, owner.id, wsId);
  const ownerHeaders = await authHeaders(owner.id);
  const joinerHeaders = await authHeaders(joiner.id);
  const inviteeHeaders = await authHeaders(invitee.id);
  const wsUrl = `/workspaces/${wsId}/policy`;

  // Workspace allowPublicLinks=false blocks public note links.
  await putPolicy(app, wsUrl, ownerHeaders, { 'collaboration.allowPublicLinks': false }, { revision: 0 });
  const blocked = await app.inject({
    method: 'POST',
    url: `/collaboration/links/${noteId}`,
    headers: ownerHeaders,
    payload: { role: 'editor', workspaceId: wsId },
  });
  assert.equal(blocked.statusCode, 403, blocked.body);
  assert.equal(blocked.json().error, 'policy_forbidden');

  // Workspace requireInviteApproval=true forces approval on links and workspace
  // email invites; email note invites remain direct.
  await putPolicy(app, wsUrl, ownerHeaders, {
    'collaboration.allowPublicLinks': true,
    'collaboration.requireInviteApproval': true,
  }, { revision: 1 });
  const link = await app.inject({
    method: 'POST',
    url: `/collaboration/links/${noteId}`,
    headers: ownerHeaders,
    payload: { role: 'editor', workspaceId: wsId },
  });
  assert.equal(link.statusCode, 201, link.body);
  assert.equal(link.json().requireApproval, true);
  const pending = await app.inject({
    method: 'POST',
    url: `/collaboration/join/${link.json().token}`,
    headers: joinerHeaders,
  });
  assert.equal(pending.statusCode, 202, pending.body);

  const wsInvite = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/members`,
    headers: ownerHeaders,
    payload: { email: inviteeEmail, role: 'viewer', requireApproval: false },
  });
  assert.equal(wsInvite.statusCode, 201, wsInvite.body);
  assert.equal(wsInvite.json().requireApproval, true);
  const wsPending = await app.inject({
    method: 'POST',
    url: `/workspaces/join/${wsInvite.json().token}`,
    headers: inviteeHeaders,
  });
  assert.equal(wsPending.statusCode, 202, wsPending.body);
});

test('collaboration.allowPublicLinks=false blocks public note/org links but keeps email invites working', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = unique('org-links');
  const wsId = unique('ws-links');
  const noteId = `note-links-${crypto.randomUUID().slice(0, 8)}`;
  const noteEmailId = `note-email-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('team');
  const joiner = await register('team');
  const inviteeEmail = uniqueEmail('links-invitee');
  const invitee = await register('team', { email: inviteeEmail });
  await setAccountKey(joiner.id);
  await setAccountKey(invitee.id);

  await seedOrg(orgId, [[owner.id, 'owner']]);
  await seedWorkspace(wsId, owner.id, orgId, [[owner.id, 'owner']]);
  await seedNoteInvitation(noteId, owner.id, wsId);
  await seedNoteInvitation(noteEmailId, owner.id, wsId);

  const headers = await authHeaders(owner.id);
  const joinerHeaders = await authHeaders(joiner.id);
  const orgUrl = `/organizations/${orgId}/policy`;
  const wsUrl = `/workspaces/${wsId}/policy`;

  // Create a public note link and an org invite before the policy exists.
  const oldLink = await app.inject({
    method: 'POST',
    url: `/collaboration/links/${noteId}`,
    headers,
    payload: { role: 'editor', workspaceId: wsId },
  });
  assert.equal(oldLink.statusCode, 201, oldLink.body);
  const oldToken = oldLink.json().token;

  const oldOrgInvite = await app.inject({
    method: 'POST',
    url: `/organizations/${orgId}/invite`,
    headers,
    payload: { role: 'member' },
  });
  assert.equal(oldOrgInvite.statusCode, 201, oldOrgInvite.body);
  const oldOrgToken = oldOrgInvite.json().token;

  // Org false + workspace true: stricter org value wins at runtime.
  await putPolicy(app, orgUrl, headers, { 'collaboration.allowPublicLinks': false }, { revision: 0 });
  await putPolicy(app, wsUrl, headers, { 'collaboration.allowPublicLinks': true }, { revision: 0 });

  // New public note link creation is refused and persists nothing.
  const newLink = await app.inject({
    method: 'POST',
    url: `/collaboration/links/${noteId}`,
    headers,
    payload: { role: 'viewer', workspaceId: wsId },
  });
  assert.equal(newLink.statusCode, 403, newLink.body);
  assert.equal(newLink.json().error, 'policy_forbidden');
  const linkCount = (await query('SELECT COUNT(*)::int AS c FROM note_invite_links WHERE note_id = $1', [noteId])).rows[0].c;
  assert.equal(linkCount, 1, 'only the pre-policy link may exist');

  // Using the pre-policy public link by a non-member is refused.
  const deniedJoin = await app.inject({
    method: 'POST',
    url: `/collaboration/join/${oldToken}`,
    headers: joinerHeaders,
  });
  assert.equal(deniedJoin.statusCode, 403, deniedJoin.body);
  assert.equal(deniedJoin.json().error, 'policy_forbidden');
  const joinerInvites = (await query(
    'SELECT COUNT(*)::int AS c FROM note_invitations WHERE note_id = $1 AND user_id = $2',
    [noteId, joiner.id]
  )).rows[0].c;
  assert.equal(joinerInvites, 0);

  // Email note invites still work while public links are disabled.
  const emailInvite = await app.inject({
    method: 'POST',
    url: `/collaboration/invite/${noteEmailId}`,
    headers,
    payload: { email: inviteeEmail, workspaceId: wsId },
  });
  assert.equal(emailInvite.statusCode, 201, emailInvite.body);
  const invited = (await query(
    'SELECT role FROM note_invitations WHERE note_id = $1 AND user_id = $2',
    [noteEmailId, invitee.id]
  )).rows;
  assert.equal(invited.length, 1);
  assert.equal(invited[0].role, 'editor');

  // Workspace email/username invites are not blocked by allowPublicLinks.
  const wsInvite = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/members`,
    headers,
    payload: { email: uniqueEmail('ws-invitee-unused'), role: 'viewer' },
  });
  // Unknown target is 404, proving the invite route was reached (not policy-blocked).
  assert.equal(wsInvite.statusCode, 404, wsInvite.body);
  assert.notEqual(wsInvite.json().error, 'policy_forbidden');

  const wsInviteEmail = uniqueEmail('ws-invitee');
  const wsTarget = await register('team', { email: wsInviteEmail });
  await setAccountKey(wsTarget.id);
  const wsTargetHeaders = await authHeaders(wsTarget.id);
  const wsInviteOk = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/members`,
    headers,
    payload: { email: wsInviteEmail, role: 'viewer' },
  });
  assert.equal(wsInviteOk.statusCode, 201, wsInviteOk.body);
  const wsJoin = await app.inject({
    method: 'POST',
    url: `/workspaces/join/${wsInviteOk.json().token}`,
    headers: wsTargetHeaders,
  });
  assert.equal(wsJoin.statusCode, 200, wsJoin.body);

  // Public org invite creation and use are blocked by the org policy.
  const blockedCreate = await app.inject({
    method: 'POST',
    url: `/organizations/${orgId}/invite`,
    headers,
    payload: { role: 'member' },
  });
  assert.equal(blockedCreate.statusCode, 403, blockedCreate.body);
  assert.equal(blockedCreate.json().error, 'policy_forbidden');
  const orgJoinHeaders = await authHeaders(joiner.id);
  const blockedJoin = await app.inject({
    method: 'POST',
    url: `/organizations/join/${oldOrgToken}`,
    headers: orgJoinHeaders,
  });
  assert.equal(blockedJoin.statusCode, 403, blockedJoin.body);
  assert.equal(blockedJoin.json().error, 'policy_forbidden');

  // Personal workspace with no policy still allows public links after cleanup.
  await putPolicy(app, orgUrl, headers, { 'collaboration.allowPublicLinks': true }, { revision: 1 });
  const linkAgain = await app.inject({
    method: 'POST',
    url: `/collaboration/links/${noteId}`,
    headers,
    payload: { role: 'viewer', workspaceId: wsId },
  });
  assert.equal(linkAgain.statusCode, 201, linkAgain.body);
  const joined = await app.inject({
    method: 'POST',
    url: `/collaboration/join/${linkAgain.json().token}`,
    headers: joinerHeaders,
  });
  assert.equal(joined.statusCode, 201, joined.body);
});

test('collaboration.requireInviteApproval=true forces approval on workspace, note and org invites', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = unique('org-approval');
  const wsId = unique('ws-approval');
  const noteId = `note-approval-${crypto.randomUUID().slice(0, 8)}`;
  const oldNoteId = `note-oldapproval-${crypto.randomUUID().slice(0, 8)}`;
  const owner = await register('team');
  const joiner = await register('team');
  const joiner2 = await register('team');
  const joiner3 = await register('team');
  const emailInviteeEmail = uniqueEmail('approval-email');
  const emailInvitee = await register('team', { email: emailInviteeEmail });
  await setAccountKey(joiner.id);
  await setAccountKey(joiner2.id);
  await setAccountKey(joiner3.id);
  await setAccountKey(emailInvitee.id);

  await seedOrg(orgId, [[owner.id, 'owner']]);
  await seedWorkspace(wsId, owner.id, orgId, [[owner.id, 'owner']]);
  await seedNoteInvitation(noteId, owner.id, wsId);
  await seedNoteInvitation(oldNoteId, owner.id, wsId);

  const ownerHeaders = await authHeaders(owner.id);
  const orgUrl = `/organizations/${orgId}/policy`;

  // Create an old note link without approval before the policy exists.
  const oldLink = await app.inject({
    method: 'POST',
    url: `/collaboration/links/${oldNoteId}`,
    headers: ownerHeaders,
    payload: { role: 'viewer', workspaceId: wsId, requireApproval: false },
  });
  assert.equal(oldLink.statusCode, 201, oldLink.body);
  assert.equal(oldLink.json().requireApproval, false);

  await putPolicy(app, orgUrl, ownerHeaders, { 'collaboration.requireInviteApproval': true }, { revision: 0 });

  // Note link creation now forces requireApproval even when caller omits it.
  const newLink = await app.inject({
    method: 'POST',
    url: `/collaboration/links/${noteId}`,
    headers: ownerHeaders,
    payload: { role: 'editor', workspaceId: wsId },
  });
  assert.equal(newLink.statusCode, 201, newLink.body);
  assert.equal(newLink.json().requireApproval, true);
  const storedLink = (await query(
    'SELECT require_approval FROM note_invite_links WHERE id = $1',
    [newLink.json().id]
  )).rows[0];
  assert.equal(storedLink.require_approval, 1);

  // Joining the forced-approval link queues a pending request, grants nothing.
  const joinerHeaders = await authHeaders(joiner.id);
  const pendingLink = await app.inject({
    method: 'POST',
    url: `/collaboration/join/${newLink.json().token}`,
    headers: joinerHeaders,
  });
  assert.equal(pendingLink.statusCode, 202, pendingLink.body);
  assert.equal(pendingLink.json().pending, true);
  const pendingCount = (await query(
    'SELECT COUNT(*)::int AS c FROM note_invitations WHERE note_id = $1 AND user_id = $2',
    [noteId, joiner.id]
  )).rows[0].c;
  assert.equal(pendingCount, 0);

  // A pre-policy link without the column flag still requires approval at use.
  const joiner2Headers = await authHeaders(joiner2.id);
  const pendingOld = await app.inject({
    method: 'POST',
    url: `/collaboration/join/${oldLink.json().token}`,
    headers: joiner2Headers,
  });
  assert.equal(pendingOld.statusCode, 202, pendingOld.body);

  // Workspace invite creation forces approval and join queues until approved.
  const wsEmail = uniqueEmail('approval-ws');
  const wsJoiner = await register('team', { email: wsEmail });
  await setAccountKey(wsJoiner.id);
  const wsJoinerHeaders = await authHeaders(wsJoiner.id);
  const wsInvite = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/members`,
    headers: ownerHeaders,
    payload: { email: wsEmail, role: 'editor', requireApproval: false },
  });
  assert.equal(wsInvite.statusCode, 201, wsInvite.body);
  assert.equal(wsInvite.json().requireApproval, true);
  const storedInvite = (await query(
    'SELECT require_approval FROM workspace_invites WHERE token_hash = $1',
    [crypto.createHmac('sha256', process.env.SESSION_HMAC_KEY).update(wsInvite.json().token).digest('hex')]
  )).rows[0];
  assert.equal(storedInvite.require_approval, 1);
  const wsPending = await app.inject({
    method: 'POST',
    url: `/workspaces/join/${wsInvite.json().token}`,
    headers: wsJoinerHeaders,
  });
  assert.equal(wsPending.statusCode, 202, wsPending.body);
  assert.equal(wsPending.json().pending, true);
  const wsMemberCount = (await query(
    'SELECT COUNT(*)::int AS c FROM workspace_members WHERE workspace_id = $1 AND account_id = $2',
    [wsId, wsJoiner.id]
  )).rows[0].c;
  assert.equal(wsMemberCount, 0);

  // Org invite creation forces approval, join queues, approval lets join through.
  const orgInvite = await app.inject({
    method: 'POST',
    url: `/organizations/${orgId}/invite`,
    headers: ownerHeaders,
    payload: { role: 'member', requireApproval: false },
  });
  assert.equal(orgInvite.statusCode, 201, orgInvite.body);
  assert.equal(orgInvite.json().requireApproval, true);
  const joiner3Headers = await authHeaders(joiner3.id);
  const orgPending = await app.inject({
    method: 'POST',
    url: `/organizations/join/${orgInvite.json().token}`,
    headers: joiner3Headers,
  });
  assert.equal(orgPending.statusCode, 202, orgPending.body);
  assert.equal(orgPending.json().pending, true);
  const orgMemberCount = (await query(
    'SELECT COUNT(*)::int AS c FROM org_members WHERE org_id = $1 AND account_id = $2',
    [orgId, joiner3.id]
  )).rows[0].c;
  assert.equal(orgMemberCount, 0);
  const approveOrg = await app.inject({
    method: 'POST',
    url: `/organizations/${orgId}/invite/${orgInvite.json().token}/approve`,
    headers: ownerHeaders,
  });
  assert.equal(approveOrg.statusCode, 200, approveOrg.body);
  const orgJoined = await app.inject({
    method: 'POST',
    url: `/organizations/join/${orgInvite.json().token}`,
    headers: joiner3Headers,
  });
  assert.equal(orgJoined.statusCode, 201, orgJoined.body);

  // Direct email note invites still create the invitation immediately.
  const emailRes = await app.inject({
    method: 'POST',
    url: `/collaboration/invite/${noteId}`,
    headers: ownerHeaders,
    payload: { email: emailInviteeEmail, workspaceId: wsId },
  });
  assert.equal(emailRes.statusCode, 201, emailRes.body);
  const directInvite = (await query(
    'SELECT COUNT(*)::int AS c FROM note_invitations WHERE note_id = $1 AND user_id = $2',
    [noteId, emailInvitee.id]
  )).rows[0].c;
  assert.equal(directInvite, 1);
});

test('security.requireSso denies non-SSO org access while preserving owner config/bootstrap path', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = unique('org-sso');
  const wsId = unique('ws-sso');
  const owner = await register('team');
  await seedOrg(orgId, [[owner.id, 'owner']]);
  await seedWorkspace(wsId, owner.id, orgId, [[owner.id, 'owner']]);
  const headers = await authHeaders(owner.id);

  await putPolicy(app, `/organizations/${orgId}/policy`, headers, {
    'security.requireSso': true,
  }, { locked: ['security.requireSso'], revision: 0 });

  const effective = await app.inject({
    method: 'GET',
    url: `/organizations/${orgId}/effective-policy`,
    headers,
  });
  assert.equal(effective.statusCode, 200, effective.body);
  assert.deepEqual(effective.json().policy['security.requireSso'], {
    value: true,
    locked: true,
    source: 'org',
  });

  // Existing non-SSO (legacy/default) sessions are denied protected org data.
  const listing = await app.inject({ method: 'GET', url: `/organizations/${orgId}/workspaces`, headers });
  assert.equal(listing.statusCode, 403, listing.body);
  assert.equal(listing.json().error, 'sso_required');

  // Policy and SSO admin endpoints remain the owner bootstrap path so an owner
  // can configure SSO or disable requireSso instead of being locked out.
  const policy = await app.inject({ method: 'GET', url: `/organizations/${orgId}/policy`, headers });
  assert.equal(policy.statusCode, 200, policy.body);
  const ssoConfig = await app.inject({
    method: 'POST',
    url: `/workspaces/${wsId}/sso`,
    headers,
    payload: {
      protocol: 'saml',
      slug: unique('saml-bootstrap'),
      idpSsoUrl: 'https://idp.example.com/sso',
      idpCert: '-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----',
    },
  });
  assert.equal(ssoConfig.statusCode, 201, ssoConfig.body);
  // Narrow org admin bootstrap paths stay usable for a non-SSO owner/admin.
  const accessMatrix = await app.inject({
    method: 'GET',
    url: `/organizations/${orgId}/workspace-access`,
    headers,
  });
  assert.equal(accessMatrix.statusCode, 200, accessMatrix.body);
  const invites = await app.inject({
    method: 'GET',
    url: `/organizations/${orgId}/invite`,
    headers,
  });
  assert.equal(invites.statusCode, 200, invites.body);
  const createInvite = await app.inject({
    method: 'POST',
    url: `/organizations/${orgId}/invite`,
    headers,
    payload: { role: 'member' },
  });
  assert.equal(createInvite.statusCode, 201, createInvite.body);
  await putPolicy(app, `/organizations/${orgId}/policy`, headers, {
    'security.requireSso': false,
  }, { locked: [], revision: 1 });
  const listingAgain = await app.inject({ method: 'GET', url: `/organizations/${orgId}/workspaces`, headers });
  assert.equal(listingAgain.statusCode, 200, listingAgain.body);
});

async function registerWithPassword(app, prefix) {
  const email = uniqueEmail(prefix);
  const password = 'supersecret123';
  const res = await app.inject({
    method: 'POST',
    url: '/auth/register',
    headers: {
      'content-type': 'application/json',
      'x-device-id': `dev-${prefix}-${crypto.randomUUID().slice(0, 8)}`,
    },
    payload: { email, password, kemPublicKey: VALID_KEM_PUBKEY },
  });
  assert.equal(res.statusCode, 201, res.body);
  const body = res.json();
  return {
    id: body.user.id,
    email,
    password,
    token: body.token,
    refreshToken: body.refreshToken,
    headers: { authorization: `Bearer ${body.token}`, 'content-type': 'application/json' },
  };
}

test('schema migration defaults existing sessions and refresh tokens to legacy auth provenance', async () => {
  await ensureSchema();
  await ensureSchema(); // idempotent
  const { rows: cols } = await query(
    `SELECT table_name, column_name, column_default, is_nullable
       FROM information_schema.columns
      WHERE table_name IN ('sessions', 'refresh_tokens')
        AND column_name IN ('auth_method', 'workspace_id')
      ORDER BY table_name, column_name`
  );
  const byKey = new Map(cols.map((c) => [`${c.table_name}.${c.column_name}`, c]));
  assert.match(byKey.get('sessions.auth_method').column_default, /legacy/);
  assert.match(byKey.get('refresh_tokens.auth_method').column_default, /legacy/);
  assert.ok(byKey.has('refresh_tokens.workspace_id'));
  assert.equal(byKey.get('sessions.auth_method').is_nullable, 'NO');

  const accountId = await makeAccount('legacy-provenance');
  const rawSession = crypto.randomBytes(32).toString('base64url');
  const now = NOW();
  const expires = new Date(Date.now() + 3600_000).toISOString();
  await query(
    `INSERT INTO sessions (id_hash, account_id, expires_at, last_seen_at, revoked, created_at)
     VALUES ($1, $2, $3, $4, 0, $5)`,
    [hashSessionId(rawSession), accountId, expires, now, now]
  );
  const legacySession = await validateSession(rawSession);
  assert.equal(legacySession.userId, accountId);
  assert.equal(legacySession.authMethod, 'legacy');
  assert.equal(legacySession.workspaceId, null);

  const rawRefresh = crypto.randomBytes(32).toString('base64url');
  await query(
    `INSERT INTO refresh_tokens (id_hash, account_id, expires_at, created_at)
     VALUES ($1, $2, $3, $4)`,
    [hashSessionId(rawRefresh), accountId, expires, now]
  );
  const { rows: refreshRows } = await query(
    'SELECT auth_method, workspace_id FROM refresh_tokens WHERE id_hash = $1',
    [hashSessionId(rawRefresh)]
  );
  assert.equal(refreshRows[0].auth_method, 'legacy');
  assert.equal(refreshRows[0].workspace_id, null);

  // Explicit provenance is persisted on new sessions and survives validation.
  const wsId = unique('ws-provenance');
  await seedWorkspace(wsId, accountId, null, [[accountId, 'owner']]);
  const rawSso = await createSession(accountId, { headers: {} }, wsId, { authMethod: 'sso' });
  const ssoValidated = await validateSession(rawSso);
  assert.equal(ssoValidated.authMethod, 'sso');
  assert.equal(ssoValidated.workspaceId, wsId);
});

test('org security.requireSso blocks password login, non-SSO refresh and legacy sessions; SSO sessions refresh with provenance', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await registerWithPassword(app, 'sso-password');
  const { rows: createdSessionRows } = await query(
    'SELECT auth_method FROM sessions WHERE account_id = $1',
    [owner.id]
  );
  assert.deepEqual(createdSessionRows.map((r) => r.auth_method), ['password']);
  const { rows: createdRefreshRows } = await query(
    'SELECT auth_method, workspace_id FROM refresh_tokens WHERE account_id = $1',
    [owner.id]
  );
  assert.equal(createdRefreshRows[0].auth_method, 'password');

  const orgId = unique('org-sso-enforce');
  const wsId = unique('ws-sso-enforce');
  await seedOrg(orgId, [[owner.id, 'owner']]);
  await seedWorkspace(wsId, owner.id, orgId, [[owner.id, 'owner']]);
  await putPolicy(app, `/organizations/${orgId}/policy`, owner.headers, {
    'security.requireSso': true,
  }, { locked: ['security.requireSso'], revision: 0 });

  // Password login denied with stable 403 and no session minted.
  const sessionsBefore = (await query('SELECT COUNT(*)::int AS c FROM sessions WHERE account_id = $1', [owner.id])).rows[0].c;
  const login = await app.inject({
    method: 'POST',
    url: '/auth/token',
    headers: { 'content-type': 'application/json' },
    payload: { email: owner.email, password: owner.password },
  });
  assert.equal(login.statusCode, 403, login.body);
  assert.equal(login.json().error, 'sso_required');
  const sessionsAfter = (await query('SELECT COUNT(*)::int AS c FROM sessions WHERE account_id = $1', [owner.id])).rows[0].c;
  assert.equal(sessionsAfter, sessionsBefore);

  // Existing password session cannot read protected org/workspace APIs.
  const orgAccess = await app.inject({ method: 'GET', url: `/organizations/${orgId}/workspaces`, headers: owner.headers });
  assert.equal(orgAccess.statusCode, 403, orgAccess.body);
  assert.equal(orgAccess.json().error, 'sso_required');
  const workspaceAccess = await app.inject({ method: 'GET', url: '/workspaces', headers: owner.headers });
  assert.equal(workspaceAccess.statusCode, 403, workspaceAccess.body);
  assert.equal(workspaceAccess.json().error, 'sso_required');

  // Non-SSO refresh is denied 403 and leaves the token unconsumed/unissued.
  const refreshDenied = await app.inject({
    method: 'POST',
    url: '/auth/refresh',
    headers: { 'content-type': 'application/json' },
    payload: { refreshToken: owner.refreshToken },
  });
  assert.equal(refreshDenied.statusCode, 403, refreshDenied.body);
  assert.equal(refreshDenied.json().error, 'sso_required');
  assert.equal(refreshDenied.json().token, undefined);

  // SSO session is allowed and preserves its method/workspace on refresh.
  const ssoToken = await createSession(owner.id, { headers: {} }, wsId, { authMethod: 'sso' });
  const ssoHeaders = { authorization: `Bearer ${ssoToken}`, 'content-type': 'application/json' };
  const ssoOrgAccess = await app.inject({ method: 'GET', url: `/organizations/${orgId}/workspaces`, headers: ssoHeaders });
  assert.equal(ssoOrgAccess.statusCode, 200, ssoOrgAccess.body);
  const ssoValidated = await validateSession(ssoToken);
  assert.equal(ssoValidated.authMethod, 'sso');
  assert.equal(ssoValidated.workspaceId, wsId);

  const ssoRefreshToken = await createRefreshToken(owner.id, ssoToken, { headers: {} }, null, {
    authMethod: 'sso',
    workspaceId: wsId,
  });
  const refreshed = await app.inject({
    method: 'POST',
    url: '/auth/refresh',
    headers: { 'content-type': 'application/json' },
    payload: { refreshToken: ssoRefreshToken },
  });
  assert.equal(refreshed.statusCode, 200, refreshed.body);
  const refreshedBody = refreshed.json();
  const refreshedSession = await validateSession(refreshedBody.token);
  assert.equal(refreshedSession.userId, owner.id);
  assert.equal(refreshedSession.authMethod, 'sso');
  assert.equal(refreshedSession.workspaceId, wsId);
  const { rows: rotatedRows } = await query(
    'SELECT auth_method, workspace_id FROM refresh_tokens WHERE id_hash = $1',
    [hashSessionId(refreshedBody.refreshToken)]
  );
  assert.equal(rotatedRows[0].auth_method, 'sso');
  assert.equal(rotatedRows[0].workspace_id, wsId);
  const refreshedAccess = await app.inject({
    method: 'GET',
    url: `/organizations/${orgId}/workspaces`,
    headers: { authorization: `Bearer ${refreshedBody.token}` },
  });
  assert.equal(refreshedAccess.statusCode, 200, refreshedAccess.body);
});

test('workspace security.requireSso blocks non-SSO session/login/refresh while unrelated accounts and workspaces stay unaffected', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await registerWithPassword(app, 'ws-sso-owner');
  const wsProtected = unique('ws-sso-protected');
  await seedWorkspace(wsProtected, owner.id, null, [[owner.id, 'owner']]);
  await putPolicy(app, `/workspaces/${wsProtected}/policy`, owner.headers, {
    'security.requireSso': true,
  }, { locked: ['security.requireSso'], revision: 0 });

  const effective = await app.inject({
    method: 'GET',
    url: `/workspaces/${wsProtected}/effective-policy`,
    headers: owner.headers,
  });
  assert.equal(effective.statusCode, 200, effective.body);
  assert.deepEqual(effective.json().policy['security.requireSso'], {
    value: true,
    locked: true,
    source: 'workspace',
  });

  const wsAccess = await app.inject({ method: 'GET', url: `/workspaces/${wsProtected}/members`, headers: owner.headers });
  assert.equal(wsAccess.statusCode, 403, wsAccess.body);
  assert.equal(wsAccess.json().error, 'sso_required');
  const login = await app.inject({
    method: 'POST',
    url: '/auth/token',
    headers: { 'content-type': 'application/json' },
    payload: { email: owner.email, password: owner.password },
  });
  assert.equal(login.statusCode, 403, login.body);
  assert.equal(login.json().error, 'sso_required');
  const refresh = await app.inject({
    method: 'POST',
    url: '/auth/refresh',
    headers: { 'content-type': 'application/json' },
    payload: { refreshToken: owner.refreshToken },
  });
  assert.equal(refresh.statusCode, 403, refresh.body);
  assert.equal(refresh.json().error, 'sso_required');

  // SSO sessions are allowed into the protected workspace.
  const ssoToken = await createSession(owner.id, { headers: {} }, wsProtected, { authMethod: 'sso' });
  const ssoAccess = await app.inject({
    method: 'GET',
    url: `/workspaces/${wsProtected}/members`,
    headers: { authorization: `Bearer ${ssoToken}` },
  });
  assert.equal(ssoAccess.statusCode, 200, ssoAccess.body);

  // A separate account/workspace with no requireSso policy is unchanged.
  const other = await registerWithPassword(app, 'ws-sso-other');
  const wsOther = unique('ws-plain');
  await seedWorkspace(wsOther, other.id, null, [[other.id, 'owner']]);
  const otherAccess = await app.inject({ method: 'GET', url: `/workspaces/${wsOther}/members`, headers: other.headers });
  assert.equal(otherAccess.statusCode, 200, otherAccess.body);
  const otherLogin = await app.inject({
    method: 'POST',
    url: '/auth/token',
    headers: { 'content-type': 'application/json' },
    payload: { email: other.email, password: other.password },
  });
  assert.equal(otherLogin.statusCode, 200, otherLogin.body);
  const otherRefresh = await app.inject({
    method: 'POST',
    url: '/auth/refresh',
    headers: { 'content-type': 'application/json' },
    payload: { refreshToken: other.refreshToken },
  });
  assert.equal(otherRefresh.statusCode, 200, otherRefresh.body);
});

test('requireSso effective merge respects org lock precedence and stricter-wins', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const owner = await registerWithPassword(app, 'merge-sso');
  const orgId = unique('org-merge-sso');
  const wsId = unique('ws-merge-sso');
  await seedOrg(orgId, [[owner.id, 'owner']]);
  await seedWorkspace(wsId, owner.id, orgId, [[owner.id, 'owner']]);

  // Org lock false wins even when the workspace locks true: not enforced.
  await putPolicy(app, `/organizations/${orgId}/policy`, owner.headers, {
    'security.requireSso': false,
  }, { locked: ['security.requireSso'], revision: 0 });
  await putPolicy(app, `/workspaces/${wsId}/policy`, owner.headers, {
    'security.requireSso': true,
  }, { locked: ['security.requireSso'], revision: 0 });
  const effectiveFalse = await app.inject({
    method: 'GET',
    url: `/workspaces/${wsId}/effective-policy`,
    headers: owner.headers,
  });
  assert.equal(effectiveFalse.statusCode, 200, effectiveFalse.body);
  assert.deepEqual(effectiveFalse.json().policy['security.requireSso'], {
    value: false,
    locked: true,
    source: 'org',
  });
  const accessAllowed = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/members`, headers: owner.headers });
  assert.equal(accessAllowed.statusCode, 200, accessAllowed.body);
  const loginAllowed = await app.inject({
    method: 'POST',
    url: '/auth/token',
    headers: { 'content-type': 'application/json' },
    payload: { email: owner.email, password: owner.password },
  });
  assert.equal(loginAllowed.statusCode, 200, loginAllowed.body);

  // Org true unlocked + workspace false locked: stricter org true wins.
  await putPolicy(app, `/organizations/${orgId}/policy`, owner.headers, {
    'security.requireSso': true,
  }, { locked: [], revision: 1 });
  await putPolicy(app, `/workspaces/${wsId}/policy`, owner.headers, {
    'security.requireSso': false,
  }, { locked: ['security.requireSso'], revision: 1 });
  const effectiveTrue = await app.inject({
    method: 'GET',
    url: `/workspaces/${wsId}/effective-policy`,
    headers: owner.headers,
  });
  assert.equal(effectiveTrue.statusCode, 200, effectiveTrue.body);
  assert.deepEqual(effectiveTrue.json().policy['security.requireSso'], {
    value: true,
    locked: false,
    source: 'org',
  });
  const accessDenied = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/members`, headers: owner.headers });
  assert.equal(accessDenied.statusCode, 403, accessDenied.body);
  assert.equal(accessDenied.json().error, 'sso_required');
  const loginDenied = await app.inject({
    method: 'POST',
    url: '/auth/token',
    headers: { 'content-type': 'application/json' },
    payload: { email: owner.email, password: owner.password },
  });
  assert.equal(loginDenied.statusCode, 403, loginDenied.body);
  assert.equal(loginDenied.json().error, 'sso_required');
});

test('collaboration.membersCanInvite gates editor invites; owners/admins always allowed and viewers never', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = unique('org-invite-policy');
  const wsId = unique('ws-invite-policy');
  const owner = await register('team');
  const admin = await register('team');
  const editor = await register('team');
  const viewer = await register('team');
  await seedOrg(orgId, [[owner.id, 'owner']]);
  await seedWorkspace(wsId, owner.id, orgId, [
    [owner.id, 'owner'],
    [admin.id, 'admin'],
    [editor.id, 'editor'],
    [viewer.id, 'viewer'],
  ]);

  const ownerHeaders = await authHeaders(owner.id);
  const adminHeaders = await authHeaders(admin.id);
  const editorHeaders = await authHeaders(editor.id);
  const viewerHeaders = await authHeaders(viewer.id);
  const orgUrl = `/organizations/${orgId}/policy`;
  const wsUrl = `/workspaces/${wsId}/policy`;

  async function newInvitee(prefix) {
    const email = uniqueEmail(prefix);
    const acc = await register('team', { email });
    await setAccountKey(acc.id);
    return { email, id: acc.id, headers: await authHeaders(acc.id) };
  }

  async function invite(headers, email, role = 'editor') {
    return app.inject({
      method: 'POST',
      url: `/workspaces/${wsId}/members`,
      headers,
      payload: { email, role },
    });
  }

  async function effectiveForWorkspace() {
    const res = await app.inject({ method: 'GET', url: `/workspaces/${wsId}/effective-policy`, headers: ownerHeaders });
    assert.equal(res.statusCode, 200, res.body);
    return res.json().policy['collaboration.membersCanInvite'];
  }

  const target = await newInvitee('mci-target');

  // Default (no policy rows): membersCanInvite is false; owners/admins keep
  // their invite permission, editors are denied by policy, viewers always denied.
  assert.deepEqual(await effectiveForWorkspace(), { value: false, locked: false, source: 'default' });
  const ownerInvite = await invite(ownerHeaders, target.email, 'editor');
  assert.equal(ownerInvite.statusCode, 201, ownerInvite.body);
  const adminInvite = await invite(adminHeaders, target.email, 'admin');
  assert.equal(adminInvite.statusCode, 201, adminInvite.body);
  const editorDeniedDefault = await invite(editorHeaders, target.email, 'editor');
  assert.equal(editorDeniedDefault.statusCode, 403, editorDeniedDefault.body);
  assert.equal(editorDeniedDefault.json().error, 'policy_forbidden');
  const viewerDeniedDefault = await invite(viewerHeaders, target.email, 'viewer');
  assert.equal(viewerDeniedDefault.statusCode, 403, viewerDeniedDefault.body);
  assert.equal(viewerDeniedDefault.json().error, 'forbidden');

  // Workspace-managed true: editors may invite editor/viewer targets and the
  // minted token still joins through the unchanged /workspaces/join flow.
  await putPolicy(app, wsUrl, ownerHeaders, { 'collaboration.membersCanInvite': true }, { revision: 0 });
  assert.deepEqual(await effectiveForWorkspace(), { value: true, locked: false, source: 'workspace' });
  const editorInvitee = await newInvitee('mci-editor-invited');
  const editorAllowed = await invite(editorHeaders, editorInvitee.email, 'editor');
  assert.equal(editorAllowed.statusCode, 201, editorAllowed.body);
  assert.equal(editorAllowed.json().role, 'editor');
  const viewerInvitee = await newInvitee('mci-viewer-invited');
  const editorViewerInvite = await invite(editorHeaders, viewerInvitee.email, 'viewer');
  assert.equal(editorViewerInvite.statusCode, 201, editorViewerInvite.body);
  assert.equal(editorViewerInvite.json().role, 'viewer');
  const join = await app.inject({
    method: 'POST',
    url: `/workspaces/join/${editorAllowed.json().token}`,
    headers: editorInvitee.headers,
  });
  assert.equal(join.statusCode, 200, join.body);
  assert.equal(join.json().role, 'editor');

  // Editors still cannot invite an admin, and viewers still cannot invite at all.
  const escalation = await invite(editorHeaders, target.email, 'admin');
  assert.equal(escalation.statusCode, 403, escalation.body);
  assert.equal(escalation.json().error, 'forbidden');
  const viewerDeniedEnabled = await invite(viewerHeaders, target.email, 'viewer');
  assert.equal(viewerDeniedEnabled.statusCode, 403, viewerDeniedEnabled.body);
  assert.equal(viewerDeniedEnabled.json().error, 'forbidden');

  // Org enabled_for_everyone = locked true: editors allowed even when the
  // workspace says false, and effective reports org lock.
  await putPolicy(app, orgUrl, ownerHeaders, { 'collaboration.membersCanInvite': true }, {
    locked: ['collaboration.membersCanInvite'],
    revision: 0,
  });
  await putPolicy(app, wsUrl, ownerHeaders, { 'collaboration.membersCanInvite': false }, { revision: 1 });
  assert.deepEqual(await effectiveForWorkspace(), { value: true, locked: true, source: 'org' });
  const orgLockedTrueInvite = await invite(editorHeaders, (await newInvitee('mci-org-locked-true')).email, 'editor');
  assert.equal(orgLockedTrueInvite.statusCode, 201, orgLockedTrueInvite.body);

  // Org disabled_for_everyone = locked false: editors denied even when the
  // workspace says true.
  await putPolicy(app, orgUrl, ownerHeaders, { 'collaboration.membersCanInvite': false }, {
    locked: ['collaboration.membersCanInvite'],
    revision: 1,
  });
  await putPolicy(app, wsUrl, ownerHeaders, { 'collaboration.membersCanInvite': true }, { revision: 2 });
  assert.deepEqual(await effectiveForWorkspace(), { value: false, locked: true, source: 'org' });
  const orgLockedFalseInvite = await invite(editorHeaders, (await newInvitee('mci-org-locked-false')).email, 'editor');
  assert.equal(orgLockedFalseInvite.statusCode, 403, orgLockedFalseInvite.body);
  assert.equal(orgLockedFalseInvite.json().error, 'policy_forbidden');

  // Workspace_managed = org has no override: workspace true is effective.
  await putPolicy(app, orgUrl, ownerHeaders, {}, { locked: [], revision: 2 });
  assert.deepEqual(await effectiveForWorkspace(), { value: true, locked: false, source: 'workspace' });
  const managedInvite = await invite(editorHeaders, (await newInvitee('mci-managed')).email, 'editor');
  assert.equal(managedInvite.statusCode, 201, managedInvite.body);

  // Org unlocked false + workspace true: stricter false wins at runtime.
  await putPolicy(app, orgUrl, ownerHeaders, { 'collaboration.membersCanInvite': false }, { locked: [], revision: 3 });
  assert.deepEqual(await effectiveForWorkspace(), { value: false, locked: false, source: 'org' });
  const stricterInvite = await invite(editorHeaders, (await newInvitee('mci-stricter')).email, 'editor');
  assert.equal(stricterInvite.statusCode, 403, stricterInvite.body);
  assert.equal(stricterInvite.json().error, 'policy_forbidden');
});

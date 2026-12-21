'use strict';

process.env.NODE_ENV = 'test';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { register, authHeaders } = require('./helpers/factory');
const { buildApp } = require('../src/server');

const NOW = () => new Date().toISOString();
const uid = (p) => `${p}-${crypto.randomUUID().slice(0, 8)}`;
const CORE_USER = 'urn:ietf:params:scim:schemas:core:2.0:User';
const EXT_USER = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User';
const CORE_GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group';
const LIST_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';

test.before(async () => { await setupTestDb(); await cleanTestDb(); });
test.after(async () => { await cleanTestDb(); await close(); });

async function seedOrg(orgId, members, plan = 'enterprise') {
  await query(
    'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1,$2,$3,$4)',
    [orgId, 'org-cipher', `slug-${orgId}`, NOW()]
  );
  for (const [accountId, role] of members) {
    await query(
      'INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
      [orgId, accountId, role, NOW()]
    );
  }
  await query(
    `INSERT INTO org_subscriptions (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
     VALUES ($1,$2,$3,'active',50,0,0,$4)`,
    [crypto.randomUUID(), orgId, plan, NOW()]
  );
}

async function seedWorkspace(wsId, ownerId, orgId, isDefault = false) {
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, is_default, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    [wsId, `cipher-${wsId}`, ownerId, orgId, isDefault, NOW()]
  );
  await query(
    "INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,'owner',$3)",
    [wsId, ownerId, NOW()]
  );
}

async function inject(app, headers, method, url, payload) {
  const opts = { method, url, headers };
  if (payload !== undefined) opts.payload = payload;
  return app.inject(opts);
}

function scimHeaders(token) {
  return { authorization: `Bearer ${token}`, 'content-type': 'application/scim+json' };
}

async function createToken(app, ownerH, orgId, name = 'okta') {
  const res = await inject(app, ownerH, 'POST', `/organizations/${orgId}/scim/tokens`, { name });
  assert.equal(res.statusCode, 201, res.body);
  return res.json();
}

async function waitForAudit(action, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const { rows } = await query('SELECT COUNT(*)::int AS c FROM audit_logs WHERE action = $1', [action]);
    if (rows[0].c > 0) return true;
    await new Promise((r) => setTimeout(r, 25));
  }
  return false;
}

test('SCIM token endpoints require Enterprise and owner/admin, hash at rest, and scope bearer tokens to the org', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-scim-token');
  const otherOrg = uid('org-scim-other');
  const teamOrg = uid('org-scim-team');
  const owner = await register('enterprise');
  const admin = await register('enterprise');
  const member = await register('enterprise');
  const otherOwner = await register('enterprise');
  const teamOwner = await register('team');
  await seedOrg(orgId, [[owner.id, 'owner'], [admin.id, 'admin'], [member.id, 'member']]);
  await seedOrg(otherOrg, [[otherOwner.id, 'owner']]);
  await seedOrg(teamOrg, [[teamOwner.id, 'owner']], 'team');

  const ownerH = await authHeaders(owner.id);
  const adminH = await authHeaders(admin.id);
  const memberH = await authHeaders(member.id);
  const otherOwnerH = await authHeaders(otherOwner.id);
  const teamOwnerH = await authHeaders(teamOwner.id);

  assert.equal((await inject(app, memberH, 'GET', `/organizations/${orgId}/scim/tokens`)).statusCode, 403);
  assert.equal((await inject(app, memberH, 'POST', `/organizations/${orgId}/scim/tokens`, { name: 'x' })).statusCode, 403);
  const teamCreate = await inject(app, teamOwnerH, 'POST', `/organizations/${teamOrg}/scim/tokens`, { name: 'x' });
  assert.equal(teamCreate.statusCode, 403, teamCreate.body);
  assert.equal(teamCreate.json().error, 'enterprise_plan_required');
  assert.equal((await inject(app, teamOwnerH, 'GET', `/organizations/${teamOrg}/scim/tokens`)).statusCode, 403);

  const badName = await inject(app, ownerH, 'POST', `/organizations/${orgId}/scim/tokens`, { name: ' ' });
  assert.equal(badName.statusCode, 400);

  const created = await createToken(app, ownerH, orgId, 'Okta Main');
  assert.ok(created.token && created.token.startsWith('scim_'));
  const stored = (await query('SELECT id, name, token_hash, last_used_at FROM scim_tokens WHERE id=$1', [created.id])).rows[0];
  assert.equal(stored.name, 'Okta Main');
  assert.notEqual(stored.token_hash, created.token);
  assert.equal(stored.token_hash, crypto.createHash('sha256').update(created.token).digest('hex'));

  const listed = await inject(app, adminH, 'GET', `/organizations/${orgId}/scim/tokens`);
  assert.equal(listed.statusCode, 200, listed.body);
  assert.equal(listed.json().tokens.length, 1);
  const tokenView = listed.json().tokens[0];
  assert.equal(tokenView.id, created.id);
  assert.equal(tokenView.name, 'Okta Main');
  assert.ok(tokenView.createdAt);
  assert.equal(tokenView.lastUsedAt, null);
  assert.ok(!listed.body.includes(created.token));
  assert.ok(!listed.body.includes(stored.token_hash));
  assert.ok(!('tokenHash' in tokenView));

  const otherCreated = await createToken(app, otherOwnerH, otherOrg, 'Other');

  const baseOrg = `/scim/v2/${orgId}`;
  // Missing / wrong / cross-org tokens and normal session tokens are rejected.
  assert.equal((await inject(app, {}, 'GET', `${baseOrg}/Users`)).statusCode, 401);
  assert.equal((await inject(app, scimHeaders('scim_wrong'), 'GET', `${baseOrg}/Users`)).statusCode, 401);
  assert.equal((await inject(app, scimHeaders(otherCreated.token), 'GET', `${baseOrg}/Users`)).statusCode, 401);
  assert.equal((await inject(app, scimHeaders(created.token), 'GET', `${baseOrg}/Users`)).statusCode, 200);
  assert.equal((await inject(app, ownerH, 'GET', `${baseOrg}/Users`)).statusCode, 401);
  // A SCIM token is not a session token for regular APIs.
  const normalWithScim = await inject(app, { authorization: `Bearer ${created.token}` }, 'GET', '/organizations');
  assert.equal(normalWithScim.statusCode, 401);

  const afterUse = (await query('SELECT last_used_at FROM scim_tokens WHERE id=$1', [created.id])).rows[0];
  assert.ok(afterUse.last_used_at);

  // Token from one org cannot be deleted through another org's admin route.
  const crossDelete = await inject(app, otherOwnerH, 'DELETE', `/organizations/${otherOrg}/scim/tokens/${created.id}`);
  assert.equal(crossDelete.statusCode, 404);
  const deleted = await inject(app, adminH, 'DELETE', `/organizations/${orgId}/scim/tokens/${created.id}`);
  assert.equal(deleted.statusCode, 200, deleted.body);
  assert.deepEqual(deleted.json(), { deleted: true });
  assert.equal((await inject(app, scimHeaders(created.token), 'GET', `${baseOrg}/Users`)).statusCode, 401);
  assert.equal((await inject(app, adminH, 'DELETE', `/organizations/${orgId}/scim/tokens/${created.id}`)).statusCode, 404);

  // Seeded token on a non-Enterprise org is refused with a SCIM error.
  const teamRaw = `scim_${crypto.randomBytes(16).toString('hex')}`;
  await query(
    'INSERT INTO scim_tokens (id, org_id, name, token_hash, created_at) VALUES ($1,$2,$3,$4,$5)',
    [uid('tok'), teamOrg, 'seeded', crypto.createHash('sha256').update(teamRaw).digest('hex'), NOW()]
  );
  const teamScim = await inject(app, scimHeaders(teamRaw), 'GET', `/scim/v2/${teamOrg}/Users`);
  assert.equal(teamScim.statusCode, 403, teamScim.body);
  assert.equal(teamScim.json().error, 'enterprise_plan_required');

  assert.ok(await waitForAudit('scim_token_created'), 'token creation should be audited');
  assert.ok(await waitForAudit('scim_token_deleted'), 'token deletion should be audited');
});

test('SCIM discovery advertises PATCH, filtering, auth scheme and User/Group resource types', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const orgId = uid('org-scim-discovery');
  const owner = await register('enterprise', { email: `owner-${crypto.randomUUID()}@test.example` });
  await seedOrg(orgId, [[owner.id, 'owner']]);
  const { token } = await createToken(app, await authHeaders(owner.id), orgId, 'discovery');
  const base = `/scim/v2/${orgId}`;
  const h = scimHeaders(token);

  assert.equal((await inject(app, {}, 'GET', `${base}/ServiceProviderConfig`)).statusCode, 401);
  const spc = await inject(app, h, 'GET', `${base}/ServiceProviderConfig`);
  assert.equal(spc.statusCode, 200, spc.body);
  assert.equal(spc.json().patch.supported, true);
  assert.equal(spc.json().filter.supported, true);
  assert.equal(spc.json().authenticationSchemes[0].type, 'oauthbearer');
  assert.ok(spc.json().meta.location.endsWith(`/scim/v2/${orgId}/ServiceProviderConfig`));

  const types = await inject(app, h, 'GET', `${base}/ResourceTypes`);
  assert.equal(types.statusCode, 200, types.body);
  assert.deepEqual(types.json().Resources.map((r) => r.id).sort(), ['Group', 'User']);
  assert.equal((await inject(app, h, 'GET', `${base}/ResourceTypes/User`)).json().endpoint, '/Users');
  assert.equal((await inject(app, h, 'GET', `${base}/ResourceTypes/Nope`)).statusCode, 404);

  const schemas = await inject(app, h, 'GET', `${base}/Schemas`);
  assert.equal(schemas.statusCode, 200, schemas.body);
  assert.ok(schemas.json().Resources.some((s) => s.id === CORE_USER));
  assert.ok(schemas.json().Resources.some((s) => s.id === CORE_GROUP));
  assert.equal((await inject(app, h, 'GET', `${base}/Schemas/${encodeURIComponent(CORE_USER)}`)).json().name, 'User');
  assert.equal((await inject(app, h, 'GET', `${base}/Schemas/not-a-schema`)).statusCode, 404);
});

test('SCIM Users support list/filter, safe creation, roles/expiry validation, deprovisioning and owner protection', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });

  const orgId = uid('org-scim-users');
  const owner = await register('enterprise', { email: `owner-${crypto.randomUUID()}@test.example` });
  const existing = await register('enterprise', { email: `existing-${crypto.randomUUID()}@test.example` });
  const outsider = await register('enterprise', { email: `outsider-${crypto.randomUUID()}@test.example` });
  const existingUsername = `existing-user-${crypto.randomUUID().slice(0, 6)}`;
  await query('UPDATE accounts SET username=$1 WHERE id=$2', [existingUsername, existing.id]);
  await seedOrg(orgId, [[owner.id, 'owner'], [existing.id, 'member']]);
  const wsDefault = uid('ws-scim-default');
  const wsOther = uid('ws-scim-other');
  await seedWorkspace(wsDefault, owner.id, orgId, true);
  await seedWorkspace(wsOther, owner.id, orgId, false);

  const ownerH = await authHeaders(owner.id);
  const targetH = await authHeaders(existing.id);
  const token = (await createToken(app, ownerH, orgId)).token;
  const H = scimHeaders(token);
  const base = `/scim/v2/${orgId}`;

  // List + pagination + filter.
  const list = await inject(app, H, 'GET', `${base}/Users`);
  assert.equal(list.statusCode, 200, list.body);
  const listBody = list.json();
  assert.equal(listBody.schemas[0], LIST_SCHEMA);
  assert.equal(listBody.totalResults, 2);
  assert.equal(listBody.Resources.length, 2);
  assert.ok(listBody.Resources.every((r) => r.schemas.includes(CORE_USER) && r.schemas.includes(EXT_USER)));
  assert.ok(listBody.Resources.some((r) => r.id === existing.id && r.roles[0].value === 'member' && r[EXT_USER].role === 'member'));

  const paged = await inject(app, H, 'GET', `${base}/Users?startIndex=2&count=1`);
  assert.equal(paged.statusCode, 200, paged.body);
  assert.equal(paged.json().totalResults, 2);
  assert.equal(paged.json().Resources.length, 1);
  assert.equal(paged.json().startIndex, 2);

  const byEmail = existing.email ? null : null; // register() does not return email; resolve via stored username instead.
  assert.equal(byEmail, null);
  const filterUsername = await inject(app, H, 'GET', `${base}/Users?filter=${encodeURIComponent(`userName eq "${existingUsername}"`)}`);
  assert.equal(filterUsername.statusCode, 200, filterUsername.body);
  assert.equal(filterUsername.json().totalResults, 1);
  assert.equal(filterUsername.json().Resources[0].id, existing.id);

  const filterNone = await inject(app, H, 'GET', `${base}/Users?filter=${encodeURIComponent('userName eq "nobody-here"')}`);
  assert.equal(filterNone.statusCode, 200, filterNone.body);
  assert.equal(filterNone.json().totalResults, 0);
  const badFilter = await inject(app, H, 'GET', `${base}/Users?filter=${encodeURIComponent('email eq "x"')}`);
  assert.equal(badFilter.statusCode, 400, badFilter.body);
  assert.equal(badFilter.json().error, 'invalidFilter');

  assert.equal((await inject(app, H, 'GET', `${base}/Users/${existing.id}`)).statusCode, 200);
  assert.equal((await inject(app, H, 'GET', `${base}/Users/${outsider.id}`)).statusCode, 404);

  // POST creates a minimal account safely; joins default workspace only.
  const newEmail = `scim-new-${crypto.randomUUID()}@test.example`;
  const createRes = await inject(app, H, 'POST', `${base}/Users`, {
    schemas: [CORE_USER],
    userName: newEmail,
    displayName: 'New Person',
    emails: [{ value: newEmail, primary: true }],
    active: true,
  });
  assert.equal(createRes.statusCode, 201, createRes.body);
  const createdUser = createRes.json();
  assert.equal(createdUser.userName, newEmail);
  assert.equal(createdUser.active, true);
  assert.equal(createdUser.roles[0].value, 'member');
  assert.equal(createdUser[EXT_USER].role, 'member');
  const newAccount = (await query('SELECT id, username, email_hmac, email_verified, kem_public_key, password_hash FROM accounts WHERE id=$1', [createdUser.id])).rows[0];
  assert.ok(newAccount);
  assert.equal(newAccount.username, newEmail);
  assert.equal(newAccount.email_verified, false);
  assert.equal(newAccount.kem_public_key, null, 'no fake key material is minted');
  assert.equal(newAccount.password_hash, null, 'SCIM-created accounts have no local password');
  assert.equal((await query('SELECT plan FROM subscriptions WHERE account_id=$1', [newAccount.id])).rows[0].plan, 'free');
  assert.equal((await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, newAccount.id])).rows[0].role, 'member');
  assert.equal((await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsDefault, newAccount.id])).rows[0].role, 'editor');
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsOther, newAccount.id])).rows[0].c, 0);

  // Adding an existing account by username resolves it instead of creating a duplicate.
  const existingEmail = `scim-existing-${crypto.randomUUID()}@test.example`;
  const existing2 = await register('enterprise', { email: existingEmail });
  const addExisting = await inject(app, H, 'POST', `${base}/Users`, {
    schemas: [CORE_USER], userName: existingEmail, active: true,
  });
  assert.equal(addExisting.statusCode, 201, addExisting.body);
  assert.equal(addExisting.json().id, existing2.id);
  assert.equal((await query('SELECT COUNT(*)::int c FROM accounts WHERE email_hmac=$1', [crypto.createHmac('sha256', process.env.EMAIL_HMAC_KEY).update(existingEmail.toLowerCase()).digest('hex')])).rows[0].c, 1);

  // Duplicate org membership and validation failures.
  const dup = await inject(app, H, 'POST', `${base}/Users`, { userName: existingEmail });
  assert.equal(dup.statusCode, 409, dup.body);
  assert.equal(dup.json().error, 'uniqueness');
  for (const bad of [
    { userName: '' },
    { userName: 'not-an-email-and-no-account' },
    { userName: `bad-${crypto.randomUUID()}@test.example`, roles: [{ value: 'owner' }] },
    { userName: `bad-${crypto.randomUUID()}@test.example`, roles: [{ value: 'admin' }] },
    { userName: `bad-${crypto.randomUUID()}@test.example`, roles: [{ value: 'temporary_member' }], durationDays: 0 },
    { userName: `bad-${crypto.randomUUID()}@test.example`, roles: [{ value: 'temporary_member' }], durationDays: 400 },
    { userName: `bad-${crypto.randomUUID()}@test.example`, roles: [{ value: 'temporary_member' }], expiresAt: new Date(Date.now() - 1000).toISOString() },
    { userName: `bad-${crypto.randomUUID()}@test.example`, active: 'no' },
  ]) {
    const res = await inject(app, H, 'POST', `${base}/Users`, bad);
    assert.equal(res.statusCode, 400, `${JSON.stringify(bad)} -> ${res.body}`);
    assert.ok(Array.isArray(res.json().schemas) && res.json().schemas[0].endsWith('Error'));
  }

  // Temporary member via SCIM role + extension expiresAt; default is 30 days.
  const tempEmail = `scim-temp-${crypto.randomUUID()}@test.example`;
  const tempRes = await inject(app, H, 'POST', `${base}/Users`, {
    userName: tempEmail,
    roles: [{ value: 'temporary_member', primary: true }],
    durationDays: 5,
  });
  assert.equal(tempRes.statusCode, 201, tempRes.body);
  const tempId = tempRes.json().id;
  const tempRow = (await query('SELECT role, expires_at FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, tempId])).rows[0];
  assert.equal(tempRow.role, 'temporary_member');
  const tempDelta = (new Date(tempRow.expires_at).getTime() - Date.now()) / 86400000;
  assert.ok(tempDelta > 4.9 && tempDelta <= 5.01, `expected ~5 days, got ${tempDelta}`);

  const tempDefaultEmail = `scim-temp-default-${crypto.randomUUID()}@test.example`;
  const tempDefaultRes = await inject(app, H, 'POST', `${base}/Users`, {
    userName: tempDefaultEmail,
    [EXT_USER]: { role: 'temporary_member' },
  });
  assert.equal(tempDefaultRes.statusCode, 201, tempDefaultRes.body);
  const tempDefaultRow = (await query('SELECT role, expires_at FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, tempDefaultRes.json().id])).rows[0];
  assert.equal(tempDefaultRow.role, 'temporary_member');
  const defDelta = (new Date(tempDefaultRow.expires_at).getTime() - Date.now()) / 86400000;
  assert.ok(defDelta > 29.9 && defDelta <= 30.01, `expected ~30 days, got ${defDelta}`);

  // PUT changes role/userName/expiry; reverting to member clears expires_at.
  const putRes = await inject(app, H, 'PUT', `${base}/Users/${tempId}`, {
    userName: tempEmail,
    active: true,
    roles: [{ value: 'membership_admin' }],
  });
  assert.equal(putRes.statusCode, 200, putRes.body);
  assert.equal(putRes.json().roles[0].value, 'membership_admin');
  const updatedRow = (await query('SELECT role, expires_at FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, tempId])).rows[0];
  assert.equal(updatedRow.role, 'membership_admin');
  assert.equal(updatedRow.expires_at, null);

  const putTemp = await inject(app, H, 'PUT', `${base}/Users/${tempId}`, {
    userName: tempEmail, roles: [{ value: 'temporary_member' }], durationDays: 9,
  });
  assert.equal(putTemp.statusCode, 200, putTemp.body);
  const tempRow2 = (await query('SELECT role, expires_at FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, tempId])).rows[0];
  assert.equal(tempRow2.role, 'temporary_member');
  assert.ok((new Date(tempRow2.expires_at).getTime() - Date.now()) / 86400000 > 8.9);

  // PATCH: replace role via enterprise extension path, extend via durationDays URN path,
  // remove roles resets to member, and unsupported paths fail cleanly.
  const patchRole = await inject(app, H, 'PATCH', `${base}/Users/${tempId}`, {
    schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
    Operations: [{ op: 'replace', path: `${EXT_USER}:role`, value: 'membership_admin' }],
  });
  assert.equal(patchRole.statusCode, 200, patchRole.body);
  assert.equal(patchRole.json().roles[0].value, 'membership_admin');
  assert.equal((await query('SELECT expires_at FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, tempId])).rows[0].expires_at, null);

  const patchTemp = await inject(app, H, 'PATCH', `${base}/Users/${tempId}`, {
    Operations: [
      { op: 'replace', path: 'roles', value: [{ value: 'temporary_member' }] },
      { op: 'replace', path: 'durationDays', value: 12 },
    ],
  });
  assert.equal(patchTemp.statusCode, 200, patchTemp.body);
  assert.equal(patchTemp.json().roles[0].value, 'temporary_member');
  assert.ok(patchTemp.json()[EXT_USER].expiresAt);
  assert.ok((new Date(patchTemp.json()[EXT_USER].expiresAt).getTime() - Date.now()) / 86400000 > 11.9);

  const patchNoPath = await inject(app, H, 'PATCH', `${base}/Users/${tempId}`, {
    Operations: [{ op: 'replace', value: { roles: [{ value: 'member' }] } }],
  });
  assert.equal(patchNoPath.statusCode, 200, patchNoPath.body);
  assert.equal(patchNoPath.json().roles[0].value, 'member');
  assert.equal((await query('SELECT expires_at FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, tempId])).rows[0].expires_at, null);

  const patchRemoveRoles = await inject(app, H, 'PATCH', `${base}/Users/${tempId}`, {
    Operations: [{ op: 'replace', path: 'roles', value: [{ value: 'membership_admin' }] }],
  });
  assert.equal(patchRemoveRoles.statusCode, 200);
  const patchReset = await inject(app, H, 'PATCH', `${base}/Users/${tempId}`, {
    Operations: [{ op: 'remove', path: 'roles' }],
  });
  assert.equal(patchReset.statusCode, 200, patchReset.body);
  assert.equal(patchReset.json().roles[0].value, 'member');

  // Real outbound provider (scim-outbound-for-keycloak) sends explicit-path
  // replaces for cosmetic attributes plus the full enterprise extension object.
  const patchProvider = await inject(app, H, 'PATCH', `${base}/Users/${tempId}`, {
    schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
    Operations: [
      { op: 'replace', path: 'displayName', value: 'Temp Provider' },
      { op: 'replace', path: 'name', value: { givenName: 'Temp', familyName: 'Provider' } },
      { op: 'replace', path: 'emails', value: [{ value: 'temp-provider@example.test', type: 'work', primary: true }] },
      { op: 'replace', path: 'locale', value: 'en-US' },
      { op: 'replace', path: EXT_USER, value: { department: 'Engineering', organization: 'Initech' } },
    ],
  });
  assert.equal(patchProvider.statusCode, 200, patchProvider.body);
  assert.equal(patchProvider.json().roles[0].value, 'member');

  for (const badPatch of [
    { Operations: [] },
    { Operations: [{ op: 'bogus', path: 'active', value: false }] },
    { Operations: [{ op: 'replace', path: 'notAField', value: 'x' }] },
    { Operations: [{ op: 'replace', path: 'roles', value: [{ value: 'owner' }] }] },
    { Operations: [{ op: 'replace', path: 'active', value: 'nope' }] },
  ]) {
    const res = await inject(app, H, 'PATCH', `${base}/Users/${tempId}`, badPatch);
    assert.equal(res.statusCode, 400, `${JSON.stringify(badPatch)} -> ${res.body}`);
  }

  // Owners cannot be modified or removed through SCIM.
  const ownerPut = await inject(app, H, 'PUT', `${base}/Users/${owner.id}`, { userName: 'owner', roles: [{ value: 'member' }] });
  assert.equal(ownerPut.statusCode, 403, ownerPut.body);
  assert.equal(ownerPut.json().error, 'owner_cannot_be_modified');
  assert.equal((await inject(app, H, 'PATCH', `${base}/Users/${owner.id}`, {
    Operations: [{ op: 'replace', path: 'active', value: false }],
  })).body.includes('owner_cannot_be_modified'), true);
  assert.equal((await inject(app, H, 'DELETE', `${base}/Users/${owner.id}`)).json().error, 'owner_cannot_be_modified');
  assert.equal((await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, owner.id])).rows[0].role, 'owner');

  // Body { active: false } via PATCH deprovisions: org/workspace membership+keys,
  // group rows removed, org-scoped sessions revoked, account preserved.
  await query("INSERT INTO workspace_keys (workspace_id, user_id, wrapped_key, created_at) VALUES ($1,$2,'wk',$3)", [wsDefault, existing.id, NOW()]);
  await query("INSERT INTO org_keys (org_id, user_id, wrapped_key, created_at) VALUES ($1,$2,'wk',$3)", [orgId, existing.id, NOW()]);
  const groupRes = await inject(app, H, 'POST', `${base}/Groups`, { displayName: 'Deactivate Group', members: [{ value: existing.id }] });
  assert.equal(groupRes.statusCode, 201, groupRes.body);
  const orgSession = `org-session-${crypto.randomUUID()}`;
  const orgRefresh = `org-refresh-${crypto.randomUUID()}`;
  const personalRefresh = `personal-refresh-${crypto.randomUUID()}`;
  const inHour = new Date(Date.now() + 3600_000).toISOString();
  await query(
    "INSERT INTO sessions (id_hash, account_id, workspace_id, auth_method, expires_at, last_seen_at, revoked, created_at) VALUES ($1,$2,$3,'sso',$4,$5,0,$6)",
    [orgSession, existing.id, wsDefault, inHour, NOW(), NOW()]
  );
  await query(
    "INSERT INTO refresh_tokens (id_hash, account_id, auth_method, workspace_id, expires_at, revoked, created_at) VALUES ($1,$2,'sso',$3,$4,0,$5)",
    [orgRefresh, existing.id, wsDefault, inHour, NOW()]
  );
  await query(
    "INSERT INTO refresh_tokens (id_hash, account_id, auth_method, workspace_id, expires_at, revoked, created_at) VALUES ($1,$2,'password',$3,$4,0,$5)",
    [personalRefresh, existing.id, null, inHour, NOW()]
  );
  const deactivate = await inject(app, H, 'PATCH', `${base}/Users/${existing.id}`, {
    Operations: [{ op: 'replace', path: 'active', value: false }],
  });
  assert.equal(deactivate.statusCode, 200, deactivate.body);
  assert.equal(deactivate.json().active, false);
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, existing.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_keys WHERE org_id=$1 AND user_id=$2', [orgId, existing.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsDefault, existing.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_keys WHERE workspace_id=$1 AND user_id=$2', [wsDefault, existing.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM scim_group_members WHERE group_id=$1 AND account_id=$2', [groupRes.json().id, existing.id])).rows[0].c, 0);
  assert.equal((await query('SELECT id FROM accounts WHERE id=$1', [existing.id])).rows.length, 1);
  assert.equal((await query('SELECT revoked FROM sessions WHERE id_hash=$1', [orgSession])).rows[0].revoked, 1, 'org-scoped SSO session revoked');
  assert.equal((await query('SELECT revoked FROM refresh_tokens WHERE id_hash=$1', [orgRefresh])).rows[0].revoked, 1, 'org-scoped SSO refresh revoked');
  assert.equal((await query('SELECT revoked FROM refresh_tokens WHERE id_hash=$1', [personalRefresh])).rows[0].revoked, 0, 'personal refresh stays valid');
  assert.equal((await query('SELECT revoked FROM sessions WHERE account_id=$1 AND workspace_id IS NULL', [existing.id])).rows[0].revoked, 0, 'password/personal session stays valid');
  assert.equal((await query('SELECT COUNT(*)::int c FROM scim_deprovisioned_users WHERE org_id=$1 AND account_id=$2', [orgId, existing.id])).rows[0].c, 1);
  // No residual org access even though the personal session itself remains valid.
  const afterDeactivate = await inject(app, targetH, 'GET', '/organizations');
  assert.equal(afterDeactivate.statusCode, 200, afterDeactivate.body);
  assert.deepEqual(afterDeactivate.json(), []);

  // Explicit SCIM reactivation (POST active:true after provider PATCH 404 fallback)
  // lifts the deprovision block and restores org + default-workspace membership.
  const reactivate = await inject(app, H, 'POST', `${base}/Users`, { userName: existingUsername, active: true });
  assert.equal(reactivate.statusCode, 201, reactivate.body);
  assert.equal(reactivate.json().active, true);
  assert.equal((await query('SELECT COUNT(*)::int c FROM scim_deprovisioned_users WHERE org_id=$1 AND account_id=$2', [orgId, existing.id])).rows[0].c, 0);
  assert.equal((await query('SELECT role FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, existing.id])).rows[0].role, 'member');
  assert.equal((await query('SELECT role FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsDefault, existing.id])).rows[0].role, 'editor');
  // Deactivate again so the later duplicate/PUT cases still treat this account as absent.
  assert.equal((await inject(app, H, 'PATCH', `${base}/Users/${existing.id}`, {
    Operations: [{ op: 'replace', path: 'active', value: false }],
  })).statusCode, 200);

  // PUT active:false and DELETE also deprovision non-owners; DELETE returns 204.
  const putDeactivate = await inject(app, H, 'PUT', `${base}/Users/${addedExistingId(addExisting)}`, { active: false });
  assert.equal(putDeactivate.statusCode, 200, putDeactivate.body);
  assert.equal(putDeactivate.json().active, false);
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, existing2.id])).rows[0].c, 0);
  const deleteMissing = await inject(app, H, 'DELETE', `${base}/Users/${existing2.id}`);
  assert.equal(deleteMissing.statusCode, 404, deleteMissing.body);
  assert.equal((await query('SELECT COUNT(*)::int c FROM accounts WHERE id=$1', [existing2.id])).rows[0].c, 1);

  assert.equal((await inject(app, H, 'DELETE', `${base}/Users/${tempId}`)).statusCode, 204);
  assert.equal((await query('SELECT COUNT(*)::int c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, tempId])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM accounts WHERE id=$1', [tempId])).rows[0].c, 1);
  assert.equal((await inject(app, H, 'GET', `${base}/Users/${tempId}`)).statusCode, 404);

  assert.ok(await waitForAudit('scim_user_created'), 'user creation should be audited');
  assert.ok(await waitForAudit('scim_user_deleted'), 'user deletion should be audited');
});

test('SCIM-deprovisioned accounts cannot rejoin their org through invites, direct adds or join approvals', async (t) => {
  const app = await buildApp();
  t.after(async () => { await app.close(); });
  const { hashSessionId } = require('../src/lib/crypto');

  const orgId = uid('org-scim-reentry');
  const owner = await register('enterprise', { email: `owner-${crypto.randomUUID()}@test.example` });
  const targetEmail = `scim-blocked-${crypto.randomUUID()}@test.example`;
  const target = await register('enterprise', { email: targetEmail });
  await seedOrg(orgId, [[owner.id, 'owner']]);
  const wsId = uid('ws-scim-reentry');
  await seedWorkspace(wsId, owner.id, orgId, true);

  const ownerH = await authHeaders(owner.id);
  const targetH = await authHeaders(target.id);
  const { token: scimToken } = await createToken(app, ownerH, orgId);
  const H = scimHeaders(scimToken);
  const base = `/scim/v2/${orgId}`;

  const created = await inject(app, H, 'POST', `${base}/Users`, { userName: targetEmail, active: true });
  assert.equal(created.statusCode, 201, created.body);
  const targetId = created.json().id;
  assert.equal((await inject(app, H, 'PATCH', `${base}/Users/${targetId}`, {
    Operations: [{ op: 'replace', path: 'active', value: false }],
  })).statusCode, 200);

  const directAdd = await inject(app, ownerH, 'POST', `/organizations/${orgId}/members`, {
    accountId: target.id, role: 'member', wrappedKey: 'opaque',
  });
  assert.equal(directAdd.statusCode, 403, directAdd.body);
  assert.equal(directAdd.json().error, 'account_deprovisioned');

  const directWorkspaceGrant = await inject(app, ownerH, 'PUT', `/organizations/${orgId}/workspaces/${wsId}/members/${target.id}`, { role: 'viewer' });
  assert.equal(directWorkspaceGrant.statusCode, 403, directWorkspaceGrant.body);
  assert.equal(directWorkspaceGrant.json().error, 'account_deprovisioned');

  const orgInvite = await inject(app, ownerH, 'POST', `/organizations/${orgId}/invite`, { role: 'member' });
  assert.equal(orgInvite.statusCode, 201, orgInvite.body);
  const orgJoin = await inject(app, targetH, 'POST', `/organizations/join/${orgInvite.json().token}`);
  assert.equal(orgJoin.statusCode, 403, orgJoin.body);
  assert.equal(orgJoin.json().error, 'account_deprovisioned');

  const wsInviteCreate = await inject(app, ownerH, 'POST', `/workspaces/${wsId}/members`, { email: targetEmail, role: 'viewer' });
  assert.equal(wsInviteCreate.statusCode, 403, wsInviteCreate.body);
  assert.equal(wsInviteCreate.json().error, 'account_deprovisioned');

  // An invite minted before deactivation also cannot be redeemed or approved.
  const rawWsToken = crypto.randomBytes(32).toString('base64url');
  const wsTokenHash = hashSessionId(rawWsToken);
  await query(
    `INSERT INTO workspace_invites (id, token_hash, workspace_id, invited_account_id, invited_by, role, require_approval, expires_at, max_uses, used_count, created_at)
     VALUES ($1,$2,$3,$4,$5,'viewer',0,$6,0,0,$7)`,
    [crypto.randomUUID(), wsTokenHash, wsId, target.id, owner.id, new Date(Date.now() + 3600_000).toISOString(), NOW()]
  );
  const wsJoin = await inject(app, targetH, 'POST', `/workspaces/join/${rawWsToken}`);
  assert.equal(wsJoin.statusCode, 403, wsJoin.body);
  assert.equal(wsJoin.json().error, 'account_deprovisioned');

  const requestId = crypto.randomUUID();
  await query(
    'INSERT INTO workspace_join_requests (id, workspace_id, invite_id, account_id, created_at) VALUES ($1,$2,$3,$4,$5)',
    [requestId, wsId, wsTokenHash, target.id, NOW()]
  );
  const approve = await inject(app, ownerH, 'POST', `/workspaces/join-requests/${requestId}/approve`);
  assert.equal(approve.statusCode, 403, approve.body);
  assert.equal(approve.json().error, 'account_deprovisioned');

  assert.equal((await query('SELECT COUNT(*)::int c FROM org_members WHERE org_id=$1 AND account_id=$2', [orgId, target.id])).rows[0].c, 0);
  assert.equal((await query('SELECT COUNT(*)::int c FROM workspace_members WHERE workspace_id=$1 AND account_id=$2', [wsId, target.id])).rows[0].c, 0);
});

function addedExistingId(res) {
  return res.json().id;
}

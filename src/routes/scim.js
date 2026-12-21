'use strict';

const crypto = require('crypto');
const { Account, OrgMember, OrgSubscription, Subscription } = require('../models');
const { query, transaction } = require('../db/postgres');
const { markRotationNeeded } = require('../repositories/workspaceKeys');
const { isEnterpriseMode } = require('../lib/license');
const { createEmailHash } = require('../lib/crypto');
const mlkem = require('../lib/mlkem');
const { audit } = require('../lib/audit');
const { isPlainObject } = require('../lib/values');
const {
  ensureDefaultOrgWorkspaceMembership,
  revokeOrgAccessForAccount,
  revokeExpiredTemporaryMemberships,
  markScimDeprovisioned,
  clearScimDeprovisioned,
  revokeOrgSessionsForAccount,
} = require('../lib/org-membership');

const CORE_USER = 'urn:ietf:params:scim:schemas:core:2.0:User';
const EXT_USER = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User';
const CORE_GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group';
const EXT_GROUP = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:Group';
const LIST_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
const ERROR_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:Error';

const SCIM_ROLES = new Set(['member', 'membership_admin', 'temporary_member']);
const GROUP_ROLES = new Set(['editor', 'viewer', 'admin']);
const TEMP_DEFAULT_DAYS = 30;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\x00-\x1F\x7F]/;

const scimRouteOptions = {
  config: {
    security: { public: false },
    rateLimit: {
      max: parseInt(process.env.SCIM_RATE_LIMIT_PER_MINUTE ?? '120', 10),
      timeWindow: '1 minute',
    },
  },
  bodyLimit: 262144,
};

function scimError(reply, status, detail, code) {
  return reply.status(status).send({
    schemas: [ERROR_SCHEMA],
    status: String(status),
    detail,
    error: code || 'scim_error',
  });
}

function baseUrl(req) {
  const host = req.headers?.host || 'localhost';
  return `${req.protocol || 'http'}://${host}/scim/v2/${req.scimOrgId}`;
}

function iso(value) {
  if (!value) return null;
  const d = value instanceof Date ? value : new Date(value);
  return Number.isFinite(d.getTime()) ? d.toISOString() : null;
}

function listResponse(resources, totalResults, startIndex = 1) {
  return {
    schemas: [LIST_SCHEMA],
    totalResults,
    startIndex,
    itemsPerPage: resources.length,
    Resources: resources,
  };
}

function extensionObjects(body) {
  return Object.entries(body || {})
    .filter(([key, val]) => key.startsWith('urn:') && isPlainObject(val))
    .map(([, val]) => val);
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

function extractRequestedRole(body) {
  let raw;
  let provided = false;
  if (isPlainObject(body)) {
    if (Array.isArray(body.roles) && body.roles.length > 0) {
      provided = true;
      const primary = body.roles.find((r) => isPlainObject(r) && r.primary) || body.roles[0];
      raw = typeof primary === 'string' ? primary : (primary?.value ?? primary?.display);
    } else if (typeof body.roles === 'string') {
      provided = true;
      raw = body.roles;
    } else if (body.role !== undefined && body.role !== null) {
      provided = true;
      raw = body.role;
    } else {
      for (const ext of extensionObjects(body)) {
        if (ext.role !== undefined && ext.role !== null) {
          provided = true;
          raw = ext.role;
          break;
        }
      }
    }
  }
  if (!provided) return { provided: false };
  const role = typeof raw === 'string' ? raw.trim() : '';
  if (!SCIM_ROLES.has(role)) return { error: `Unsupported role: ${String(raw).slice(0, 64)}` };
  return { provided: true, role };
}

function parseScimExpiry(body, now = Date.now()) {
  let expiresAtRaw;
  let durationRaw;
  if (isPlainObject(body)) {
    expiresAtRaw = body.expiresAt;
    durationRaw = body.durationDays;
    if (expiresAtRaw === undefined && durationRaw === undefined) {
      for (const ext of extensionObjects(body)) {
        if (expiresAtRaw === undefined && ext.expiresAt !== undefined) expiresAtRaw = ext.expiresAt;
        if (durationRaw === undefined && ext.durationDays !== undefined) durationRaw = ext.durationDays;
      }
    }
  }
  const hasExpires = expiresAtRaw !== undefined && expiresAtRaw !== null && expiresAtRaw !== '';
  const hasDuration = durationRaw !== undefined && durationRaw !== null && durationRaw !== '';
  if (!hasExpires && !hasDuration) return { provided: false };
  const maxMs = now + 365 * 24 * 60 * 60 * 1000;
  let expiresMs = null;
  if (hasExpires) {
    if (typeof expiresAtRaw !== 'string') return { error: 'expiresAt must be an ISO timestamp.' };
    const t = Date.parse(expiresAtRaw);
    if (!Number.isFinite(t)) return { error: 'expiresAt must be an ISO timestamp.' };
    if (t <= now) return { error: 'expiresAt must be in the future.' };
    if (t > maxMs) return { error: 'expiresAt must be within one year.' };
    expiresMs = t;
  }
  if (hasDuration) {
    if (typeof durationRaw !== 'number' || !Number.isInteger(durationRaw) || durationRaw <= 0) {
      return { error: 'durationDays must be a positive integer.' };
    }
    if (durationRaw > 365) return { error: 'durationDays must not exceed 365.' };
    if (expiresMs === null) expiresMs = now + durationRaw * 24 * 60 * 60 * 1000;
  }
  return { provided: true, expiresAt: new Date(expiresMs) };
}

function userResource(account, membership, req, { active = true } = {}) {
  const role = membership?.role || 'member';
  const expiresAt = membership?.expiresAt ?? membership?.expires_at ?? null;
  const ext = { role };
  if (expiresAt) ext.expiresAt = iso(expiresAt);
  const extBlock = { role, ...(expiresAt ? { expiresAt: iso(expiresAt) } : {}) };
  return {
    schemas: [CORE_USER, EXT_USER],
    id: account.id,
    userName: account.username || account.userName || account.id,
    displayName: account.username || null,
    active,
    roles: [{ value: role, primary: true }],
    [EXT_USER]: extBlock,
    meta: {
      resourceType: 'User',
      created: iso(account.createdAt ?? membership?.createdAt ?? new Date()),
      lastModified: iso(membership?.createdAt ?? account.createdAt ?? new Date()),
      location: `${baseUrl(req)}/Users/${account.id}`,
    },
  };
}

async function findAccountByUserName(userName) {
  if (typeof userName !== 'string') return null;
  const value = userName.trim();
  if (!value) return null;
  let account = await Account.findOne({ username: value }).lean();
  if (account) return account;
  if (value.includes('@')) {
    account = await Account.findOne({ emailHmac: createEmailHash(value) }).lean();
    if (account) return account;
  }
  return null;
}

async function createMinimalAccount(userName, emailOverride) {
  const emailCandidate = (typeof emailOverride === 'string' && emailOverride.trim())
    ? emailOverride.trim()
    : (typeof userName === 'string' ? userName.trim() : '');
  const email = emailCandidate.toLowerCase();
  if (!/^[^\s@]+@[^\s@]+$/.test(email)) {
    return { error: 'A valid email userName is required to create a new account.' };
  }
  const emailHash = createEmailHash(email);
  const existing = await Account.findOne({ emailHmac: emailHash }).lean();
  if (existing) return { account: existing, created: false };
  const now = new Date();
  const account = await Account.create({
    username: typeof userName === 'string' && userName.trim() ? userName.trim() : email,
    emailHmac: emailHash,
    emailSealed: await mlkem.encryptMetadata(email),
    emailVerified: false,
    createdAt: now,
  });
  await Subscription.create({
    accountId: account.id,
    plan: 'free',
    status: 'active',
    storageQuotaBytes: 0,
    storageUsedBytes: 0,
    createdAt: now,
  });
  return { account, created: true };
}

function firstEmailValue(body) {
  if (!isPlainObject(body) || !Array.isArray(body.emails)) return null;
  const primary = body.emails.find((e) => isPlainObject(e) && e.primary && typeof e.value === 'string')
    || body.emails.find((e) => isPlainObject(e) && typeof e.value === 'string');
  return primary ? primary.value : null;
}

async function listingUserRows(orgId) {
  const { rows } = await query(
    `SELECT om.account_id AS id, om.role, om.expires_at, om.created_at AS member_created_at,
            a.username, a.created_at AS account_created_at
       FROM org_members om
       JOIN accounts a ON a.id = om.account_id
      WHERE om.org_id = $1
      ORDER BY om.created_at ASC, om.account_id ASC`,
    [orgId]
  );
  return rows;
}

function parseUserFilter(filter) {
  if (typeof filter !== 'string' || !filter.trim()) return null;
  const m = filter.trim().match(/^userName\s+eq\s+(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\s]+))$/i);
  if (!m) return { error: 'Unsupported filter. Expected: userName eq "value".' };
  const raw = m[1] ?? m[2] ?? m[3] ?? '';
  const value = m[1] !== undefined ? raw.replace(/\\(.)/g, '$1') : raw;
  return { userName: value };
}

async function deprovisionOrgAccount(orgId, accountId) {
  await transaction(async (client) => {
    await revokeOrgAccessForAccount(client, accountId, orgId);
    await client.query(
      'DELETE FROM scim_group_members WHERE account_id = $1 AND group_id IN (SELECT id FROM scim_groups WHERE org_id = $2)',
      [accountId, orgId]
    );
    await markScimDeprovisioned(client, orgId, accountId);
    await revokeOrgSessionsForAccount(client, orgId, accountId);
  });
}

function parsePatchOps(body) {
  const ops = body?.Operations ?? body?.operations;
  if (!Array.isArray(ops) || ops.length === 0) return { error: 'Operations must be a non-empty array.' };
  return { ops };
}

function setRoleFromOperations(state, ops) {
  for (const op of ops) {
    if (!isPlainObject(op)) return 'Each operation must be an object.';
    const verb = String(op.op || '').toLowerCase();
    if (!['add', 'replace', 'remove'].includes(verb)) return `Unsupported operation: ${String(op.op).slice(0, 32)}`;
    const path = op.path === undefined || op.path === null ? null : String(op.path);
    const value = op.value;
    const lowerPath = path ? path.toLowerCase() : null;
    if (!path) {
      if (!isPlainObject(value)) return 'Operation value must be an object when path is omitted.';
      for (const [key, val] of Object.entries(value)) {
        const keyLower = key.toLowerCase();
        if (keyLower === 'active') {
          if (typeof val !== 'boolean') return 'active must be a boolean.';
          state.active = val;
        } else if (keyLower === 'username') {
          if (typeof val !== 'string' || !val.trim() || val.length > 255 || CONTROL_CHARS.test(val)) return 'Invalid userName.';
          state.userName = val.trim();
        } else if (keyLower === 'roles' || keyLower === 'role') {
          const parsed = extractRequestedRole({ roles: val });
          if (parsed.error) return parsed.error;
          if (parsed.provided) state.role = parsed.role;
        } else if (keyLower === 'expiresat' || keyLower === 'durationdays') {
          const parsed = parseScimExpiry({ [keyLower === 'expiresat' ? 'expiresAt' : 'durationDays']: val });
          if (parsed.error) return parsed.error;
          if (parsed.provided) state.expiresAt = parsed.expiresAt;
        } else if (keyLower.startsWith('urn:')) {
          if (!isPlainObject(val)) return 'Extension value must be an object.';
          // SCIM extension payloads may carry cosmetic enterprise attributes;
          // only consume the Beaver-recognised role/expiry fields.
          for (const [ek, ev] of Object.entries(val)) {
            const l = ek.toLowerCase();
            if (l === 'role' || l === 'roles') {
              const parsed = extractRequestedRole({ roles: ev });
              if (parsed.error) return parsed.error;
              if (parsed.provided) state.role = parsed.role;
            } else if (l === 'expiresat' || l === 'durationdays') {
              const parsed = parseScimExpiry({ [l === 'expiresat' ? 'expiresAt' : 'durationDays']: ev });
              if (parsed.error) return parsed.error;
              if (parsed.provided) state.expiresAt = parsed.expiresAt;
            }
          }
        } else if (['displayname', 'name', 'emails', 'externalid', 'title', 'preferredlanguage', 'locale', 'timezone'].includes(keyLower)) {
          // cosmetic/read-only attributes are accepted but not stored
        } else {
          return `Unsupported path: ${key.slice(0, 64)}`;
        }
      }
      continue;
    }
    if (lowerPath === 'active') {
      if (typeof value !== 'boolean') return 'active must be a boolean.';
      state.active = value;
    } else if (lowerPath === 'username') {
      if (typeof value !== 'string' || !value.trim() || value.length > 255 || CONTROL_CHARS.test(value)) return 'Invalid userName.';
      state.userName = value.trim();
    } else if (lowerPath === 'roles' || lowerPath === 'role' || lowerPath.startsWith('roles[')) {
      if (verb === 'remove') {
        state.role = 'member';
      } else {
        const parsed = extractRequestedRole({ roles: value });
        if (parsed.error) return parsed.error;
        if (parsed.provided) state.role = parsed.role;
      }
    } else if (lowerPath.endsWith('.role') || lowerPath.endsWith(':role')) {
      if (verb === 'remove') {
        state.role = 'member';
      } else {
        const parsed = extractRequestedRole({ role: value });
        if (parsed.error) return parsed.error;
        if (parsed.provided) state.role = parsed.role;
      }
    } else if (lowerPath === 'expiresat' || lowerPath.endsWith('.expiresat') || lowerPath.endsWith(':expiresat')) {
      if (verb === 'remove') {
        state.expiresAt = null;
      } else {
        const parsed = parseScimExpiry({ expiresAt: value });
        if (parsed.error) return parsed.error;
        state.expiresAt = parsed.expiresAt;
      }
    } else if (lowerPath === 'durationdays' || lowerPath.endsWith('.durationdays') || lowerPath.endsWith(':durationdays')) {
      if (verb !== 'remove') {
        const parsed = parseScimExpiry({ durationDays: value });
        if (parsed.error) return parsed.error;
        state.expiresAt = parsed.expiresAt;
      }
    } else if (lowerPath.startsWith('urn:')) {
      if (verb !== 'remove' && !isPlainObject(value)) return 'Extension value must be an object.';
      if (isPlainObject(value)) {
        for (const [ek, ev] of Object.entries(value)) {
          const l = ek.toLowerCase();
          if (l === 'role' || l === 'roles') {
            const parsed = extractRequestedRole({ roles: ev });
            if (parsed.error) return parsed.error;
            if (parsed.provided) state.role = parsed.role;
          } else if (l === 'expiresat' || l === 'durationdays') {
            const parsed = parseScimExpiry({ [l === 'expiresat' ? 'expiresAt' : 'durationDays']: ev });
            if (parsed.error) return parsed.error;
            if (parsed.provided) state.expiresAt = parsed.expiresAt;
          }
        }
      }
    } else if (['displayname', 'emails', 'externalid', 'title', 'preferredlanguage', 'locale', 'timezone', 'nickname', 'profileurl', 'usertype', 'employeenumber', 'costcenter', 'organization', 'division', 'department', 'manager'].includes(lowerPath)
      || lowerPath === 'name' || lowerPath.startsWith('name.') || lowerPath.startsWith('emails.') || lowerPath.startsWith('addresses')) {
      // cosmetic/read-only attributes are accepted but not stored
    } else {
      return `Unsupported path: ${path.slice(0, 64)}`;
    }
  }
  return null;
}

async function findMembership(orgId, accountId) {
  return OrgMember.findOne({ orgId, accountId }).lean();
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

function groupFromRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    orgId: row.org_id,
    displayName: row.display_name,
    externalId: row.external_id ?? null,
    workspaceId: row.workspace_id ?? null,
    role: row.role || 'viewer',
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

async function loadGroupRow(orgId, groupId, client = null) {
  const q = client ? client.query.bind(client) : query;
  const { rows } = await q('SELECT * FROM scim_groups WHERE org_id = $1 AND id = $2', [orgId, groupId]);
  return groupFromRow(rows[0]);
}

async function loadGroupMemberIds(groupId, client = null) {
  const q = client ? client.query.bind(client) : query;
  const { rows } = await q('SELECT account_id FROM scim_group_members WHERE group_id = $1 ORDER BY account_id ASC', [groupId]);
  return rows.map((r) => r.account_id);
}

function groupResource(group, memberIds, req) {
  const extension = {
    workspaceId: group.workspaceId ?? null,
    role: group.role || 'viewer',
    synced: true,
  };
  return {
    schemas: [CORE_GROUP, EXT_GROUP],
    id: group.id,
    displayName: group.displayName,
    externalId: group.externalId ?? null,
    members: memberIds.map((id) => ({
      value: id,
      $ref: `${baseUrl(req)}/Users/${id}`,
      type: 'User',
    })),
    workspaceId: group.workspaceId ?? null,
    role: group.role || 'viewer',
    synced: true,
    [EXT_GROUP]: extension,
    meta: {
      resourceType: 'Group',
      created: iso(group.createdAt ?? new Date()),
      lastModified: iso(group.updatedAt ?? group.createdAt ?? new Date()),
      location: `${baseUrl(req)}/Groups/${group.id}`,
    },
  };
}

function parseGroupMembersInput(raw) {
  if (raw === undefined || raw === null) return { provided: false, members: [] };
  if (!Array.isArray(raw)) return { error: 'members must be an array.' };
  const ids = [];
  for (const m of raw) {
    const id = typeof m === 'string' ? m : (isPlainObject(m) && typeof m.value === 'string' ? m.value : null);
    if (!id) return { error: 'Each member needs a value (account id).' };
    if (!ids.includes(id)) ids.push(id);
  }
  return { provided: true, members: ids };
}

async function validateOrgMembers(orgId, memberIds) {
  if (memberIds.length === 0) return null;
  const { rows } = await query(
    `SELECT account_id FROM org_members
      WHERE org_id = $1 AND account_id = ANY($2::text[])
        AND (role <> 'temporary_member' OR expires_at IS NULL OR expires_at > NOW())`,
    [orgId, memberIds]
  );
  const found = new Set(rows.map((r) => r.account_id));
  const missing = memberIds.find((id) => !found.has(id));
  return missing ? `Unknown or inactive organization member: ${missing}` : null;
}

function extractGroupMapping(body) {
  let workspaceId;
  let role;
  if (isPlainObject(body)) {
    workspaceId = body.workspaceId;
    role = body.role;
    for (const ext of extensionObjects(body)) {
      if (workspaceId === undefined && ext.workspaceId !== undefined) workspaceId = ext.workspaceId;
      if (role === undefined && ext.role !== undefined) role = ext.role;
    }
  }
  return { workspaceId, role };
}

async function validateWorkspaceId(orgId, value) {
  if (value === undefined) return { provided: false };
  if (value === null || value === '') return { provided: true, workspaceId: null };
  if (typeof value !== 'string') return { error: 'workspaceId must be a string or null.' };
  const { rows } = await query('SELECT id FROM workspaces WHERE id = $1 AND org_id = $2', [value, orgId]);
  if (!rows[0]) return { error: 'Workspace not found in this organization.' };
  return { provided: true, workspaceId: value };
}

function validateGroupRole(value) {
  if (value === undefined) return { provided: false };
  if (value === null || value === '') return { provided: true, role: 'viewer' };
  if (typeof value !== 'string' || !GROUP_ROLES.has(value)) {
    return { error: 'role must be editor, viewer, or admin.' };
  }
  return { provided: true, role: value };
}

async function applyWorkspaceRole(client, workspaceId, role, accountIds) {
  if (!workspaceId) return;
  for (const accountId of accountIds) {
    const existing = await client.query(
      'SELECT role FROM workspace_members WHERE workspace_id = $1 AND account_id = $2 FOR UPDATE',
      [workspaceId, accountId]
    );
    if (existing.rowCount > 0) {
      if (existing.rows[0].role === 'owner') continue;
      if (existing.rows[0].role !== role) {
        await client.query(
          'UPDATE workspace_members SET role = $1 WHERE workspace_id = $2 AND account_id = $3',
          [role, workspaceId, accountId]
        );
      }
    } else {
      await client.query(
        'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
        [workspaceId, accountId, role, new Date().toISOString()]
      );
    }
  }
}

async function removeWorkspaceAccess(client, workspaceId, accountIds) {
  if (!workspaceId) return;
  for (const accountId of accountIds) {
    const existing = await client.query(
      'SELECT role FROM workspace_members WHERE workspace_id = $1 AND account_id = $2 FOR UPDATE',
      [workspaceId, accountId]
    );
    if (existing.rowCount === 0 || existing.rows[0].role === 'owner') continue;
    await client.query('DELETE FROM workspace_key_requests WHERE workspace_id = $1 AND account_id = $2', [workspaceId, accountId]);
    await client.query('DELETE FROM workspace_keys WHERE workspace_id = $1 AND user_id = $2', [workspaceId, accountId]);
    await client.query('DELETE FROM workspace_members WHERE workspace_id = $1 AND account_id = $2', [workspaceId, accountId]);
    // SCIM group change removed a member: a key-holder client must rotate.
    await markRotationNeeded(client, { workspaceId });
  }
}

async function reconcileGroupChange(client, { oldWorkspaceId, oldMemberIds, newWorkspaceId, newRole, newMemberIds }) {
  const newSet = new Set(newMemberIds);
  if (oldWorkspaceId && oldWorkspaceId !== newWorkspaceId) {
    await removeWorkspaceAccess(client, oldWorkspaceId, oldMemberIds);
  } else if (oldWorkspaceId) {
    const removed = oldMemberIds.filter((id) => !newSet.has(id));
    await removeWorkspaceAccess(client, oldWorkspaceId, removed);
  }
  if (newWorkspaceId) {
    await applyWorkspaceRole(client, newWorkspaceId, newRole, newMemberIds);
  }
}

function parseGroupPatchOps(body) {
  return parsePatchOps(body);
}

function applyGroupPatchOps(state, ops) {
  for (const op of ops) {
    if (!isPlainObject(op)) return 'Each operation must be an object.';
    const verb = String(op.op || '').toLowerCase();
    if (!['add', 'replace', 'remove'].includes(verb)) return `Unsupported operation: ${String(op.op).slice(0, 32)}`;
    const path = op.path === undefined || op.path === null ? null : String(op.path);
    const value = op.value;
    if (!path) {
      if (!isPlainObject(value)) return 'Operation value must be an object when path is omitted.';
      const nested = applyGroupPatchOps(state, Object.entries(value).map(([k, v]) => {
        if (k.startsWith('urn:') && isPlainObject(v)) {
          return Object.entries(v).map(([ek, ev]) => ({ op: verb, path: ek, value: ev }));
        }
        return { op: verb, path: k, value: v };
      }).flat());
      if (nested) return nested;
      continue;
    }
    const lower = path.toLowerCase();
    if (lower === 'displayname' || lower.endsWith('.displayname') || lower.endsWith(':displayname')) {
      if (verb === 'remove') return 'displayName cannot be removed.';
      if (typeof value !== 'string' || !value.trim() || value.length > 255 || CONTROL_CHARS.test(value) || value.trim().length === 0) {
        return 'displayName must be 1-255 characters without control characters.';
      }
      state.displayName = value.trim();
    } else if (lower === 'externalid' || lower.endsWith('.externalid') || lower.endsWith(':externalid')) {
      if (verb === 'remove' || value === null || value === undefined || value === '') {
        state.externalId = null;
      } else if (typeof value !== 'string' || value.length > 255 || CONTROL_CHARS.test(value)) {
        return 'externalId must be a string of at most 255 characters.';
      } else {
        state.externalId = value;
      }
    } else if (lower === 'workspaceid' || lower.endsWith('.workspaceid') || lower.endsWith(':workspaceid')) {
      if (verb === 'remove' || value === null || value === '') state.workspaceIdInput = null;
      else state.workspaceIdInput = value;
    } else if (lower === 'role' || lower.endsWith('.role') || lower.endsWith(':role')) {
      if (verb === 'remove') state.roleInput = 'viewer';
      else state.roleInput = value;
    } else if (lower === 'members' || lower.startsWith('members[')) {
      if (lower === 'members') {
        if (verb === 'remove') {
          if (value === undefined || value === null) {
            state.members = [];
          } else {
            const parsed = parseGroupMembersInput(Array.isArray(value) ? value : [value]);
            if (parsed.error) return parsed.error;
            const removeSet = new Set(parsed.members);
            state.members = state.members.filter((id) => !removeSet.has(id));
          }
        } else {
          const parsed = parseGroupMembersInput(Array.isArray(value) ? value : (value === undefined ? [] : [value]));
          if (parsed.error) return parsed.error;
          if (verb === 'replace') {
            state.members = parsed.members;
          } else {
            for (const id of parsed.members) {
              if (!state.members.includes(id)) state.members.push(id);
            }
          }
        }
      } else {
        const m = path.match(/^members\[value\s+eq\s+"([^"]+)"\]$/i) || path.match(/^members\[value\s+eq\s+'([^']+)'\]$/i);
        if (!m) return `Unsupported path: ${path.slice(0, 64)}`;
        const target = m[1];
        if (verb === 'remove') {
          state.members = state.members.filter((id) => id !== target);
        } else {
          const parsed = parseGroupMembersInput(value === undefined ? [] : (Array.isArray(value) ? value : [value]));
          if (parsed.error) return parsed.error;
          if (verb === 'replace') {
            state.members = parsed.members.includes(target) ? parsed.members : [...parsed.members, target];
          } else if (!state.members.includes(target)) {
            state.members.push(target);
          }
        }
      }
    } else {
      return `Unsupported path: ${path.slice(0, 64)}`;
    }
  }
  return null;
}

async function updateGroupRecord(orgId, groupId, next) {
  let result;
  await transaction(async (client) => {
    const currentRes = await client.query('SELECT * FROM scim_groups WHERE org_id = $1 AND id = $2 FOR UPDATE', [orgId, groupId]);
    if (currentRes.rowCount === 0) {
      result = { status: 404 };
      return;
    }
    const oldGroup = groupFromRow(currentRes.rows[0]);
    const oldMembers = await loadGroupMemberIds(groupId, client);
    const now = new Date();
    await reconcileGroupChange(client, {
      oldWorkspaceId: oldGroup.workspaceId,
      oldMemberIds: oldMembers,
      newWorkspaceId: next.workspaceId,
      newRole: next.role,
      newMemberIds: next.members,
    });
    const updatedRes = await client.query(
      `UPDATE scim_groups
          SET display_name = $1, external_id = $2, workspace_id = $3, role = $4, updated_at = $5
        WHERE org_id = $6 AND id = $7
        RETURNING *`,
      [next.displayName, next.externalId, next.workspaceId, next.role, now, orgId, groupId]
    );
    await client.query('DELETE FROM scim_group_members WHERE group_id = $1', [groupId]);
    for (const accountId of next.members) {
      await client.query(
        'INSERT INTO scim_group_members (group_id, account_id) VALUES ($1,$2) ON CONFLICT DO NOTHING',
        [groupId, accountId]
      );
    }
    result = { group: groupFromRow(updatedRes.rows[0]), members: next.members };
  });
  return result;
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

async function scimRoutes(app) {
  app.addHook('preHandler', async (req, reply) => {
    const orgId = req.params?.orgId;
    if (!orgId) return scimError(reply, 400, 'Missing organization id.', 'invalid_request');
    const auth = req.headers.authorization;
    if (typeof auth !== 'string' || !auth.startsWith('Bearer ')) {
      return scimError(reply, 401, 'Missing or invalid SCIM bearer token.', 'unauthorized');
    }
    const raw = auth.slice(7).trim();
    if (!raw) return scimError(reply, 401, 'Missing or invalid SCIM bearer token.', 'unauthorized');
    const tokenHash = crypto.createHash('sha256').update(raw).digest('hex');
    const { rows } = await query(
      'SELECT id, org_id FROM scim_tokens WHERE token_hash = $1 AND org_id = $2',
      [tokenHash, orgId]
    );
    if (!rows[0]) {
      return scimError(reply, 401, 'Invalid SCIM bearer token.', 'invalid_token');
    }
    if (!isEnterpriseMode()) {
      const sub = await OrgSubscription.findOne({ orgId }).lean();
      if ((sub?.plan || 'free') !== 'enterprise') {
        return scimError(reply, 403, 'SCIM provisioning requires an Enterprise organization plan.', 'enterprise_plan_required');
      }
    }
    await query('UPDATE scim_tokens SET last_used_at = NOW() WHERE id = $1', [rows[0].id]);
    await revokeExpiredTemporaryMemberships(orgId);
    req.scimOrgId = orgId;
    req.scimTokenId = rows[0].id;
    req.scimActorId = `scim:${orgId}:${rows[0].id}`;
  });

  // ---- Discovery ----

  app.get('/:orgId/ServiceProviderConfig', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const location = `${baseUrl(req)}/ServiceProviderConfig`;
    return reply.send({
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'],
      documentationUri: 'https://github.com/danielerolli/Beaver-Notes',
      patch: { supported: true },
      bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
      filter: { supported: true, maxResults: 200 },
      changePassword: { supported: false },
      sort: { supported: false },
      etag: { supported: false },
      authenticationSchemes: [{
        type: 'oauthbearer',
        name: 'OAuth Bearer Token',
        description: 'SCIM bearer token scoped to one organization.',
        specUri: 'https://www.rfc-editor.org/rfc/rfc6750',
        primary: true,
      }],
      meta: { resourceType: 'ServiceProviderConfig', location },
    });
  });

  const resourceType = (req, id, name, endpoint, schema, extension) => ({
    schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
    id,
    name,
    endpoint,
    description: `${name} resources provisioned through SCIM.`,
    schema,
    schemaExtensions: [{ schema: extension, required: false }],
    meta: { resourceType: 'ResourceType', location: `${baseUrl(req)}/ResourceTypes/${id}` },
  });

  app.get('/:orgId/ResourceTypes', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const resources = [
      resourceType(req, 'User', 'User', '/Users', CORE_USER, EXT_USER),
      resourceType(req, 'Group', 'Group', '/Groups', CORE_GROUP, EXT_GROUP),
    ];
    return reply.send(listResponse(resources, resources.length, 1));
  });

  app.get('/:orgId/ResourceTypes/:id', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const types = {
      User: resourceType(req, 'User', 'User', '/Users', CORE_USER, EXT_USER),
      Group: resourceType(req, 'Group', 'Group', '/Groups', CORE_GROUP, EXT_GROUP),
    };
    const resource = types[req.params.id];
    if (!resource) return scimError(reply, 404, 'Resource type not found.', 'not_found');
    return reply.send(resource);
  });

  const schemasFor = (req) => [
    {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:Schema'],
      id: CORE_USER,
      name: 'User',
      description: 'SCIM User resource.',
      attributes: [
        { name: 'userName', type: 'string', multiValued: false, required: true, caseExact: false, mutability: 'readWrite', returned: 'default', uniqueness: 'server' },
        { name: 'externalId', type: 'string', multiValued: false, required: false, caseExact: true, mutability: 'readWrite', returned: 'default', uniqueness: 'none' },
        { name: 'displayName', type: 'string', multiValued: false, required: false, caseExact: false, mutability: 'readWrite', returned: 'default', uniqueness: 'none' },
        { name: 'active', type: 'boolean', multiValued: false, required: false, mutability: 'readWrite', returned: 'default' },
        { name: 'roles', type: 'complex', multiValued: true, required: false, mutability: 'readWrite', returned: 'default', subAttributes: [{ name: 'value', type: 'string', multiValued: false, required: false, mutability: 'readWrite', returned: 'default' }] },
      ],
      meta: { resourceType: 'Schema', location: `${baseUrl(req)}/Schemas/${CORE_USER}` },
    },
    {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:Schema'],
      id: CORE_GROUP,
      name: 'Group',
      description: 'SCIM Group resource.',
      attributes: [
        { name: 'displayName', type: 'string', multiValued: false, required: true, caseExact: false, mutability: 'readWrite', returned: 'default', uniqueness: 'none' },
        { name: 'externalId', type: 'string', multiValued: false, required: false, caseExact: true, mutability: 'readWrite', returned: 'default', uniqueness: 'none' },
        { name: 'members', type: 'complex', multiValued: true, required: false, mutability: 'readWrite', returned: 'default', subAttributes: [{ name: 'value', type: 'string', multiValued: false, required: false, mutability: 'immutable', returned: 'default' }] },
      ],
      meta: { resourceType: 'Schema', location: `${baseUrl(req)}/Schemas/${CORE_GROUP}` },
    },
  ];

  app.get('/:orgId/Schemas', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const schemas = schemasFor(req);
    return reply.send(listResponse(schemas, schemas.length, 1));
  });

  app.get('/:orgId/Schemas/:id', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const found = schemasFor(req).find((s) => s.id === req.params.id);
    if (!found) return scimError(reply, 404, 'Schema not found.', 'not_found');
    return reply.send(found);
  });

  // ---- Users ----

  app.get('/:orgId/Users', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    const filter = req.query?.filter;
    if (filter !== undefined && filter !== '') {
      const parsed = parseUserFilter(filter);
      if (parsed?.error) return scimError(reply, 400, parsed.error, 'invalidFilter');
      const account = await findAccountByUserName(parsed.userName);
      if (!account) return reply.send(listResponse([], 0, 1));
      const rows = await listingUserRows(orgId);
      const row = rows.find((r) => r.id === account.id);
      if (!row) return reply.send(listResponse([], 0, 1));
      const resource = userResource(
        { id: row.id, username: row.username, createdAt: row.account_created_at },
        { role: row.role, expiresAt: row.expires_at, createdAt: row.member_created_at },
        req
      );
      return reply.send(listResponse([resource], 1, 1));
    }
    let rows = await listingUserRows(orgId);
    const totalResults = rows.length;
    const startIndexRaw = parseInt(req.query?.startIndex ?? '1', 10);
    const startIndex = Number.isFinite(startIndexRaw) && startIndexRaw > 0 ? startIndexRaw : 1;
    const countRaw = parseInt(req.query?.count ?? '200', 10);
    const count = Number.isFinite(countRaw) && countRaw >= 0 ? Math.min(countRaw, 200) : 200;
    rows = rows.slice(startIndex - 1, startIndex - 1 + count);
    const resources = rows.map((row) => userResource(
      { id: row.id, username: row.username, createdAt: row.account_created_at },
      { role: row.role, expiresAt: row.expires_at, createdAt: row.member_created_at },
      req
    ));
    return reply.send(listResponse(resources, totalResults, startIndex));
  });

  app.get('/:orgId/Users/:id', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    const account = await Account.findById(req.params.id).lean();
    if (!account) return scimError(reply, 404, 'User not found.', 'not_found');
    const membership = await findMembership(orgId, account.id);
    if (!membership) return scimError(reply, 404, 'User not found.', 'not_found');
    return reply.send(userResource(account, membership, req));
  });

  app.post('/:orgId/Users', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    const body = req.body || {};
    const userName = typeof body.userName === 'string' ? body.userName.trim() : '';
    if (!userName || userName.length > 255 || CONTROL_CHARS.test(userName)) {
      return scimError(reply, 400, 'userName is required.', 'invalidValue');
    }
    const roleReq = extractRequestedRole(body);
    if (roleReq.error) return scimError(reply, 400, roleReq.error, 'invalidValue');
    const role = roleReq.provided ? roleReq.role : 'member';
    const expiryReq = parseScimExpiry(body);
    if (expiryReq.error) return scimError(reply, 400, expiryReq.error, 'invalidValue');
    let expiresAt = null;
    if (role === 'temporary_member') {
      expiresAt = expiryReq.provided ? expiryReq.expiresAt : new Date(Date.now() + TEMP_DEFAULT_DAYS * 24 * 60 * 60 * 1000);
    }
    const active = body.active === undefined ? true : body.active;
    if (typeof active !== 'boolean') return scimError(reply, 400, 'active must be a boolean.', 'invalidValue');

    let account = await findAccountByUserName(userName);
    if (!account) {
      const created = await createMinimalAccount(userName, firstEmailValue(body));
      if (created.error) return scimError(reply, 400, created.error, 'invalidValue');
      account = created.account;
    }
    const existing = await findMembership(orgId, account.id);
    if (existing) {
      return scimError(reply, 409, 'An organization member with this userName already exists.', 'uniqueness');
    }
    // Explicit SCIM re-provisioning (POST active:true) lifts a prior deprovision.
    if (active !== false) await clearScimDeprovisioned(orgId, account.id);
    await OrgMember.create({ orgId, accountId: account.id, role, expiresAt, createdAt: new Date() });
    await ensureDefaultOrgWorkspaceMembership(account.id, orgId, 'editor');
    const resource = userResource(account, { role, expiresAt, createdAt: new Date() }, req, { active });
    if (active === false) {
      await deprovisionOrgAccount(orgId, account.id);
    }
    audit(req, 'scim_user_created', { targetUserId: account.id, role });
    return reply.status(201).send(resource);
  });

  app.put('/:orgId/Users/:id', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    const account = await Account.findById(req.params.id).lean();
    if (!account) return scimError(reply, 404, 'User not found.', 'not_found');
    const membership = await findMembership(orgId, account.id);
    if (!membership) return scimError(reply, 404, 'User not found.', 'not_found');
    if (membership.role === 'owner') {
      return scimError(reply, 403, 'Organization owners cannot be modified through SCIM.', 'owner_cannot_be_modified');
    }
    const body = req.body || {};
    if (body.userName !== undefined) {
      if (typeof body.userName !== 'string' || !body.userName.trim() || body.userName.length > 255 || CONTROL_CHARS.test(body.userName)) {
        return scimError(reply, 400, 'Invalid userName.', 'invalidValue');
      }
    }
    const roleReq = extractRequestedRole(body);
    if (roleReq.error) return scimError(reply, 400, roleReq.error, 'invalidValue');
    const role = roleReq.provided ? roleReq.role : membership.role;
    if (!SCIM_ROLES.has(role)) {
      return scimError(reply, 400, `Unsupported role: ${role}`, 'invalidValue');
    }
    const expiryReq = parseScimExpiry(body);
    if (expiryReq.error) return scimError(reply, 400, expiryReq.error, 'invalidValue');
    let expiresAt = null;
    if (role === 'temporary_member') {
      if (expiryReq.provided) expiresAt = expiryReq.expiresAt;
      else if (membership.role === 'temporary_member' && membership.expiresAt) expiresAt = membership.expiresAt;
      else expiresAt = new Date(Date.now() + TEMP_DEFAULT_DAYS * 24 * 60 * 60 * 1000);
    }
    const active = body.active === undefined ? true : body.active;
    if (typeof active !== 'boolean') return scimError(reply, 400, 'active must be a boolean.', 'invalidValue');

    let nextUserName = account.username;
    if (typeof body.userName === 'string' && body.userName.trim() && body.userName.trim() !== account.username) {
      nextUserName = body.userName.trim();
      await Account.updateOne({ _id: account.id }, { $set: { username: nextUserName } });
    }
    const resourceAccount = { ...account, username: nextUserName };
    if (active === false) {
      await deprovisionOrgAccount(orgId, account.id);
      audit(req, 'scim_user_updated', { targetUserId: account.id, active: false });
      return reply.send(userResource(resourceAccount, { role, expiresAt, createdAt: membership.createdAt }, req, { active: false }));
    }
    await OrgMember.updateOne(
      { orgId, accountId: account.id },
      { $set: { role, expiresAt: role === 'temporary_member' ? expiresAt : null } }
    );
    audit(req, 'scim_user_updated', { targetUserId: account.id, role });
    return reply.send(userResource(resourceAccount, { role, expiresAt, createdAt: membership.createdAt }, req));
  });

  app.patch('/:orgId/Users/:id', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    const account = await Account.findById(req.params.id).lean();
    if (!account) return scimError(reply, 404, 'User not found.', 'not_found');
    const membership = await findMembership(orgId, account.id);
    if (!membership) return scimError(reply, 404, 'User not found.', 'not_found');
    if (membership.role === 'owner') {
      return scimError(reply, 403, 'Organization owners cannot be modified through SCIM.', 'owner_cannot_be_modified');
    }
    const parsedOps = parsePatchOps(req.body || {});
    if (parsedOps.error) return scimError(reply, 400, parsedOps.error, 'invalidSyntax');
    const state = {
      active: true,
      userName: account.username,
      role: membership.role,
      expiresAt: membership.expiresAt ?? null,
    };
    const opError = setRoleFromOperations(state, parsedOps.ops);
    if (opError) return scimError(reply, 400, opError, 'invalidValue');
    if (state.role !== 'temporary_member') state.expiresAt = null;
    else if (!state.expiresAt) {
      state.expiresAt = membership.role === 'temporary_member' && membership.expiresAt
        ? membership.expiresAt
        : new Date(Date.now() + TEMP_DEFAULT_DAYS * 24 * 60 * 60 * 1000);
    }
    if (state.userName !== account.username) {
      await Account.updateOne({ _id: account.id }, { $set: { username: state.userName } });
    }
    const resourceAccount = { ...account, username: state.userName };
    if (state.active === false) {
      await deprovisionOrgAccount(orgId, account.id);
      audit(req, 'scim_user_updated', { targetUserId: account.id, active: false });
      return reply.send(userResource(resourceAccount, { role: state.role, expiresAt: state.expiresAt, createdAt: membership.createdAt }, req, { active: false }));
    }
    await OrgMember.updateOne(
      { orgId, accountId: account.id },
      { $set: { role: state.role, expiresAt: state.role === 'temporary_member' ? state.expiresAt : null } }
    );
    audit(req, 'scim_user_updated', { targetUserId: account.id, role: state.role });
    return reply.send(userResource(resourceAccount, { role: state.role, expiresAt: state.expiresAt, createdAt: membership.createdAt }, req));
  });

  app.delete('/:orgId/Users/:id', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    const account = await Account.findById(req.params.id).lean();
    if (!account) return scimError(reply, 404, 'User not found.', 'not_found');
    const membership = await findMembership(orgId, account.id);
    if (!membership) return scimError(reply, 404, 'User not found.', 'not_found');
    if (membership.role === 'owner') {
      return scimError(reply, 403, 'Organization owners cannot be removed through SCIM.', 'owner_cannot_be_modified');
    }
    await deprovisionOrgAccount(orgId, account.id);
    audit(req, 'scim_user_deleted', { targetUserId: account.id });
    return reply.status(204).send();
  });

  // ---- Groups ----

  app.get('/:orgId/Groups', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    const { rows } = await query('SELECT * FROM scim_groups WHERE org_id = $1 ORDER BY created_at ASC, id ASC', [orgId]);
    let groups = rows.map(groupFromRow);
    const filter = req.query?.filter;
    if (filter !== undefined && filter !== '') {
      const m = String(filter).trim().match(/^(displayName|externalId)\s+eq\s+(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\s]+))$/i);
      if (!m) return scimError(reply, 400, 'Unsupported filter.', 'invalidFilter');
      const attr = m[1].toLowerCase();
      const rawVal = m[2] ?? m[3] ?? m[4] ?? '';
      const value = m[2] !== undefined ? rawVal.replace(/\\(.)/g, '$1') : rawVal;
      groups = groups.filter((g) => (attr === 'displayname' ? g.displayName : g.externalId) === value);
    }
    const totalResults = groups.length;
    const startIndexRaw = parseInt(req.query?.startIndex ?? '1', 10);
    const startIndex = Number.isFinite(startIndexRaw) && startIndexRaw > 0 ? startIndexRaw : 1;
    const countRaw = parseInt(req.query?.count ?? '200', 10);
    const count = Number.isFinite(countRaw) && countRaw >= 0 ? Math.min(countRaw, 200) : 200;
    groups = groups.slice(startIndex - 1, startIndex - 1 + count);
    const resources = [];
    for (const g of groups) {
      resources.push(groupResource(g, await loadGroupMemberIds(g.id), req));
    }
    return reply.send(listResponse(resources, totalResults, startIndex));
  });

  app.get('/:orgId/Groups/:id', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const group = await loadGroupRow(req.scimOrgId, req.params.id);
    if (!group) return scimError(reply, 404, 'Group not found.', 'not_found');
    const members = await loadGroupMemberIds(group.id);
    return reply.send(groupResource(group, members, req));
  });

  app.post('/:orgId/Groups', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    const body = req.body || {};
    if (typeof body.displayName !== 'string' || !body.displayName.trim() || body.displayName.length > 255 || CONTROL_CHARS.test(body.displayName)) {
      return scimError(reply, 400, 'displayName is required.', 'invalidValue');
    }
    const displayName = body.displayName.trim();
    let externalId = null;
    if (body.externalId !== undefined && body.externalId !== null && body.externalId !== '') {
      if (typeof body.externalId !== 'string' || body.externalId.length > 255 || CONTROL_CHARS.test(body.externalId)) {
        return scimError(reply, 400, 'Invalid externalId.', 'invalidValue');
      }
      externalId = body.externalId;
    }
    const membersParsed = parseGroupMembersInput(body.members);
    if (membersParsed.error) return scimError(reply, 400, membersParsed.error, 'invalidValue');
    const memberError = await validateOrgMembers(orgId, membersParsed.members);
    if (memberError) return scimError(reply, 400, memberError, 'invalidValue');
    const mapping = extractGroupMapping(body);
    const wsParsed = await validateWorkspaceId(orgId, mapping.workspaceId);
    if (wsParsed.error) return scimError(reply, 400, wsParsed.error, 'invalidValue');
    const roleParsed = validateGroupRole(mapping.role);
    if (roleParsed.error) return scimError(reply, 400, roleParsed.error, 'invalidValue');
    const workspaceId = wsParsed.provided ? wsParsed.workspaceId : null;
    const role = roleParsed.provided ? roleParsed.role : 'viewer';
    const id = crypto.randomUUID();
    const now = new Date();
    await transaction(async (client) => {
      await client.query(
        `INSERT INTO scim_groups (id, org_id, display_name, external_id, workspace_id, role, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$7)`,
        [id, orgId, displayName, externalId, workspaceId, role, now]
      );
      for (const accountId of membersParsed.members) {
        await client.query(
          'INSERT INTO scim_group_members (group_id, account_id) VALUES ($1,$2) ON CONFLICT DO NOTHING',
          [id, accountId]
        );
      }
      await reconcileGroupChange(client, {
        oldWorkspaceId: null,
        oldMemberIds: [],
        newWorkspaceId: workspaceId,
        newRole: role,
        newMemberIds: membersParsed.members,
      });
    });
    const group = await loadGroupRow(orgId, id);
    audit(req, 'scim_group_created', { groupId: id, workspaceId, role });
    return reply.status(201).send(groupResource(group, membersParsed.members, req));
  });

  app.put('/:orgId/Groups/:id', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    const existing = await loadGroupRow(orgId, req.params.id);
    if (!existing) return scimError(reply, 404, 'Group not found.', 'not_found');
    const body = req.body || {};
    if (typeof body.displayName !== 'string' || !body.displayName.trim() || body.displayName.length > 255 || CONTROL_CHARS.test(body.displayName)) {
      return scimError(reply, 400, 'displayName is required.', 'invalidValue');
    }
    let externalId = null;
    if (body.externalId !== undefined && body.externalId !== null && body.externalId !== '') {
      if (typeof body.externalId !== 'string' || body.externalId.length > 255 || CONTROL_CHARS.test(body.externalId)) {
        return scimError(reply, 400, 'Invalid externalId.', 'invalidValue');
      }
      externalId = body.externalId;
    }
    const membersParsed = parseGroupMembersInput(body.members);
    if (membersParsed.error) return scimError(reply, 400, membersParsed.error, 'invalidValue');
    const memberError = await validateOrgMembers(orgId, membersParsed.members);
    if (memberError) return scimError(reply, 400, memberError, 'invalidValue');
    const mapping = extractGroupMapping(body);
    const wsParsed = await validateWorkspaceId(orgId, mapping.workspaceId === undefined ? null : mapping.workspaceId);
    if (wsParsed.error) return scimError(reply, 400, wsParsed.error, 'invalidValue');
    const roleParsed = validateGroupRole(mapping.role === undefined ? 'viewer' : mapping.role);
    if (roleParsed.error) return scimError(reply, 400, roleParsed.error, 'invalidValue');
    const next = {
      displayName: body.displayName.trim(),
      externalId,
      workspaceId: wsParsed.workspaceId,
      role: roleParsed.role,
      members: membersParsed.members,
    };
    const outcome = await updateGroupRecord(orgId, existing.id, next);
    if (outcome.status === 404) return scimError(reply, 404, 'Group not found.', 'not_found');
    audit(req, 'scim_group_updated', { groupId: existing.id, workspaceId: next.workspaceId, role: next.role });
    return reply.send(groupResource(outcome.group, outcome.members, req));
  });

  app.patch('/:orgId/Groups/:id', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    const existing = await loadGroupRow(orgId, req.params.id);
    if (!existing) return scimError(reply, 404, 'Group not found.', 'not_found');
    const parsedOps = parseGroupPatchOps(req.body || {});
    if (parsedOps.error) return scimError(reply, 400, parsedOps.error, 'invalidSyntax');
    const existingMembers = await loadGroupMemberIds(existing.id);
    const state = {
      displayName: existing.displayName,
      externalId: existing.externalId,
      workspaceIdInput: existing.workspaceId,
      roleInput: existing.role,
      members: [...existingMembers],
    };
    const opError = applyGroupPatchOps(state, parsedOps.ops);
    if (opError) return scimError(reply, 400, opError, 'invalidValue');
    const wsParsed = await validateWorkspaceId(orgId, state.workspaceIdInput);
    if (wsParsed.error) return scimError(reply, 400, wsParsed.error, 'invalidValue');
    const roleParsed = validateGroupRole(state.roleInput);
    if (roleParsed.error) return scimError(reply, 400, roleParsed.error, 'invalidValue');
    const memberError = await validateOrgMembers(orgId, state.members);
    if (memberError) return scimError(reply, 400, memberError, 'invalidValue');
    const next = {
      displayName: state.displayName,
      externalId: state.externalId,
      workspaceId: wsParsed.workspaceId,
      role: roleParsed.role,
      members: [...new Set(state.members)],
    };
    const outcome = await updateGroupRecord(orgId, existing.id, next);
    if (outcome.status === 404) return scimError(reply, 404, 'Group not found.', 'not_found');
    audit(req, 'scim_group_updated', { groupId: existing.id, workspaceId: next.workspaceId, role: next.role });
    return reply.send(groupResource(outcome.group, outcome.members, req));
  });

  app.delete('/:orgId/Groups/:id', {
    ...scimRouteOptions,
  }, async (req, reply) => {
    const orgId = req.scimOrgId;
    let deleted = false;
    await transaction(async (client) => {
      const currentRes = await client.query('SELECT * FROM scim_groups WHERE org_id = $1 AND id = $2 FOR UPDATE', [orgId, req.params.id]);
      if (currentRes.rowCount === 0) return;
      const group = groupFromRow(currentRes.rows[0]);
      const members = await loadGroupMemberIds(group.id, client);
      if (group.workspaceId) {
        await removeWorkspaceAccess(client, group.workspaceId, members);
      }
      await client.query('DELETE FROM scim_groups WHERE org_id = $1 AND id = $2', [orgId, group.id]);
      deleted = true;
      req.scimDeletedGroupId = group.id;
    });
    if (!deleted) return scimError(reply, 404, 'Group not found.', 'not_found');
    audit(req, 'scim_group_deleted', { groupId: req.params.id });
    return reply.status(204).send();
  });
}

module.exports = scimRoutes;

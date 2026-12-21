'use strict';

const { query } = require('../db/postgres');
const { noteWorkspaceId } = require('./note-access');
const { isPlainObject, toIso } = require('./values');

const SCOPE_TYPES = new Set(['org', 'workspace']);
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\x00-\x1F\x7F]/;

// Non-secret, admin-managed settings only. Keys are dotted so the client can
// expose them verbatim without a second registry. `stricter` is the boolean
// value that wins when org and workspace disagree (false = deny, true = require).
const POLICY_SCHEMA = Object.freeze({
  'branding.workspaceName': Object.freeze({ type: 'string', default: null }),
  'branding.organizationName': Object.freeze({ type: 'string', default: null }),
  'collaboration.allowPublicLinks': Object.freeze({ type: 'boolean', default: true, stricter: false }),
  // Note-level collaboration invitations are the Guest model; false rejects them.
  'collaboration.allowGuests': Object.freeze({ type: 'boolean', default: true, stricter: false }),
  // Off is the stricter value: only owners/admins invite unless a workspace or
  // org explicitly enables member invites. Viewers can never invite.
  'collaboration.membersCanInvite': Object.freeze({ type: 'boolean', default: false, stricter: false }),
  'collaboration.requireInviteApproval': Object.freeze({ type: 'boolean', default: false, stricter: true }),
  'security.allowExport': Object.freeze({ type: 'boolean', default: true, stricter: false }),
  'security.requireSso': Object.freeze({ type: 'boolean', default: false, stricter: true }),
  // Restricting workspace creation is the stricter value: org true cannot be
  // weakened by a workspace false.
  'workspace.limitCreationToOwners': Object.freeze({ type: 'boolean', default: false, stricter: true }),
});
const POLICY_KEYS = Object.keys(POLICY_SCHEMA).sort();

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

// Validate an admin-supplied policy. Returns normalized { values, locked } or
// { ok: false, error }. Errors name keys/types, never values.
function validatePolicy(input = {}) {
  if (!isPlainObject(input)) {
    return { ok: false, error: 'Policy payload must be an object.' };
  }
  if (!isPlainObject(input.policy)) {
    return { ok: false, error: 'policy must be an object.' };
  }
  const rawPolicy = input.policy;
  const rawLocked = input.locked === undefined ? [] : input.locked;
  if (!Array.isArray(rawLocked)) {
    return { ok: false, error: 'locked must be an array of policy keys.' };
  }

  const values = {};
  for (const key of Object.keys(rawPolicy)) {
    const schema = POLICY_SCHEMA[key];
    if (!schema) {
      return { ok: false, error: `Unsupported policy key: ${String(key).slice(0, 64)}` };
    }
    const value = rawPolicy[key];
    if (schema.type === 'string') {
      if (typeof value !== 'string') {
        return { ok: false, error: `${key} must be a string.` };
      }
      const trimmed = value.trim();
      if (!trimmed || trimmed.length > 100 || CONTROL_CHARS.test(trimmed)) {
        return { ok: false, error: `${key} must be 1-100 characters without control characters.` };
      }
      values[key] = trimmed;
    } else if (schema.type === 'boolean') {
      if (typeof value !== 'boolean') {
        return { ok: false, error: `${key} must be a boolean.` };
      }
      values[key] = value;
    }
  }

  const lockedSet = new Set();
  for (const key of rawLocked) {
    if (typeof key !== 'string' || !hasOwn(POLICY_SCHEMA, key)) {
      return { ok: false, error: `locked contains an unsupported policy key: ${String(key).slice(0, 64)}` };
    }
    if (lockedSet.has(key)) {
      return { ok: false, error: `locked contains duplicate key: ${key}` };
    }
    if (!hasOwn(values, key)) {
      return { ok: false, error: `locked key must also be present in policy: ${key}` };
    }
    lockedSet.add(key);
  }

  const normalizedValues = {};
  for (const key of POLICY_KEYS) {
    if (hasOwn(values, key)) normalizedValues[key] = values[key];
  }
  const locked = [...lockedSet].sort();
  return { ok: true, values: normalizedValues, locked };
}

// Defensive read of the stored JSONB document ({ values, locked }). Any key or
// shape that no longer matches the allowlist is dropped instead of trusted.
function parseStoredPolicy(raw) {
  const values = {};
  const locked = [];
  if (!isPlainObject(raw)) return { values, locked };
  const rawValues = isPlainObject(raw.values) ? raw.values : {};
  for (const key of POLICY_KEYS) {
    if (!hasOwn(rawValues, key)) continue;
    const checked = validatePolicy({ policy: { [key]: rawValues[key] }, locked: [] });
    if (checked.ok) values[key] = checked.values[key];
  }
  if (Array.isArray(raw.locked)) {
    for (const key of raw.locked) {
      if (typeof key === 'string' && hasOwn(values, key) && !locked.includes(key)) locked.push(key);
    }
  }
  locked.sort();
  return { values, locked };
}

// Merge org -> workspace. Org locks are enforced verbatim; unlocked booleans
// take the stricter value; unlocked strings are overridden by the workspace.
function computeEffectivePolicy(orgRaw, workspaceRaw) {
  const org = parseStoredPolicy(orgRaw);
  const workspace = parseStoredPolicy(workspaceRaw);
  const effective = {};

  for (const key of POLICY_KEYS) {
    const schema = POLICY_SCHEMA[key];
    const hasOrg = hasOwn(org.values, key);
    const hasWorkspace = hasOwn(workspace.values, key);
    const orgLocked = hasOrg && org.locked.includes(key);
    const workspaceLocked = hasWorkspace && workspace.locked.includes(key);

    if (hasOrg && orgLocked) {
      effective[key] = { value: org.values[key], locked: true, source: 'org' };
      continue;
    }

    if (hasOrg && hasWorkspace) {
      if (schema.type === 'boolean') {
        const orgStricter = org.values[key] === schema.stricter;
        const workspaceStricter = workspace.values[key] === schema.stricter;
        if (orgStricter && !workspaceStricter) {
          effective[key] = { value: org.values[key], locked: false, source: 'org' };
          continue;
        }
      }
      effective[key] = { value: workspace.values[key], locked: workspaceLocked, source: 'workspace' };
      continue;
    }

    if (hasOrg) {
      effective[key] = { value: org.values[key], locked: false, source: 'org' };
      continue;
    }
    if (hasWorkspace) {
      effective[key] = { value: workspace.values[key], locked: workspaceLocked, source: 'workspace' };
      continue;
    }
    effective[key] = { value: schema.default, locked: false, source: 'default' };
  }

  return effective;
}

function changedPolicyKeys(previousRaw, nextRaw) {
  const previous = parseStoredPolicy(previousRaw);
  const next = parseStoredPolicy(nextRaw);
  const changed = [];
  for (const key of POLICY_KEYS) {
    const hadPrev = hasOwn(previous.values, key);
    const hasNext = hasOwn(next.values, key);
    if (!hadPrev && !hasNext) continue;
    if (!hadPrev || !hasNext) {
      changed.push(key);
      continue;
    }
    const prevLocked = previous.locked.includes(key);
    const nextLocked = next.locked.includes(key);
    if (previous.values[key] !== next.values[key] || prevLocked !== nextLocked) {
      changed.push(key);
    }
  }
  return changed;
}

async function getPolicyRecord(scopeType, scopeId) {
  if (!SCOPE_TYPES.has(scopeType)) throw new TypeError('Invalid policy scope type');
  const { rows } = await query(
    'SELECT policy, revision, updated_at FROM scope_policies WHERE scope_type = $1 AND scope_id = $2',
    [scopeType, scopeId]
  );
  const row = rows[0];
  if (!row) {
    return { stored: { values: {}, locked: [] }, revision: 0, updatedAt: null };
  }
  return {
    stored: parseStoredPolicy(row.policy),
    revision: row.revision,
    updatedAt: toIso(row.updated_at),
  };
}

function toPolicyResponse(record) {
  return {
    policy: record.stored.values,
    locked: record.stored.locked,
    revision: record.revision,
    updatedAt: record.updatedAt,
  };
}

async function getPolicyResponse(scopeType, scopeId) {
  return toPolicyResponse(await getPolicyRecord(scopeType, scopeId));
}

// Runtime enforcement helpers. Every lookup goes through computeEffectivePolicy
// so an org lock always wins over workspace overrides and a missing record
// falls back to the schema defaults (permissive unless an admin opted out).
function policyValue(effective, key) {
  const entry = effective && effective[key];
  if (entry && typeof entry === 'object' && hasOwn(entry, 'value')) return entry.value;
  return hasOwn(POLICY_SCHEMA, key) ? POLICY_SCHEMA[key].default : null;
}

function policyForbidden(reply, message = 'This action is disabled by organization policy.') {
  return reply.status(403).send({ error: 'policy_forbidden', message });
}

function ssoRequired(reply, message = 'This account or workspace requires single sign-on. Sign in with SSO to continue.') {
  return reply.status(403).send({ error: 'sso_required', message });
}

function isSsoAuthMethod(method) {
  return method === 'sso';
}

// An account is subject to requireSso when it belongs to an org whose own
// policy requires SSO, or when it owns/is a member of a workspace whose
// effective policy (org merge included) requires SSO. Using the shared merge
// keeps org locks and stricter-wins semantics identical to every other policy
// consumer.
async function accountRequiresSso(accountId) {
  if (!accountId) return false;
  // Cheap global check: most deployments never opt into requireSso, so avoid
  // two membership joins on every authenticated request.
  const { rows: active } = await query(
    `SELECT 1 FROM scope_policies
      WHERE policy->'values'->>'security.requireSso' = 'true'
      LIMIT 1`
  );
  if (!active[0]) return false;

  const { rows: orgRows } = await query(
    `SELECT om.org_id, sp.policy
       FROM org_members om
       LEFT JOIN scope_policies sp
         ON sp.scope_type = 'org' AND sp.scope_id = om.org_id
      WHERE om.account_id = $1
        AND (om.role <> 'temporary_member' OR om.expires_at IS NULL OR om.expires_at > NOW())`,
    [accountId]
  );
  for (const row of orgRows) {
    const effective = computeEffectivePolicy(row.policy, null);
    if (policyValue(effective, 'security.requireSso') === true) return true;
  }

  const { rows: wsRows } = await query(
    `SELECT w.id, w.org_id, wsp.policy AS workspace_policy, osp.policy AS org_policy
       FROM workspaces w
       LEFT JOIN workspace_members m
         ON m.workspace_id = w.id AND m.account_id = $1
       LEFT JOIN scope_policies wsp
         ON wsp.scope_type = 'workspace' AND wsp.scope_id = w.id
       LEFT JOIN scope_policies osp
         ON osp.scope_type = 'org' AND osp.scope_id = w.org_id
      WHERE w.owner_id = $1 OR m.account_id IS NOT NULL`,
    [accountId]
  );
  for (const row of wsRows) {
    const effective = computeEffectivePolicy(row.org_policy, row.workspace_policy);
    if (policyValue(effective, 'security.requireSso') === true) return true;
  }
  return false;
}

async function orgRequiresSso(orgId) {
  if (!orgId) return false;
  const effective = await getEffectivePolicyForOrg(orgId);
  return policyValue(effective, 'security.requireSso') === true;
}

async function workspaceRequiresSso(workspaceId, workspace = null) {
  if (!workspaceId && !workspace?.id) return false;
  const effective = await getEffectivePolicyForWorkspace(workspaceId, workspace);
  return policyValue(effective, 'security.requireSso') === true;
}

// Policy/config routes are the bootstrap path: an owner/admin must be able to
// inspect policy, configure SSO, or disable requireSso even when the only
// credential they currently hold predates the policy.
function isSsoBootstrapRoute(pathname, method = 'GET') {
  const path = String(pathname || '').split('?')[0];
  const verb = String(method || 'GET').toUpperCase();
  if (path === '/auth/logout' || path === '/auth/revoke-legacy') return true;
  if (path === '/auth/sessions' || path.startsWith('/auth/sessions/')) return true;
  if (/^\/organizations\/[^/]+\/(policy|effective-policy)$/.test(path)) return true;
  if (/^\/organizations\/[^/]+\/sso(?:\/[^/]+)?$/.test(path)) return true;
  if (/^\/workspaces\/[^/]+\/(policy|effective-policy)$/.test(path)) return true;
  if (/^\/workspaces\/[^/]+\/sso(?:\/[^/]+)?$/.test(path)) return true;
  // Narrow org administration bootstrap: these paths are guarded by
  // requireOrgAdmin/requireOrgPeopleAdmin/requireOrgOwner (or are owner-only
  // policy/SSO above), so allowing them under requireSso cannot grant a plain
  // member extra data.
  if (verb === 'GET' && /^\/organizations\/[^/]+\/workspace-access$/.test(path)) return true;
  if (verb !== 'GET' && /^\/organizations\/[^/]+\/members(?:\/[^/]+)?$/.test(path)) return true;
  if ((verb === 'PUT' || verb === 'DELETE') && /^\/organizations\/[^/]+\/workspaces\/[^/]+\/members\/[^/]+$/.test(path)) return true;
  if (/^\/organizations\/[^/]+\/invite(?:\/[^/]+(?:\/approve)?)?$/.test(path)) return true;
  return false;
}

async function enforceSsoForOrg(req, reply, orgId) {
  if (req?.ssoBootstrapRoute || isSsoAuthMethod(req?.authMethod)) return true;
  if (await orgRequiresSso(orgId)) {
    ssoRequired(reply);
    return false;
  }
  return true;
}

async function enforceSsoForWorkspace(req, reply, workspaceId, workspace = null) {
  if (req?.ssoBootstrapRoute || isSsoAuthMethod(req?.authMethod)) return true;
  if (await workspaceRequiresSso(workspaceId, workspace)) {
    ssoRequired(reply);
    return false;
  }
  return true;
}

async function enforceSsoForNote(req, reply, noteId, fallbackWorkspaceId = null) {
  if (req?.ssoBootstrapRoute || isSsoAuthMethod(req?.authMethod)) return true;
  const effective = await getEffectivePolicyForNote(noteId, fallbackWorkspaceId);
  if (policyValue(effective, 'security.requireSso') === true) {
    ssoRequired(reply);
    return false;
  }
  return true;
}

async function getEffectivePolicyForOrg(orgId) {
  if (!orgId) return computeEffectivePolicy(null, null);
  const orgRecord = await getPolicyRecord('org', orgId);
  return computeEffectivePolicy(orgRecord.stored, null);
}

async function getEffectivePolicyForWorkspace(workspaceId, workspace = null) {
  if (!workspaceId && !workspace?.id) return computeEffectivePolicy(null, null);
  let ws = workspace;
  if (!ws) {
    const { rows } = await query('SELECT id, org_id FROM workspaces WHERE id = $1', [workspaceId]);
    if (!rows[0]) return computeEffectivePolicy(null, null);
    ws = { id: rows[0].id, orgId: rows[0].org_id };
  }
  const id = ws.id ?? workspaceId;
  const orgId = ws.orgId ?? ws.org_id ?? null;
  const [orgRecord, workspaceRecord] = await Promise.all([
    orgId ? getPolicyRecord('org', orgId) : Promise.resolve(null),
    getPolicyRecord('workspace', id),
  ]);
  return computeEffectivePolicy(orgRecord?.stored ?? null, workspaceRecord.stored);
}

// A note's policy scope comes from the workspace that owns it (journal,
// snapshot, or invitation row); an unpushed note falls back to the workspace
// the caller named when bootstrapping it.
async function getEffectivePolicyForNote(noteId, fallbackWorkspaceId = null) {
  const workspaceId = (await noteWorkspaceId(noteId)) || fallbackWorkspaceId || null;
  if (!workspaceId) return computeEffectivePolicy(null, null);
  return getEffectivePolicyForWorkspace(workspaceId);
}

// Account export bundles every object under the caller's storage prefix, which
// can include data from any org or workspace they belong to. Deny if any
// applicable effective policy disables export; unlocked workspace overrides
// cannot weaken an org restriction because the merge applies the stricter value.
async function isAccountExportAllowed(accountId) {
  const [{ rows: orgRows }, { rows: wsRows }] = await Promise.all([
    query("SELECT org_id FROM org_members WHERE account_id = $1 AND (role <> 'temporary_member' OR expires_at IS NULL OR expires_at > NOW())", [accountId]),
    query(
      `SELECT DISTINCT w.id, w.org_id
         FROM workspaces w
         LEFT JOIN workspace_members m
           ON m.workspace_id = w.id AND m.account_id = $1
        WHERE w.owner_id = $1 OR m.account_id IS NOT NULL`,
      [accountId]
    ),
  ]);

  const orgIds = [...new Set([
    ...orgRows.map((r) => r.org_id),
    ...wsRows.map((r) => r.org_id).filter(Boolean),
  ])];
  const orgRecords = new Map();
  await Promise.all(orgIds.map(async (orgId) => {
    orgRecords.set(orgId, await getPolicyRecord('org', orgId));
  }));

  for (const row of orgRows) {
    const effective = computeEffectivePolicy(orgRecords.get(row.org_id)?.stored ?? null, null);
    if (policyValue(effective, 'security.allowExport') === false) return false;
  }

  const workspaceRecords = await Promise.all(
    wsRows.map((ws) => getPolicyRecord('workspace', ws.id))
  );
  for (let i = 0; i < wsRows.length; i += 1) {
    const ws = wsRows[i];
    const orgStored = ws.org_id ? orgRecords.get(ws.org_id)?.stored ?? null : null;
    const effective = computeEffectivePolicy(orgStored, workspaceRecords[i].stored);
    if (policyValue(effective, 'security.allowExport') === false) return false;
  }
  return true;
}

// Atomic optimistic-concurrency write. A matching expected revision increments
// revision in place; any mismatch (including a racing first insert) writes
// nothing and reports the current revision so the caller can return 409.
async function persistPolicy(scopeType, scopeId, { expectedRevision, values, locked, updatedBy }) {
  if (!SCOPE_TYPES.has(scopeType)) throw new TypeError('Invalid policy scope type');
  const doc = JSON.stringify({ values, locked });
  const now = new Date();
  let rows;

  if (expectedRevision === 0) {
    const result = await query(
      `INSERT INTO scope_policies (scope_type, scope_id, policy, revision, updated_by, updated_at)
       VALUES ($1, $2, $3::jsonb, 1, $4, $5)
       ON CONFLICT (scope_type, scope_id) DO NOTHING
       RETURNING revision, updated_at`,
      [scopeType, scopeId, doc, updatedBy, now]
    );
    rows = result.rows;
  } else {
    const result = await query(
      `UPDATE scope_policies
          SET policy = $3::jsonb,
              revision = revision + 1,
              updated_by = $4,
              updated_at = $5
        WHERE scope_type = $1 AND scope_id = $2 AND revision = $6
        RETURNING revision, updated_at`,
      [scopeType, scopeId, doc, updatedBy, now, expectedRevision]
    );
    rows = result.rows;
  }

  if (rows[0]) {
    return { ok: true, revision: rows[0].revision, updatedAt: toIso(rows[0].updated_at) };
  }

  const { rows: current } = await query(
    'SELECT revision FROM scope_policies WHERE scope_type = $1 AND scope_id = $2',
    [scopeType, scopeId]
  );
  return { ok: false, conflict: true, revision: current[0]?.revision ?? 0 };
}

module.exports = {
  POLICY_SCHEMA,
  POLICY_KEYS,
  validatePolicy,
  parseStoredPolicy,
  computeEffectivePolicy,
  changedPolicyKeys,
  getPolicyRecord,
  getPolicyResponse,
  persistPolicy,
  toPolicyResponse,
  policyValue,
  policyForbidden,
  ssoRequired,
  isSsoAuthMethod,
  accountRequiresSso,
  orgRequiresSso,
  workspaceRequiresSso,
  isSsoBootstrapRoute,
  enforceSsoForOrg,
  enforceSsoForWorkspace,
  enforceSsoForNote,
  getEffectivePolicyForOrg,
  getEffectivePolicyForWorkspace,
  getEffectivePolicyForNote,
  isAccountExportAllowed,
};

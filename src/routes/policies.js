'use strict';

const { Workspace, WorkspaceMember } = require('../models');
const { requireOrgMember, requireOrgPermission } = require('../middleware/org');
const { audit } = require('../lib/audit');
const {
  changedPolicyKeys,
  getEffectivePolicyForOrg,
  getEffectivePolicyForWorkspace,
  getPolicyRecord,
  getPolicyResponse,
  persistPolicy,
  validatePolicy,
} = require('../lib/policy');
const { isPlainObject } = require('../lib/values');

// 8KB keeps policy writes small; values are a handful of non-secret admin
// settings, never note content or key material.
const POLICY_BODY_LIMIT = parseInt(process.env.POLICY_BODY_LIMIT_BYTES ?? '8192', 10);

const policyRouteOptions = {
  config: {
    security: { public: false },
    rateLimit: {
      max: parseInt(process.env.POLICY_RATE_LIMIT_PER_MINUTE ?? '30', 10),
      timeWindow: '1 minute',
    },
  },
  bodyLimit: POLICY_BODY_LIMIT,
};

const PUT_FIELDS = new Set(['policy', 'locked', 'revision', 'reason']);

function parseRevisionValue(value) {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0 ? value : null;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    const unquoted = trimmed.startsWith('"') && trimmed.endsWith('"') ? trimmed.slice(1, -1) : trimmed;
    if (!/^\d+$/.test(unquoted)) return null;
    const parsed = Number(unquoted);
    return Number.isSafeInteger(parsed) ? parsed : null;
  }
  return null;
}

function parseIfMatchHeader(raw) {
  if (raw === undefined) return { provided: false };
  if (typeof raw !== 'string') return { invalid: true };
  let value = raw.trim();
  if (value.startsWith('W/')) value = value.slice(2).trim();
  const revision = parseRevisionValue(value);
  if (revision === null) return { invalid: true };
  return { provided: true, value: revision };
}

function parsePutRequest(req) {
  const body = req.body;
  if (!isPlainObject(body)) {
    return { ok: false, status: 400, error: 'validation_error', message: 'Request body must be an object.' };
  }
  for (const key of Object.keys(body)) {
    if (!PUT_FIELDS.has(key)) {
      return { ok: false, status: 400, error: 'validation_error', message: `Unsupported field: ${String(key).slice(0, 64)}` };
    }
  }

  const headerRevision = parseIfMatchHeader(req.headers['if-match']);
  if (headerRevision.invalid) {
    return { ok: false, status: 400, error: 'validation_error', message: 'If-Match must be a non-negative integer revision.' };
  }
  let bodyRevision;
  if (body.revision !== undefined) {
    bodyRevision = parseRevisionValue(body.revision);
    if (bodyRevision === null || typeof body.revision !== 'number') {
      return { ok: false, status: 400, error: 'validation_error', message: 'revision must be a non-negative integer.' };
    }
  }

  if (headerRevision.provided && bodyRevision !== undefined && headerRevision.value !== bodyRevision) {
    return { ok: false, status: 400, error: 'validation_error', message: 'revision and If-Match must match.' };
  }
  const expectedRevision = headerRevision.provided ? headerRevision.value : bodyRevision;
  if (expectedRevision === undefined) {
    return {
      ok: false,
      status: 400,
      error: 'revision_required',
      message: 'Provide the current revision in the revision field or If-Match header.',
    };
  }

  let reason;
  if (body.reason !== undefined) {
    if (typeof body.reason !== 'string') {
      return { ok: false, status: 400, error: 'validation_error', message: 'reason must be a string.' };
    }
    const trimmed = body.reason.trim();
    // eslint-disable-next-line no-control-regex
    if (trimmed.length > 200 || /[\x00-\x1F\x7F]/.test(trimmed)) {
      return { ok: false, status: 400, error: 'validation_error', message: 'reason must be at most 200 characters without control characters.' };
    }
    if (trimmed) reason = trimmed;
  }

  const validated = validatePolicy({ policy: body.policy, locked: body.locked });
  if (!validated.ok) {
    return { ok: false, status: 400, error: 'validation_error', message: validated.error };
  }

  return {
    ok: true,
    expectedRevision,
    values: validated.values,
    locked: validated.locked,
    reason,
  };
}

function revisionConflict(reply, revision) {
  return reply.status(409).send({
    error: 'revision_conflict',
    revision,
    message: 'Policy was modified by another request. Reload and retry.',
  });
}

async function writePolicy(req, reply, { scopeType, scopeId, action, workspaceId }) {
  const parsed = parsePutRequest(req);
  if (!parsed.ok) {
    return reply.status(parsed.status).send({ error: parsed.error, message: parsed.message });
  }

  const current = await getPolicyRecord(scopeType, scopeId);
  if (current.revision !== parsed.expectedRevision) {
    return revisionConflict(reply, current.revision);
  }

  const nextDoc = { values: parsed.values, locked: parsed.locked };
  const changedKeys = changedPolicyKeys(current.stored, nextDoc);
  const saved = await persistPolicy(scopeType, scopeId, {
    expectedRevision: parsed.expectedRevision,
    values: parsed.values,
    locked: parsed.locked,
    updatedBy: req.userId,
  });
  if (!saved.ok) return revisionConflict(reply, saved.revision);

  const meta = { scopeType, scopeId, changedKeys, revision: saved.revision };
  if (workspaceId) meta.workspaceId = workspaceId;
  // Audit records key names and revision only — never the policy values.
  if (parsed.reason) meta.reason = parsed.reason;
  audit(req, action, meta);
  req.log.info({ scopeType, scopeId, revision: saved.revision, changedKeys }, 'Scope policy updated');

  reply.header('ETag', `"${saved.revision}"`);
  return reply.send({
    policy: parsed.values,
    locked: parsed.locked,
    revision: saved.revision,
    updatedAt: saved.updatedAt,
  });
}

async function sendPolicy(reply, scopeType, scopeId) {
  const payload = await getPolicyResponse(scopeType, scopeId);
  reply.header('ETag', `"${payload.revision}"`);
  return reply.send(payload);
}

async function loadWorkspaceForPolicy(req, reply, { write }) {
  const workspace = await Workspace.findById(req.params.id, { id: 1, orgId: 1 }).lean();
  if (!workspace) {
    reply.status(404).send({ error: 'not_found' });
    return null;
  }
  const membership = await WorkspaceMember.findOne({
    workspaceId: workspace.id,
    accountId: req.userId,
  }).lean();
  if (!membership) {
    reply.status(403).send({ error: 'not_workspace_member' });
    return null;
  }
  if (write && !['owner', 'admin'].includes(membership.role)) {
    reply.status(403).send({
      error: 'insufficient_permissions',
      message: 'Only workspace owners or admins can update policy.',
    });
    return null;
  }
  return workspace;
}

async function policyRoutes(app) {
  await app.register(require('../middleware/auth'));

  app.get('/organizations/:id/policy', {
    ...policyRouteOptions,
    preHandler: [app.authenticate, requireOrgMember],
  }, async (req, reply) => sendPolicy(reply, 'org', req.orgId));

  app.put('/organizations/:id/policy', {
    ...policyRouteOptions,
    preHandler: [app.authenticate, requireOrgPermission('policies.manage')],
  }, async (req, reply) => writePolicy(req, reply, {
    scopeType: 'org',
    scopeId: req.orgId,
    action: 'org_policy_updated',
  }));

  app.get('/organizations/:id/effective-policy', {
    ...policyRouteOptions,
    preHandler: [app.authenticate, requireOrgMember],
  }, async (req, reply) => {
    const effective = await getEffectivePolicyForOrg(req.orgId);
    return reply.send({ policy: effective });
  });

  app.get('/workspaces/:id/policy', {
    ...policyRouteOptions,
    preHandler: [app.authenticate],
  }, async (req, reply) => {
    const workspace = await loadWorkspaceForPolicy(req, reply, { write: false });
    if (!workspace) return;
    return sendPolicy(reply, 'workspace', workspace.id);
  });

  app.put('/workspaces/:id/policy', {
    ...policyRouteOptions,
    preHandler: [app.authenticate],
  }, async (req, reply) => {
    const workspace = await loadWorkspaceForPolicy(req, reply, { write: true });
    if (!workspace) return;
    return writePolicy(req, reply, {
      scopeType: 'workspace',
      scopeId: workspace.id,
      action: 'workspace_policy_updated',
      workspaceId: workspace.id,
    });
  });

  app.get('/workspaces/:id/effective-policy', {
    ...policyRouteOptions,
    preHandler: [app.authenticate],
  }, async (req, reply) => {
    const workspace = await loadWorkspaceForPolicy(req, reply, { write: false });
    if (!workspace) return;
    // Merge only the org recorded on this workspace row, never a caller-supplied
    // org id, so one org's policy cannot leak into another org's workspace.
    const effective = await getEffectivePolicyForWorkspace(workspace.id, workspace);
    return reply.send({ policy: effective });
  });
}

module.exports = policyRoutes;

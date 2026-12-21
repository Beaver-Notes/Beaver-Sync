'use strict';

const crypto = require('crypto');
const { Organization, OrgMember, OrgSubscription, Workspace, WorkspaceMember, OrgKey, OrgInvite, Account, AuditLog } = require('../models');
const { validateEmoji, validateColor } = require('../lib/decoration');
const { createEmptyState } = require('../repositories/syncWorkspaceState');
const { requireOrgMember, requireOrgAdmin, requireOrgPeopleAdmin, requireOrgOwner, requireOrgPermission } = require('../middleware/org');
const { orderEnvelopes, selectScalarEnvelope, markRotationNeeded, removeMemberKeyMaterial } = require('../repositories/workspaceKeys');
const { VALID_PLANS } = require('../lib/plans');
const { isEnterpriseMode } = require('../lib/license');
const { ensureDefaultOrgWorkspaceMembership, seatCapReached, revokeExpiredTemporaryMemberships, isScimDeprovisioned, revokeOrgAccessForAccount, revokeOrgSessionsForAccount, markScimDeprovisioned, clearScimDeprovisioned, clearManualDeprovisionsForOrg } = require('../lib/org-membership');
const { getAssignmentsForOrg } = require('../lib/org-admin-roles');
const { ACTIVITY_ACTION_LIST, EVENT_BY_ACTION, serializeWorkspaceActivity } = require('../lib/workspace-activity');
const { audit } = require('../lib/audit');
const { orgInviteUrl } = require('../lib/invite-links');
const { createEmailHash } = require('../lib/crypto');
const { sendOrgInviteEmail } = require('../email');
const {
  enforceSsoForOrg,
  getEffectivePolicyForOrg,
  policyForbidden,
  policyValue,
} = require('../lib/policy');

// An org membership makes the org's plan the caller's effective plan for every quota
// and feature gate (lib/plan-resolution.js isOrgParticipant + lib/plans.js org-first
// resolution). Admitting a free account therefore hands it the paid org quota, so
// both org entry points gate the target's own plan the way workspaces.js:409 does
// for workspace members.
async function requirePaidOrgParticipant(reply, accountId) {
  if (isEnterpriseMode()) return true;
  const { Subscription } = require('../models');
  const sub = await Subscription.findOne({ accountId }).lean();
  if ((sub?.plan || 'free') === 'free') {
    reply.status(403).send({
      error: 'plan_upgrade_required',
      message: 'Free accounts can only be note collaborators, not organization members.',
    });
    return false;
  }
  return true;
}
async function requireEnterpriseOrgPlan(orgId, reply) {
  const sub = await OrgSubscription.findOne({ orgId }).lean();
  if ((sub?.plan || 'free') !== 'enterprise') {
    reply.status(403).send({
      error: 'enterprise_plan_required',
      message: 'The membership_admin role requires an Enterprise organization plan.',
    });
    return false;
  }
  return true;
}

async function requirePaidOrgPlan(orgId, reply) {
  if (isEnterpriseMode()) return true;
  const sub = await OrgSubscription.findOne({ orgId }).lean();
  if (!sub || (sub.plan || 'free') === 'free') {
    reply.status(403).send({
      error: 'plan_upgrade_required',
      message: 'Default workspaces require a paid organization plan.',
    });
    return false;
  }
  return true;
}

const TEMP_MAX_MS = 365 * 24 * 60 * 60 * 1000;

// Accepts either `expiresAt` (ISO timestamp) or `durationDays` (1..365).
// For temporary invites the raw expiry is converted to days and measured from
// acceptance, not from invite creation.
function parseTempExpiry(body, { required = false, now = Date.now() } = {}) {
  const hasExpiresAt = body && body.expiresAt !== undefined && body.expiresAt !== null && body.expiresAt !== '';
  const hasDuration = body && body.durationDays !== undefined && body.durationDays !== null && body.durationDays !== '';
  if (!hasExpiresAt && !hasDuration) {
    return required ? { error: 'expires_at_required' } : { expiresAt: undefined };
  }
  const maxMs = now + TEMP_MAX_MS;
  let expiresMs = null;
  if (hasExpiresAt) {
    if (typeof body.expiresAt !== 'string') return { error: 'invalid_expires_at' };
    const t = Date.parse(body.expiresAt);
    if (!Number.isFinite(t)) return { error: 'invalid_expires_at' };
    if (t <= now) return { error: 'expires_at_in_past' };
    if (t > maxMs) return { error: 'expires_at_too_far' };
    expiresMs = t;
  }
  if (hasDuration) {
    const days = body.durationDays;
    if (typeof days !== 'number' || !Number.isInteger(days) || days <= 0) return { error: 'invalid_duration_days' };
    if (days > 365) return { error: 'duration_too_long' };
    if (expiresMs === null) expiresMs = now + days * 24 * 60 * 60 * 1000;
  }
  return { expiresAt: new Date(expiresMs), durationDays: Math.max(1, Math.ceil((expiresMs - now) / (24 * 60 * 60 * 1000))) };
}

// Optional invite email. When present it is both the delivery address and the
// binding target: only its HMAC is stored, and the join path requires the
// joining account's email HMAC to match. Without it the invite stays a
// shareable link.
function parseInviteEmail(value) {
  if (value === undefined || value === null || value === '') return { email: null };
  if (typeof value !== 'string') return { error: 'invalid_email' };
  const email = value.trim();
  if (!email) return { email: null };
  if (email.length > 254 || /[\r\n]/.test(email) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return { error: 'invalid_email' };
  }
  return { email };
}

const { transaction, query } = require('../db/postgres');

// Org invite read model: safe metadata only. tokenHash, createdBy, approvedBy
// and raw tokens never leave the server after creation.
function serializeOrgInvite(invite, now = Date.now()) {
  const expiresMs = invite.expiresAt ? new Date(invite.expiresAt).getTime() : null;
  let status = 'active';
  if (Number.isFinite(expiresMs) && expiresMs < now) status = 'expired';
  else if (Number(invite.maxUses) > 0 && Number(invite.usedCount) >= Number(invite.maxUses)) status = 'used';
  const view = {
    id: invite.id,
    role: invite.role,
    emailBound: Boolean(invite.invitedEmailHmac),
    requireApproval: Boolean(invite.requireApproval),
    maxUses: Number(invite.maxUses ?? 0),
    usedCount: Number(invite.usedCount ?? 0),
    expiresAt: invite.expiresAt ?? null,
    createdAt: invite.createdAt ?? null,
    status,
  };
  if (invite.role === 'temporary_member' || invite.durationDays != null) {
    view.durationDays = invite.durationDays ?? null;
  }
  return view;
}

// Off-boarding an account from an organization must revoke every org-scoped
// grant in one shot. Workspace routes authorize on `WorkspaceMember`, so
// dropping only the org rows left a "removed" member with full workspace
// read/write (S1). Remove their membership and every per-device key envelope
// from each workspace in the org, matching `DELETE /workspaces/:id/members/:uid`.
//
// Decision: this applies to every org-workspace membership regardless of how it
// was granted (org invite or a direct workspace invite). The join path is not
// recorded, and any surviving row is exactly the access leak this closes. A
// workspace the member owned is left ownerless for the org owner to re-assign.
// All deletes run in one transaction so a partial failure cannot leave access
// granted after the endpoint reports success.
async function revokeOrgAccess(orgId, accountId) {
  await transaction(async (client) => {
    await revokeOrgAccessForAccount(client, accountId, orgId);
    // Only this org's sessions: the account may belong to other orgs or keep
    // using its personal workspace.
    await revokeOrgSessionsForAccount(client, orgId, accountId);
    // A removal or leave is a deprovision for this org: without a block the
    // account could re-enter silently through SSO JIT. SCIM blocks stay
    // authoritative (the helper never downgrades a scim row to manual).
    await markScimDeprovisioned(client, orgId, accountId, 'manual');
  });
}

async function organizationRoutes(app) {
  await app.register(require('../middleware/auth'));

  const protect = {
    preHandler: [app.authenticate],
  };

  app.get('/', protect, async (req, reply) => {
    const memberships = await OrgMember.find({ accountId: req.userId }).lean();
    const orgIds = memberships.map(m => m.orgId);

    if (orgIds.length === 0) return reply.send([]);

    const orgs = await Organization.find({ _id: { $in: orgIds } }).lean();
    const envelopeRows = await OrgKey.find({ userId: req.userId }).lean();
    const envelopeMap = {};
    for (const e of envelopeRows) envelopeMap[e.orgId] = e.wrappedKey;

    const result = orgs.map(org => {
      const membership = memberships.find(m => m.orgId === org.id);
      return {
        id: org.id,
        nameEncrypted: org.nameEncrypted,
        slug: org.slug,
        emoji: org.emoji || null,
        color: org.color || null,
        role: membership.role,
        wrappedKey: envelopeMap[org.id] || null,
        createdAt: org.createdAt,
      };
    });

    return reply.send(result);
  });

  app.post('/', protect, async (req, reply) => {
    const { nameEncrypted, recipients, slug: clientSlug, emoji, color } = req.body || {};
    if (!nameEncrypted || typeof nameEncrypted !== 'string' || !nameEncrypted.trim()) {
      return reply.status(400).send({ error: 'name_required' });
    }
    let validatedEmoji = null;
    let validatedColor = null;
    if (emoji !== undefined && emoji !== null) {
      validatedEmoji = validateEmoji(emoji);
      if (!validatedEmoji) {
        return reply.status(400).send({ error: 'validation_error', message: 'Invalid emoji.' });
      }
    }
    if (color !== undefined && color !== null) {
      validatedColor = validateColor(color);
      if (!validatedColor) {
        return reply.status(400).send({ error: 'validation_error', message: 'Invalid color. Must be a 3-, 6-, or 8-digit hex color.' });
      }
    }
    if (!Array.isArray(recipients) || !recipients.some((r) => r.userId === req.userId)) {
      return reply.status(400).send({ error: 'validation_error', message: 'recipients must include the owner.' });
    }
    for (const r of recipients) {
      if (!r || typeof r.userId !== 'string' || typeof r.wrappedKey !== 'string' || !r.wrappedKey) {
        return reply.status(400).send({ error: 'validation_error', message: 'Each recipient needs userId and wrappedKey.' });
      }
    }

    const orgId = crypto.randomUUID();
    const slug = (typeof clientSlug === 'string' && clientSlug.trim() && /^[a-z0-9-]{1,63}$/.test(clientSlug))
      ? clientSlug.trim()
      : `org-${orgId}`;

    try {
      await Organization.create({ id: orgId, nameEncrypted: nameEncrypted.trim(), slug, emoji: validatedEmoji, color: validatedColor, createdAt: new Date() });
    } catch (err) {
      if (String(err?.message ?? err).toLowerCase().includes('unique')) {
        return reply.status(409).send({ error: 'slug_taken', message: 'That slug is already in use.' });
      }
      throw err;
    }
    await OrgMember.create({ orgId, accountId: req.userId, role: 'owner', createdAt: new Date() });
    await OrgSubscription.create({ id: crypto.randomUUID(), orgId, plan: 'free', status: 'active', seats: 1, createdAt: new Date() });

    // Org key envelopes
    for (const r of recipients) {
      await OrgKey.findOneAndUpdate(
        { orgId, userId: r.userId },
        { $set: { wrappedKey: r.wrappedKey } },
        { upsert: true }
      );
    }

    // Create default workspace. `name_encrypted` is NOT NULL, so store '' (client renders "Workspace").
    const wsRecipients = recipients.filter((r) => r.userId === req.userId);
    const workspace = await Workspace.create({ nameEncrypted: '', ownerId: req.userId, orgId, isDefault: true, createdAt: new Date() });
    await WorkspaceMember.create({ workspaceId: workspace.id, accountId: req.userId, role: 'owner', createdAt: new Date() });
    const { WorkspaceKey } = require('../models');
    for (const r of wsRecipients) {
      await WorkspaceKey.findOneAndUpdate(
        { workspaceId: workspace.id, userId: r.userId },
        { $set: { wrappedKey: r.wrappedKey } },
        { upsert: true }
      );
    }

    await createEmptyState(workspace.id);

    return reply.status(201).send({
      id: orgId,
      nameEncrypted,
      slug,
      emoji: validatedEmoji,
      color: validatedColor,
      role: 'owner',
      workspace: { id: workspace.id, nameEncrypted: '', isDefault: true },
    });
  });

  app.get('/:id', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    const org = await Organization.findById(req.orgId).lean();
    if (!org) return reply.status(404).send({ error: 'not_found' });

    const envelope = await OrgKey.findOne({ orgId: req.orgId, userId: req.userId }).lean();
    const subscription = await OrgSubscription.findOne({ orgId: req.orgId }).lean();
    const workspaces = await Workspace.find({ orgId: req.orgId }).lean();

    const { WorkspaceKey } = require('../models');
    const wsEnvelopeRows = await WorkspaceKey.find({ userId: req.userId }).lean();
    const wsEnvelopesByWs = new Map();
    for (const e of wsEnvelopeRows) {
      const list = wsEnvelopesByWs.get(e.workspaceId) || [];
      list.push({ deviceId: e.deviceId ?? null, wrappedKey: e.wrappedKey });
      wsEnvelopesByWs.set(e.workspaceId, list);
    }

    return reply.send({
      id: org.id,
      nameEncrypted: org.nameEncrypted,
      wrappedKey: envelope?.wrappedKey || null,
      slug: org.slug,
      emoji: org.emoji || null,
      color: org.color || null,
      role: req.orgRole,
      subscription: subscription ? {
        plan: subscription.plan,
        status: subscription.status,
        seats: subscription.seats,
      } : null,
      workspaces: workspaces.map(ws => {
        const envelopes = orderEnvelopes(wsEnvelopesByWs.get(ws.id) || [], req.sessionDeviceId);
        return {
          id: ws.id,
          nameEncrypted: ws.nameEncrypted,
          wrappedKey: selectScalarEnvelope(envelopes, req.sessionDeviceId),
          wrappedKeys: envelopes,
          emoji: ws.emoji,
          color: ws.color,
          isDefault: Boolean(ws.isDefault),
        };
      }),
    });
  });

  // Org members read the organisation metadata (GET /:id already exposes the
  // same org workspaces). Key envelopes and vault-wrapped key material are
  // deliberately never returned here.
  app.get('/:id/workspaces', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    const workspaces = await Workspace.find(
      { orgId: req.orgId },
      { _id: 1, nameEncrypted: 1, ownerId: 1, orgId: 1, emoji: 1, color: 1, storageUsedBytes: 1, isDefault: 1, createdAt: 1 }
    ).lean();
    const workspaceIds = workspaces.map((ws) => ws.id);
    const [subscription, memberships, memberRows] = await Promise.all([
      OrgSubscription.findOne({ orgId: req.orgId }).lean(),
      WorkspaceMember.find({ accountId: req.userId }).lean(),
      workspaceIds.length > 0
        ? WorkspaceMember.find({ workspaceId: { $in: workspaceIds } }, { workspaceId: 1 }).lean()
        : Promise.resolve([]),
    ]);
    const roleByWorkspace = new Map(memberships.map((m) => [m.workspaceId, m.role]));
    const memberCounts = new Map();
    for (const m of memberRows) {
      memberCounts.set(m.workspaceId, (memberCounts.get(m.workspaceId) || 0) + 1);
    }
    const subscriptionView = subscription ? {
      plan: subscription.plan,
      status: subscription.status,
      seats: subscription.seats,
    } : null;

    return reply.send({
      organizationId: req.orgId,
      role: req.orgRole,
      subscription: subscriptionView,
      workspaces: workspaces.map((ws) => {
        const role = roleByWorkspace.get(ws.id) || (ws.ownerId === req.userId ? 'owner' : null);
        return {
          id: ws.id,
          name: ws.nameEncrypted,
          nameEncrypted: ws.nameEncrypted,
          emoji: ws.emoji || null,
          color: ws.color || null,
          role,
          type: 'organization',
          memberCount: memberCounts.get(ws.id) || (ws.ownerId ? 1 : 0),
          storageUsedBytes: ws.storageUsedBytes,
          isDefault: Boolean(ws.isDefault),
          createdAt: ws.createdAt,
          subscription: subscriptionView,
        };
      }),
    });
  });

  app.put('/:id/workspaces/:workspaceId/default', { preHandler: [app.authenticate, requireOrgPermission('workspaces.manage')] }, async (req, reply) => {
    const { id: orgId, workspaceId } = req.params;
    const { isDefault } = req.body || {};
    if (typeof isDefault !== 'boolean') {
      return reply.status(400).send({ error: 'validation_error', message: 'isDefault must be a boolean.' });
    }
    if (!await requirePaidOrgPlan(orgId, reply)) return;
    const workspace = await Workspace.findById(workspaceId, { id: 1, orgId: 1 }).lean();
    if (!workspace || workspace.orgId !== orgId) {
      return reply.status(404).send({ error: 'not_found', message: 'Workspace not found in this organization.' });
    }
    await transaction(async (client) => {
      if (isDefault) {
        await client.query('UPDATE workspaces SET is_default = TRUE WHERE id = $1', [workspaceId]);
        // Auto-join every active non-expired org member as editor; existing
        // workspace roles (including owner) are preserved.
        await client.query(
          `INSERT INTO workspace_members (workspace_id, account_id, role, created_at)
           SELECT $1, om.account_id, 'editor', $2
             FROM org_members om
            WHERE om.org_id = $3
              AND (om.role <> 'temporary_member' OR om.expires_at IS NULL OR om.expires_at > NOW())
           ON CONFLICT (workspace_id, account_id) DO NOTHING`,
          [workspaceId, new Date().toISOString(), orgId]
        );
      } else {
        await client.query('UPDATE workspaces SET is_default = FALSE WHERE id = $1', [workspaceId]);
        // Drop every non-owner grant + wrapped key; owners (at least one) stay.
        await client.query(
          `DELETE FROM workspace_key_requests
            WHERE workspace_id = $1
              AND account_id IN (
                SELECT account_id FROM workspace_members
                 WHERE workspace_id = $1 AND role <> 'owner'
              )`,
          [workspaceId]
        );
        await client.query(
          `DELETE FROM workspace_keys
            WHERE workspace_id = $1
              AND user_id IN (SELECT account_id FROM workspace_members WHERE workspace_id = $1 AND role <> 'owner')`,
          [workspaceId]
        );
        await client.query(
          "DELETE FROM workspace_members WHERE workspace_id = $1 AND role <> 'owner'",
          [workspaceId]
        );
        // Everyone dropped above may still know the workspace key: ask an
        // online key-holder client to rotate it.
        await markRotationNeeded(client, { workspaceId });
      }
    });
    audit(req, 'workspace_default_changed', { workspaceId, isDefault });
    return reply.send({ workspaceId, isDefault });
  });

  // Org-scoped workspace access matrix: owner/admin/membership_admin, metadata
  // + role map only. Key envelopes and account emails never leave this route.
  app.get('/:id/workspace-access', { preHandler: [app.authenticate, requireOrgPeopleAdmin] }, async (req, reply) => {
    const workspaces = await Workspace
      .find({ orgId: req.orgId }, { id: 1, nameEncrypted: 1, emoji: 1, color: 1 })
      .sort({ createdAt: 1, id: 1 })
      .lean();
    const orgMembers = await OrgMember.find({ orgId: req.orgId }).lean();
    const accountIds = orgMembers.map((m) => m.accountId);
    const accounts = accountIds.length > 0
      ? await Account.find({ _id: { $in: accountIds } }, { id: 1, username: 1 }).lean()
      : [];
    const usernameById = new Map(accounts.map((a) => [a.id || a._id, a.username ?? null]));
    const workspaceIds = workspaces.map((ws) => ws.id);
    const workspaceMembers = workspaceIds.length > 0
      ? await WorkspaceMember.find({ workspaceId: { $in: workspaceIds } }).lean()
      : [];
    const rolesByAccount = new Map();
    for (const row of workspaceMembers) {
      if (!workspaceIds.includes(row.workspaceId)) continue;
      const roles = rolesByAccount.get(row.accountId) || {};
      roles[row.workspaceId] = row.role;
      rolesByAccount.set(row.accountId, roles);
    }
    return reply.send({
      workspaces: workspaces.map((ws) => ({
        id: ws.id,
        name: ws.nameEncrypted,
        emoji: ws.emoji || null,
        color: ws.color || null,
      })),
      members: orgMembers.map((m) => ({
        accountId: m.accountId,
        username: usernameById.get(m.accountId) ?? null,
        orgRole: m.role,
        roles: rolesByAccount.get(m.accountId) || {},
      })),
    });
  });

  // Direct org-scoped workspace membership grant/change. No invite email, no
  // approval queue and no server-side key minting: the client wraps the key
  // through the normal workspace public-keys / keys flow.
  app.put('/:id/workspaces/:workspaceId/members/:accountId', { preHandler: [app.authenticate, requireOrgPeopleAdmin] }, async (req, reply) => {
    const { id: orgId, workspaceId, accountId } = req.params;
    const { role } = req.body || {};
    if (!['owner', 'admin', 'editor', 'viewer'].includes(role)) {
      return reply.status(400).send({ error: 'invalid_role', message: 'Valid roles: owner, admin, editor, viewer.' });
    }
    if (await isScimDeprovisioned(accountId, orgId)) {
      return reply.status(403).send({ error: 'account_deprovisioned', message: 'This account has been deprovisioned from this organization. Ask an organization admin to restore access.' });
    }
    const [workspace, targetOrgMember] = await Promise.all([
      Workspace.findById(workspaceId, { id: 1, orgId: 1 }).lean(),
      OrgMember.findOne({ orgId, accountId }).lean(),
    ]);
    if (!workspace || workspace.orgId !== orgId) {
      return reply.status(404).send({ error: 'not_found', message: 'Workspace not found in this organization.' });
    }
    if (!targetOrgMember) {
      return reply.status(404).send({ error: 'not_found', message: 'Target is not an organization member.' });
    }
    if (!['owner', 'admin'].includes(req.orgRole) && targetOrgMember.role === 'owner') {
      return reply.status(403).send({ error: 'forbidden', message: 'Membership admins cannot modify organization owners.' });
    }

    const outcome = await transaction(async (client) => {
      const lock = await client.query('SELECT id FROM workspaces WHERE id = $1 AND org_id = $2 FOR UPDATE', [workspaceId, orgId]);
      if (lock.rowCount === 0) {
        return { status: 404, error: 'not_found', message: 'Workspace not found in this organization.' };
      }
      const existingRes = await client.query(
        'SELECT role FROM workspace_members WHERE workspace_id = $1 AND account_id = $2 FOR UPDATE',
        [workspaceId, accountId]
      );
      const existing = existingRes.rows[0] || null;
      if (req.orgRole !== 'owner') {
        if (role === 'owner') {
          return { status: 403, error: 'forbidden', message: 'Only the organization owner can assign the workspace owner role.' };
        }
        if (existing?.role === 'owner') {
          return { status: 403, error: 'forbidden', message: 'Only the organization owner can modify the workspace owner.' };
        }
      }
      if (existing?.role === 'owner' && role !== 'owner') {
        const owners = await client.query(
          "SELECT account_id FROM workspace_members WHERE workspace_id = $1 AND role = 'owner' FOR UPDATE",
          [workspaceId]
        );
        if (owners.rowCount <= 1) {
          return { status: 409, error: 'last_workspace_owner', message: 'A workspace must keep at least one owner.' };
        }
      }
      if (existing) {
        if (existing.role === role) return { updated: true };
        await client.query(
          'UPDATE workspace_members SET role = $1 WHERE workspace_id = $2 AND account_id = $3',
          [role, workspaceId, accountId]
        );
        return { changed: true, previousRole: existing.role };
      }
      await client.query(
        'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
        [workspaceId, accountId, role, new Date().toISOString()]
      );
      return { added: true };
    });
    if (outcome.status) return reply.status(outcome.status).send({ error: outcome.error, message: outcome.message });
    if (outcome.changed) {
      app.log.info({ workspaceId, targetUserId: accountId, role, byUser: req.userId }, 'Workspace member role changed via org access');
      audit(req, 'member_role_changed', { workspaceId, targetUserId: accountId, role, previousRole: outcome.previousRole });
    } else if (outcome.added) {
      app.log.info({ workspaceId, targetUserId: accountId, role, byUser: req.userId }, 'Workspace member added via org access');
      audit(req, 'member_added', { workspaceId, targetUserId: accountId, role });
    }
    return reply.send({ workspaceId, accountId, role });
  });

  app.delete('/:id/workspaces/:workspaceId/members/:accountId', { preHandler: [app.authenticate, requireOrgPeopleAdmin] }, async (req, reply) => {
    const { id: orgId, workspaceId, accountId } = req.params;
    const [workspace, targetOrgMember] = await Promise.all([
      Workspace.findById(workspaceId, { id: 1, orgId: 1 }).lean(),
      OrgMember.findOne({ orgId, accountId }).lean(),
    ]);
    if (!workspace || workspace.orgId !== orgId) {
      return reply.status(404).send({ error: 'not_found', message: 'Workspace not found in this organization.' });
    }
    if (!targetOrgMember) {
      return reply.status(404).send({ error: 'not_found', message: 'Target is not an organization member.' });
    }
    if (!['owner', 'admin'].includes(req.orgRole) && targetOrgMember.role === 'owner') {
      return reply.status(403).send({ error: 'forbidden', message: 'Membership admins cannot modify organization owners.' });
    }
    const outcome = await transaction(async (client) => {
      const lock = await client.query('SELECT id FROM workspaces WHERE id = $1 AND org_id = $2 FOR UPDATE', [workspaceId, orgId]);
      if (lock.rowCount === 0) {
        return { status: 404, error: 'not_found', message: 'Workspace not found in this organization.' };
      }
      const existingRes = await client.query(
        'SELECT role FROM workspace_members WHERE workspace_id = $1 AND account_id = $2 FOR UPDATE',
        [workspaceId, accountId]
      );
      const existing = existingRes.rows[0];
      if (!existing) {
        return { status: 404, error: 'not_found', message: 'Member not found in this workspace.' };
      }
      if (existing.role === 'owner') {
        if (req.orgRole !== 'owner') {
          return { status: 403, error: 'forbidden', message: 'Only the organization owner can remove a workspace owner.' };
        }
        const owners = await client.query(
          "SELECT account_id FROM workspace_members WHERE workspace_id = $1 AND role = 'owner' FOR UPDATE",
          [workspaceId]
        );
        if (owners.rowCount <= 1) {
          return { status: 409, error: 'last_workspace_owner', message: 'A workspace must keep at least one owner.' };
        }
      }
      await client.query('DELETE FROM workspace_members WHERE workspace_id = $1 AND account_id = $2', [workspaceId, accountId]);
      // Drop stored envelopes and note grants for this workspace only, and ask
      // a key-holder client to rotate; the server holds no key to rotate itself.
      await removeMemberKeyMaterial(client, workspaceId, accountId);
      return { removed: true };
    });
    if (outcome.status) return reply.status(outcome.status).send({ error: outcome.error, message: outcome.message });
    app.log.info({ workspaceId, removedUser: accountId, byUser: req.userId }, 'Workspace member removed via org access');
    audit(req, 'member_removed', { workspaceId, targetUserId: accountId });
    return reply.send({ removed: true });
  });

  // Everyday organisation Activity (owners/admins). Aggregates the same
  // allowlisted, human-readable workspace events as /workspaces/:id/activity
  // across every workspace in the org; independent of the Enterprise /audit
  // compliance gate. Never returns sync events, note titles/content, tokens,
  // IPs, account hashes or sealed metadata.
  app.get('/:id/activity', { preHandler: [app.authenticate, requireOrgPermission('activity.view')] }, async (req, reply) => {
    const workspaces = await Workspace.find({ orgId: req.orgId }, { id: 1 }).lean();
    const wsById = new Map(workspaces.map((ws) => [ws.id, ws]));
    let scopedWorkspaceIds = workspaces.map((ws) => ws.id);
    const workspaceIdQuery = req.query?.workspaceId;
    if (workspaceIdQuery !== undefined && workspaceIdQuery !== null && workspaceIdQuery !== '') {
      if (typeof workspaceIdQuery !== 'string') {
        return reply.status(400).send({ error: 'validation_error', message: 'workspaceId must be a string.' });
      }
      if (!wsById.has(workspaceIdQuery)) {
        return reply.status(404).send({ error: 'not_found', message: 'Workspace not found in this organization.' });
      }
      scopedWorkspaceIds = [workspaceIdQuery];
    }
    if (scopedWorkspaceIds.length === 0) return reply.send({ activity: [] });

    let actions = ACTIVITY_ACTION_LIST;
    const typeQuery = req.query?.type;
    if (typeQuery !== undefined && typeQuery !== null && typeQuery !== '') {
      if (typeof typeQuery !== 'string') {
        return reply.status(400).send({ error: 'validation_error', message: 'type must be a string.' });
      }
      if (ACTIVITY_ACTION_LIST.includes(typeQuery)) {
        actions = [typeQuery];
      } else {
        const matched = Object.entries(EVENT_BY_ACTION)
          .filter(([, event]) => event === typeQuery)
          .map(([action]) => action);
        if (matched.length === 0) {
          return reply.status(400).send({ error: 'validation_error', message: 'Unknown activity type.' });
        }
        actions = matched;
      }
    }

    const filter = {
      workspaceId: { $in: scopedWorkspaceIds },
      action: { $in: actions },
    };
    const sinceRaw = req.query?.since;
    if (sinceRaw !== undefined && sinceRaw !== null && sinceRaw !== '') {
      let sinceMs;
      if (typeof sinceRaw === 'string' && /^\d+$/.test(sinceRaw)) sinceMs = Number(sinceRaw);
      else if (typeof sinceRaw === 'string') sinceMs = Date.parse(sinceRaw);
      else sinceMs = NaN;
      if (!Number.isFinite(sinceMs)) {
        return reply.status(400).send({ error: 'validation_error', message: 'since must be an ISO timestamp or epoch milliseconds.' });
      }
      filter.createdAt = { $gte: new Date(sinceMs) };
    }
    const requestedLimit = parseInt(req.query?.limit ?? '100', 10);
    const limit = Math.min(Number.isFinite(requestedLimit) && requestedLimit > 0 ? requestedLimit : 100, 200);

    const logs = await AuditLog
      .find(filter, { workspaceId: 1, action: 1, metadataSealed: 1, createdAt: 1 })
      .sort({ createdAt: -1 })
      .limit(limit)
      .lean();
    // Workspace names are end-to-end encrypted; never return the ciphertext as
    // a display label. Workspace id lets the client resolve the label locally.
    const activity = await serializeWorkspaceActivity(logs, { includeOrgFields: true });
    return reply.send({ activity });
  });

  app.patch('/:id', { preHandler: [app.authenticate, requireOrgPermission('settings.manage')] }, async (req, reply) => {
    const { nameEncrypted, emoji, color } = req.body || {};
    const update = {};
    if (nameEncrypted !== undefined) {
      if (typeof nameEncrypted !== 'string' || !nameEncrypted.trim()) {
        return reply.status(400).send({ error: 'name_required' });
      }
      update.name_encrypted = nameEncrypted.trim();
    }
    if (emoji !== undefined) {
      const validated = validateEmoji(emoji);
      if (!validated) {
        return reply.status(400).send({ error: 'validation_error', message: 'Invalid emoji.' });
      }
      update.emoji = validated;
    }
    if (color !== undefined) {
      const validated = validateColor(color);
      if (!validated) {
        return reply.status(400).send({ error: 'validation_error', message: 'Invalid color. Must be a 3-, 6-, or 8-digit hex color.' });
      }
      update.color = validated;
    }
    if (Object.keys(update).length > 0) {
      await Organization.updateOne({ _id: req.orgId }, { $set: update });
    }
    return reply.send({ updated: true });
  });

  app.delete('/:id', { preHandler: [app.authenticate, requireOrgOwner] }, async (req, reply) => {
    const workspaces = await Workspace.find({ orgId: req.orgId }).lean();
    if (workspaces.length > 0) {
      return reply.status(400).send({
        error: 'org_has_workspaces',
        message: 'Transfer or delete all workspaces before deleting the organization.',
      });
    }

    await transaction(async (client) => {
      await client.query('DELETE FROM org_keys WHERE org_id = $1', [req.orgId]);
      await client.query("DELETE FROM scope_policies WHERE scope_type = 'org' AND scope_id = $1", [req.orgId]);
      await client.query('DELETE FROM org_members WHERE org_id = $1', [req.orgId]);
      await client.query('DELETE FROM org_subscriptions WHERE org_id = $1', [req.orgId]);
      await client.query('DELETE FROM organizations WHERE id = $1', [req.orgId]);
    });

    return reply.send({ deleted: true });
  });

  app.get('/:id/members', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    await revokeExpiredTemporaryMemberships(req.orgId);
    const members = await OrgMember.find({ orgId: req.orgId }).lean();
    const ids = members.map((m) => m.accountId);
    const accounts = ids.length > 0
      ? await Account.find({ _id: { $in: ids } }, { id: 1, username: 1 }).lean()
      : [];
    const nameById = new Map(accounts.map((a) => [a.id || a._id, a.username || null]));
    const assignments = await getAssignmentsForOrg(req.orgId);
    return reply.send(members.map(m => ({
      accountId: m.accountId,
      username: nameById.get(m.accountId) || null,
      role: m.role,
      expiresAt: m.expiresAt || null,
      adminRoleIds: assignments.get(m.accountId) || [],
      createdAt: m.createdAt,
    })));
  });

  // Who can read the organisation key a naming envelope is addressed to. The
  // envelope itself is never returned; this is public-key material only, the
  // same exposure as `GET /workspaces/:id/public-keys`. Any member may read it
  // so a key holder can wrap the org key for a member who lacks one.
  app.get('/:id/public-keys', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    const members = await OrgMember.find({ orgId: req.orgId }).lean();
    const ids = members.map((m) => m.accountId);
    const accounts = ids.length > 0
      ? await Account.find({ _id: { $in: ids } }, { id: 1, username: 1, kemPublicKey: 1 }).lean()
      : [];
    const envelopes = await OrgKey.find({ orgId: req.orgId }).lean();
    const held = new Set(envelopes.map((e) => e.userId));
    const byId = new Map(accounts.map((a) => [a.id || a._id, a]));
    return reply.send({
      orgId: req.orgId,
      members: members.map((m) => {
        const a = byId.get(m.accountId);
        return {
          userId: m.accountId,
          username: a?.username || null,
          role: m.role,
          kemPublicKey: a?.kemPublicKey || null,
          hasEnvelope: held.has(m.accountId),
        };
      }),
    });
  });

  // Add-only org-key envelopes: a key holder (owner/admin) wraps the org key
  // for members who do not have one yet. Existing envelopes are never
  // overwritten, so nobody can rotate (split) the key this way.
  app.post('/:id/keys', { preHandler: [app.authenticate, requireOrgAdmin] }, async (req, reply) => {
    const { recipients } = req.body || {};
    if (!Array.isArray(recipients) || recipients.length === 0) {
      return reply.status(400).send({ error: 'validation_error', message: 'recipients must be a non-empty array.' });
    }
    const members = await OrgMember.find({ orgId: req.orgId }).lean();
    const memberIds = new Set(members.map((m) => m.accountId));
    for (const r of recipients) {
      if (!r || typeof r.userId !== 'string' || !memberIds.has(r.userId)) {
        return reply.status(404).send({ error: 'not_found', message: 'Target is not an organization member.' });
      }
      if (typeof r.wrappedKey !== 'string' || !r.wrappedKey.trim()) {
        return reply.status(400).send({ error: 'validation_error', message: 'Each recipient needs userId and wrappedKey.' });
      }
    }
    const existing = await OrgKey.find({ orgId: req.orgId }).lean();
    const has = new Set(existing.map((e) => e.userId));
    let stored = 0;
    for (const r of recipients) {
      if (has.has(r.userId)) continue;
      await OrgKey.create({ orgId: req.orgId, userId: r.userId, wrappedKey: r.wrappedKey });
      has.add(r.userId);
      stored++;
    }
    return reply.status(201).send({ provisioned: true, stored, existing: stored < recipients.length });
  });

  app.post('/:id/members', { preHandler: [app.authenticate, requireOrgPeopleAdmin] }, async (req, reply) => {
    const { accountId, role = 'member', wrappedKey } = req.body || {};
    if (!accountId) {
      return reply.status(400).send({ error: 'account_id_required' });
    }
    if (!['admin', 'membership_admin', 'member', 'temporary_member'].includes(role)) {
      return reply.status(400).send({ error: 'invalid_role', message: 'role must be member, admin, membership_admin, or temporary_member.' });
    }
    if (req.orgRole === 'membership_admin' && role !== 'member') {
      return reply.status(403).send({ error: 'forbidden', message: 'Membership admins can only add members with the member role.' });
    }
    if (role === 'membership_admin') {
      if (req.orgRole !== 'owner') {
        return reply.status(403).send({ error: 'forbidden', message: 'Only the organization owner can assign the membership_admin role.' });
      }
      if (!await requireEnterpriseOrgPlan(req.orgId, reply)) return;
    }
    let expiresAt = null;
    if (role === 'temporary_member') {
      const parsed = parseTempExpiry(req.body || {}, { required: true });
      if (parsed.error) return reply.status(400).send({ error: parsed.error });
      expiresAt = parsed.expiresAt;
    }

    const existing = await OrgMember.findOne({ orgId: req.orgId, accountId }).lean();
    if (existing) {
      return reply.status(409).send({ error: 'already_member' });
    }
    // Explicit admin re-add lifts a manual removal block. A SCIM block stays
    // authoritative until the identity provider reactivates the account.
    await clearScimDeprovisioned(req.orgId, accountId, 'manual');
    if (await isScimDeprovisioned(accountId, req.orgId)) {
      return reply.status(403).send({ error: 'account_deprovisioned', message: 'This account has been deprovisioned from this organization. Ask an organization admin to restore access.' });
    }

    const { Account } = require('../models');
    const target = await Account.findById(accountId, { kemPublicKey: 1 }).lean();
    if (!target || !target.kemPublicKey) {
      return reply.status(403).send({ error: 'keypair_required', message: 'The new member has not set up end-to-end encryption yet.' });
    }
    if (!wrappedKey || typeof wrappedKey !== 'string') {
      return reply.status(400).send({ error: 'validation_error', message: 'wrappedKey is required to add a member.' });
    }
    // Temporary members are not paid seats: exempt from the paid personal
    // plan requirement and the seat cap.
    if (role !== 'temporary_member') {
      if (!await requirePaidOrgParticipant(reply, accountId)) return;
      if (await seatCapReached(req.orgId)) {
        return reply.status(403).send({
          error: 'seat_limit_reached',
          message: 'All seats included with this organization plan are in use.',
        });
      }
    }

    await OrgMember.create({ orgId: req.orgId, accountId, role, expiresAt, createdAt: new Date() });
    await OrgKey.findOneAndUpdate(
      { orgId: req.orgId, userId: accountId },
      { $set: { wrappedKey } },
      { upsert: true }
    );
    // Same collaboration default as invite join: org membership also grants
    // the default org workspace as editor (no key material invented).
    await ensureDefaultOrgWorkspaceMembership(accountId, req.orgId, 'editor');
    return reply.status(201).send({ added: true });
  });

  app.patch('/:id/members/:uid', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    const { role, expiresAt: expiresAtRaw, durationDays } = req.body || {};
    const targetUserId = req.params.uid;
    const target = await OrgMember.findOne({ orgId: req.orgId, accountId: targetUserId }).lean();
    if (!target) {
      return reply.status(404).send({ error: 'not_found', message: 'Member not found.' });
    }
    if (role !== undefined && !['owner', 'admin', 'membership_admin', 'member', 'temporary_member'].includes(role)) {
      return reply.status(400).send({ error: 'invalid_role' });
    }
    const expiryTouched = expiresAtRaw !== undefined || durationDays !== undefined;

    // Owner-only for role changes and ownership transfer. Org admins may only
    // manage temporary memberships (set/convert/extend/revoke expiry).
    if (req.orgRole !== 'owner') {
      const adminTempAction = req.orgRole === 'admin'
        && target.role !== 'owner'
        && targetUserId !== req.userId
        && ((role === undefined && target.role === 'temporary_member' && expiryTouched)
          || (role === 'temporary_member' && target.role !== 'owner'));
      if (!adminTempAction) {
        return reply.status(403).send({ error: 'org_owner_required' });
      }
    }

    const effectiveRole = role ?? target.role;
    let expiresAt = target.expiresAt || null;
    if (effectiveRole === 'temporary_member') {
      if (expiryTouched) {
        const parsed = parseTempExpiry(req.body || {}, { required: true });
        if (parsed.error) return reply.status(400).send({ error: parsed.error });
        expiresAt = parsed.expiresAt;
      } else if (role === 'temporary_member' && target.role !== 'temporary_member') {
        return reply.status(400).send({ error: 'expires_at_required' });
      } else if (!expiresAt) {
        return reply.status(400).send({ error: 'expires_at_required' });
      }
    } else if (expiryTouched) {
      return reply.status(400).send({ error: 'invalid_role', message: 'expiresAt/durationDays only apply to temporary_member.' });
    }
    if (effectiveRole !== 'temporary_member') expiresAt = null;

    if (effectiveRole === 'membership_admin' && role === 'membership_admin' && !await requireEnterpriseOrgPlan(req.orgId, reply)) return;

    // An org must always have an owner. The caller is the owner (or a temp
    // admin path that cannot target owners) and self-demotion is refused.
    if (targetUserId === req.userId) {
      return reply.status(400).send({ error: 'cannot_demote_self', message: 'Transfer ownership to another member instead of changing your own role.' });
    }

    // Ownership transfer mirrors the workspace promote-then-demote-with-rollback:
    // promote the target first, then step the current owner down. If the owner
    // update misses, roll the promotion back so the org never has zero owners.
    if (role === 'owner') {
      let outcome;
      try {
        outcome = await transaction(async (client) => {
          await client.query('SELECT id FROM organizations WHERE id = $1 FOR UPDATE', [req.orgId]);
          const targetRes = await client.query(
            'SELECT role FROM org_members WHERE org_id = $1 AND account_id = $2 FOR UPDATE',
            [req.orgId, targetUserId]
          );
          if (!targetRes.rows[0]) return { status: 404 };
          await client.query(
            "UPDATE org_members SET role = 'owner', expires_at = NULL WHERE org_id = $1 AND account_id = $2",
            [req.orgId, targetUserId]
          );
          const demoted = await client.query(
            "UPDATE org_members SET role = 'admin', expires_at = NULL WHERE org_id = $1 AND account_id = $2 AND role = 'owner'",
            [req.orgId, req.userId]
          );
          if (demoted.rowCount === 0) {
            throw Object.assign(new Error('ownership transfer conflict'), { code: 'OWNERSHIP_TRANSFER_CONFLICT' });
          }
          return { updated: true };
        });
      } catch (err) {
        if (err?.code === 'OWNERSHIP_TRANSFER_CONFLICT') {
          return reply.status(409).send({ error: 'ownership_transfer_conflict', message: 'Ownership transfer could not be completed. Try again.' });
        }
        throw err;
      }
      if (outcome.status === 404) {
        return reply.status(404).send({ error: 'not_found', message: 'Member not found.' });
      }
      return reply.send({ updated: true });
    }

    const update = { role: effectiveRole };
    if (effectiveRole === 'temporary_member') update.expiresAt = expiresAt;
    else if (target.role === 'temporary_member') update.expiresAt = null;
    await OrgMember.updateOne(
      { orgId: req.orgId, accountId: targetUserId },
      { $set: update }
    );
    return reply.send({ updated: true, expiresAt: update.expiresAt ?? null });
  });

  app.delete('/:id/members/:uid', { preHandler: [app.authenticate, requireOrgPeopleAdmin] }, async (req, reply) => {
    if (req.params.uid === req.userId) {
      return reply.status(400).send({ error: 'cannot_remove_self' });
    }

    // The owner cannot be removed here: this route has no transfer step, and
    // removing the (sole) owner would leave the org ownerless. Ownership moves
    // through PATCH, which promotes the replacement first (S4).
    const target = await OrgMember.findOne({ orgId: req.orgId, accountId: req.params.uid }).lean();
    if (req.orgRole === 'membership_admin' && target?.role !== 'member') {
      return reply.status(403).send({ error: 'forbidden', message: 'Membership admins can only remove members with the member role.' });
    }
    if (!['owner', 'admin'].includes(req.orgRole) && target && target.role !== 'member' && target.role !== 'temporary_member') {
      return reply.status(403).send({ error: 'forbidden', message: 'Only organization owners or admins can remove privileged members.' });
    }
    if (target?.role === 'owner') {
      return reply.status(400).send({
        error: 'owner_cannot_be_removed',
        message: 'Transfer organization ownership to another member before removing the owner.',
      });
    }

    await revokeOrgAccess(req.orgId, req.params.uid);

    audit(req, 'org_member_removed', { targetUserId: req.params.uid });
    return reply.send({ removed: true });
  });

  app.post('/:id/leave', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    if (req.orgRole === 'owner') {
      return reply.status(400).send({ error: 'owner_cannot_leave' });
    }

    // Leaving is the member's own off-boarding path, so it must drop the same
    // org-scoped workspace grants as an admin removal (S1) — otherwise a member
    // facing removal could `/leave` first and keep workspace access.
    await revokeOrgAccess(req.orgId, req.userId);
    return reply.send({ left: true });
  });

  app.post('/:id/invite', { preHandler: [app.authenticate, requireOrgPeopleAdmin] }, async (req, reply) => {
    const { role = 'member', requireApproval = false, maxUses = 0, expiresIn, email: emailRaw } = req.body ?? {};
    if (!['member', 'admin', 'temporary_member'].includes(role)) return reply.status(400).send({ error: 'invalid_role' });
    const parsedEmail = parseInviteEmail(emailRaw);
    if (parsedEmail.error) return reply.status(400).send({ error: parsedEmail.error });
    let durationDays = null;
    if (role === 'temporary_member') {
      const parsed = parseTempExpiry(req.body ?? {}, { required: true });
      if (parsed.error) return reply.status(400).send({ error: parsed.error });
      durationDays = parsed.durationDays;
    }
    if (req.orgRole === 'membership_admin' && role !== 'member') {
      return reply.status(403).send({ error: 'forbidden', message: 'Membership admins can only invite members.' });
    }
    const effectivePolicy = await getEffectivePolicyForOrg(req.orgId);
    if (policyValue(effectivePolicy, 'collaboration.allowPublicLinks') === false) {
      return policyForbidden(reply, 'Public invite links are disabled by policy.');
    }
    const approvalRequired = Boolean(requireApproval)
      || policyValue(effectivePolicy, 'collaboration.requireInviteApproval') === true;
    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    let expiresAt = null;
    if (expiresIn) { const ms = parseInt(expiresIn, 10); if (Number.isFinite(ms) && ms > 0) expiresAt = new Date(Date.now() + ms).toISOString(); }
    // The invite stays a link/token: only its hash is stored, and GET returns
    // safe metadata only. A supplied email binds the invite to that address by
    // storing its HMAC (never the address); the join path enforces the match.
    const invite = await OrgInvite.create({
      orgId: req.orgId, createdBy: req.userId, tokenHash, role, durationDays,
      invitedEmailHmac: parsedEmail.email ? createEmailHash(parsedEmail.email) : null,
      requireApproval: approvalRequired ? 1 : 0, maxUses, usedCount: 0, expiresAt,
    });
    // Creating an invite is an explicit admin re-entry decision: lift manual
    // removal blocks for this org. SCIM blocks stay until the IdP reactivates.
    await clearManualDeprovisionsForOrg(req.orgId);
    const inviteUrl = orgInviteUrl(rawToken);
    if (parsedEmail.email) {
      const inviter = await Account.findById(req.userId, { username: 1 }).lean();
      await sendOrgInviteEmail(app, parsedEmail.email, {
        inviterName: inviter?.username || 'Someone',
        inviteUrl,
        expiresOn: expiresAt ? new Date(expiresAt).toISOString().slice(0, 10) : null,
      });
    }
    const createdView = {
      id: invite.id,
      token: rawToken,
      inviteUrl,
      role,
      requireApproval: approvalRequired,
      maxUses,
      expiresAt,
      invite: serializeOrgInvite(invite),
    };
    if (role === 'temporary_member') createdView.durationDays = durationDays;
    return reply.status(201).send(createdView);
  });

  app.get('/:id/invite', { preHandler: [app.authenticate, requireOrgPeopleAdmin] }, async (req, reply) => {
    const invites = await OrgInvite.find({ orgId: req.orgId, revoked: 0 }).sort({ createdAt: -1 }).lean();
    return reply.send({ invites: invites.map((invite) => serializeOrgInvite(invite)) });
  });

  app.delete('/:id/invite/:token', { preHandler: [app.authenticate, requireOrgPeopleAdmin] }, async (req, reply) => {
    const tokenHash = crypto.createHash('sha256').update(req.params.token).digest('hex');
    await OrgInvite.updateOne(
      { orgId: req.orgId, $or: [{ tokenHash }, { id: req.params.token }] },
      { $set: { revoked: 1 } }
    );
    return reply.send({ revoked: true });
  });

  app.post('/join/:token', { preHandler: [app.authenticate] }, async (req, reply) => {
    const tokenHash = crypto.createHash('sha256').update(req.params.token).digest('hex');
    const invite = await OrgInvite.findOne({ tokenHash, revoked: 0 }).lean();
    if (!invite) return reply.status(404).send({ error: 'invite_not_found' });
    if (invite.expiresAt && new Date(invite.expiresAt) < new Date()) return reply.status(410).send({ error: 'invite_expired' });
    if (invite.maxUses > 0 && invite.usedCount >= invite.maxUses) return reply.status(410).send({ error: 'invite_max_uses' });
    // An invite created for an address is bound to it: the joining account's
    // email HMAC must match exactly. Email-less invites stay shareable.
    if (invite.invitedEmailHmac) {
      const joining = await Account.findById(req.userId, { emailHmac: 1 }).lean();
      if (!joining?.emailHmac || joining.emailHmac !== invite.invitedEmailHmac) {
        return reply.status(403).send({
          error: 'invite_email_mismatch',
          message: 'This invite was sent to a different email address.',
        });
      }
    }
    if (!await enforceSsoForOrg(req, reply, invite.orgId)) return;
    const existing = await OrgMember.findOne({ orgId: invite.orgId, accountId: req.userId }).lean();
    if (existing) return reply.status(409).send({ error: 'already_member' });
    if (await isScimDeprovisioned(req.userId, invite.orgId)) {
      return reply.status(403).send({ error: 'account_deprovisioned', message: 'This account has been deprovisioned from this organization. Ask an organization admin to restore access.' });
    }
    const effectivePolicy = await getEffectivePolicyForOrg(invite.orgId);
    if (policyValue(effectivePolicy, 'collaboration.allowPublicLinks') === false) {
      return policyForbidden(reply, 'Public invite links are disabled by policy.');
    }
    const joiner = await Account.findById(req.userId, { kemPublicKey: 1 }).lean();
    if (!joiner || !joiner.kemPublicKey) {
      return reply.status(403).send({ error: 'keypair_required', message: 'Set up end-to-end encryption before joining.' });
    }
    if (invite.role !== 'temporary_member') {
      if (!await requirePaidOrgParticipant(reply, req.userId)) return;
      if (await seatCapReached(invite.orgId)) {
        return reply.status(403).send({
          error: 'seat_limit_reached',
          message: 'All seats included with this organization plan are in use.',
        });
      }
    }
    const approvalRequired = Boolean(invite.requireApproval)
      || policyValue(effectivePolicy, 'collaboration.requireInviteApproval') === true;
    if (approvalRequired) {
      // Approval is tracked per requesting account, so one admin approval never
      // turns the link into an unlimited self-join. A request survives until
      // this specific account is approved.
      const now = new Date().toISOString();
      await query(
        `INSERT INTO org_join_requests (id, org_id, invite_id, account_id, status, created_at)
         VALUES ($1,$2,$3,$4,'pending',$5) ON CONFLICT (invite_id, account_id) DO NOTHING`,
        [crypto.randomUUID(), invite.orgId, invite.id, req.userId, now]
      );
      const { rows } = await query(
        'SELECT status FROM org_join_requests WHERE invite_id = $1 AND account_id = $2',
        [invite.id, req.userId]
      );
      if (rows[0]?.status !== 'approved') {
        return reply.status(202).send({ pending: true, message: 'Join request requires approval.' });
      }
    }
    const upd = await OrgInvite.updateOne({ tokenHash, revoked: 0, $or: [{ maxUses: 0 }, { usedCount: { $lt: invite.maxUses } }] }, { $inc: { usedCount: 1 } });
    if (upd.modifiedCount === 0 && invite.maxUses > 0) return reply.status(410).send({ error: 'invite_max_uses' });
    // Temporary invite expiry is measured from acceptance, never from creation.
    let memberExpiresAt = null;
    if (invite.role === 'temporary_member') {
      const days = Number(invite.durationDays);
      if (!Number.isInteger(days) || days <= 0 || days > 365) {
        return reply.status(400).send({ error: 'invalid_invite', message: 'Temporary invite has no valid duration.' });
      }
      memberExpiresAt = new Date(Date.now() + days * 24 * 60 * 60 * 1000);
    }
    try {
      await OrgMember.create({ orgId: invite.orgId, accountId: req.userId, role: invite.role, expiresAt: memberExpiresAt, createdAt: new Date() });
    } catch (e) {
      if (String(e.message).toLowerCase().includes('unique') || String(e.message).includes('duplicate')) return reply.status(409).send({ error: 'already_member' });
      throw e;
    }
    // Workspace = collaboration boundary: joining the org also grants the
    // default org workspace as an editor, so the member does not land in an
    // org with no usable workspace. Key envelopes stay add-only via the normal
    // public-keys / wrap flow; the server never invents key material.
    await ensureDefaultOrgWorkspaceMembership(req.userId, invite.orgId, 'editor');

    // Consume the per-user approval so a later re-join (after leaving) needs a
    // fresh approval rather than reusing the old one.
    if (approvalRequired) {
      await query('DELETE FROM org_join_requests WHERE invite_id = $1 AND account_id = $2', [invite.id, req.userId]);
    }
    const joined = { orgId: invite.orgId, role: invite.role };
    if (invite.role === 'temporary_member') joined.expiresAt = memberExpiresAt;
    return reply.status(201).send(joined);
  });

  app.post('/:id/invite/:token/approve', { preHandler: [app.authenticate, requireOrgPeopleAdmin] }, async (req, reply) => {
    const tokenHash = crypto.createHash('sha256').update(req.params.token).digest('hex');
    const invite = await OrgInvite.findOne({ orgId: req.orgId, tokenHash, revoked: 0 }).lean();
    if (!invite) return reply.status(404).send({ error: 'invite_not_found' });
    if (req.orgRole === 'membership_admin' && invite.role !== 'member') {
      return reply.status(403).send({ error: 'forbidden', message: 'Membership admins can only approve member invites.' });
    }
    // Approve the currently-pending request(s) for this invite. A requester who
    // arrives after this approval is not covered and stays pending.
    await query(
      `UPDATE org_join_requests SET status = 'approved', approved_by = $1, approved_at = $2
       WHERE invite_id = $3 AND status = 'pending'`,
      [req.userId, new Date().toISOString(), invite.id]
    );
    return reply.send({ approved: true });
  });

  app.get('/:id/subscription', { preHandler: [app.authenticate, requireOrgPermission('billing.view')] }, async (req, reply) => {
    const sub = await OrgSubscription.findOne({ orgId: req.orgId }).lean();
    if (!sub) return reply.status(404).send({ error: 'not_found' });
    return reply.send({
      plan: sub.plan,
      status: sub.status,
      seats: sub.seats,
      storageQuotaBytes: sub.storageQuotaBytes,
      storageUsedBytes: sub.storageUsedBytes,
    });
  });

  app.patch('/:id/subscription', { preHandler: [app.authenticate, requireOrgOwner] }, async (req, reply) => {
    const { plan, seats } = req.body || {};
    const update = {};

    // SC-3-01: seats drive the team quota (100GB + 25GB × seats), so they must
    // only ever be written by billing. A client-supplied seats value is
    // rejected outright rather than clamped: silently accepting a smaller
    // number would still let an owner probe for the paid allowance.
    if (seats !== undefined) {
      return reply.status(400).send({
        error: 'seats_not_client_settable',
        message: 'Seats are managed by billing and cannot be changed here.',
      });
    }

    if (plan !== undefined) {
      if (!VALID_PLANS.has(plan)) {
        return reply.status(400).send({ error: 'validation_error', message: 'Invalid plan.' });
      }
      // Paid plans (starter/pro/team/enterprise) are sourced from the Stripe /
      // Apple / Google billing webhook (upsertSubscription), never set directly
      // by a workspace owner — otherwise an owner could self-grant enterprise
      // and bypass every billing gate. Only a downgrade to 'free' is allowed here.
      if (plan !== 'free') {
        return reply.status(402).send({
          error: 'plan_change_requires_payment',
          message: 'Plan upgrades must be completed through billing.',
        });
      }
      update.plan = plan;
    }

    await OrgSubscription.updateOne({ orgId: req.orgId }, { $set: update });
    return reply.send({ updated: true });
  });

  // SC-3-01 seat cap lives in lib/org-membership.js so org invite/add and SSO
  // JIT share the same rule.
}

module.exports = organizationRoutes;

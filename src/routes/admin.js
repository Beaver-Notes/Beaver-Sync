'use strict';

const { Workspace, WorkspaceMember, Device, Session, AuditLog, Account } = require('../models');
const { transaction } = require('../db/postgres');
const { removeMemberKeyMaterial } = require('../repositories/workspaceKeys');
const { serializeAuditLog } = require('../lib/audit');
const { isEnterpriseMode } = require('../lib/license');
const { resolvePlanForAccount } = require('../lib/plans');

const BODY_LIMIT = parseInt(process.env.ADMIN_BODY_LIMIT_BYTES ?? '4096', 10);

const rateLimit = {
  config: {
    security: { public: false },
    rateLimit: {
      max: parseInt(process.env.ADMIN_RATE_LIMIT_PER_MINUTE ?? '30', 10),
      timeWindow: '1 minute',
    },
  },
  bodyLimit: BODY_LIMIT,
};

// Owner-only gate for the workspace-scoped admin surface, shared with /audit so
// the two cannot drift again. minPlan is the least tier that passes: the admin
// surface is team+, the audit log is enterprise-only (plans.js flags.audit).
const PLAN_MINIMUM = { team: ['team', 'enterprise'], enterprise: ['enterprise'] };

async function requirePlanAndOwner(app, req, reply, workspaceId, minPlan = 'team') {
  const ws = await Workspace.findById(workspaceId, { nameEncrypted: 1, orgId: 1 }).lean();
  if (!ws) {
    return reply.status(404).send({ error: 'not_found', message: 'Workspace not found.' });
  }

  let sub = null;
  if (!isEnterpriseMode()) {
    const { Subscription, OrgSubscription } = require('../models');
    sub = await Subscription.findOne({ accountId: req.userId }).lean();
    const orgSub = ws.orgId ? await OrgSubscription.findOne({ orgId: ws.orgId }).lean() : null;
    const effectivePlan = resolvePlanForAccount({ orgSub, sub });
    const allowed = PLAN_MINIMUM[minPlan] ?? PLAN_MINIMUM.team;
    if (!effectivePlan || !allowed.includes(effectivePlan)) {
      return reply.status(403).send({ error: 'forbidden', message: `This route requires ${allowed.join(' or ')} plan access.` });
    }
  }

  const membership = await WorkspaceMember.findOne({ workspaceId, accountId: req.userId }).lean();
  if (!membership || membership.role !== 'owner') {
    return reply.status(403).send({ error: 'forbidden', message: 'Workspace owner access required.' });
  }

  return { sub, ws };
}

// Enterprise audit gate shared by both audit surfaces: workspace-scoped callers
// must be the workspace owner; an organisation owner may audit every workspace
// in their own organisation. Plan resolves org-first either way.
async function requireAuditAccess(app, req, reply, workspaceId) {
  const ws = await Workspace.findById(workspaceId, { orgId: 1 }).lean();
  if (!ws) {
    return reply.status(404).send({ error: 'not_found', message: 'Workspace not found.' });
  }

  if (!isEnterpriseMode()) {
    const { Subscription, OrgSubscription } = require('../models');
    const sub = await Subscription.findOne({ accountId: req.userId }).lean();
    const orgSub = ws.orgId ? await OrgSubscription.findOne({ orgId: ws.orgId }).lean() : null;
    const plan = resolvePlanForAccount({ orgSub, sub });
    if (plan !== 'enterprise') {
      return reply.status(403).send({ error: 'forbidden', message: 'Audit logs require an Enterprise plan.' });
    }
  }

  if (ws.orgId) {
    const { OrgMember } = require('../models');
    const orgOwner = await OrgMember.findOne({
      orgId: ws.orgId,
      accountId: req.userId,
      role: 'owner',
    }).lean();
    if (orgOwner) return { ws };
  }

  const membership = await WorkspaceMember.findOne({ workspaceId, accountId: req.userId }).lean();
  if (!membership || membership.role !== 'owner') {
    return reply.status(403).send({ error: 'forbidden', message: 'Workspace owner access required.' });
  }
  return { ws };
}

async function adminRoutes(app) {
  await app.register(require('../middleware/auth'));

  const protect = { preHandler: [app.authenticate] };

  app.get('/workspaces/:id/members', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const workspaceId = req.params.id;
    const ownerCheck = await requirePlanAndOwner(app, req, reply, workspaceId);
    if (!ownerCheck) return;

    const members = await WorkspaceMember.find({ workspaceId }).lean();
    const accountIds = members.map((m) => m.accountId);

    const deviceCounts = {};
    const lastSeenMap = {};
    const accountMap = {};
    if (accountIds.length > 0) {
      const allDevices = await Device.find({ accountId: { $in: accountIds } }, { accountId: 1 }).lean();
      for (const d of allDevices) {
        deviceCounts[d.accountId] = (deviceCounts[d.accountId] ?? 0) + 1;
      }

      const allSessions = await Session
        .find({ accountId: { $in: accountIds } }, { accountId: 1, lastSeenAt: 1 })
        .lean();
      for (const s of allSessions) {
        const existing = lastSeenMap[s.accountId];
        if (!existing || (s.lastSeenAt && new Date(s.lastSeenAt) > new Date(existing))) {
          lastSeenMap[s.accountId] = s.lastSeenAt;
        }
      }

      // Human identity for the admin UI: an admin must never have to read UUIDs
      // to know who is in their workspace. Only the username is exposed; a
      // member's email stays private even from workspace owners/admins.
      const accounts = await Account
        .find({ _id: { $in: accountIds } }, { id: 1, username: 1 })
        .lean();
      for (const a of accounts) accountMap[a._id] = a;
    }

    const enriched = members.map((m) => {
      const acct = accountMap[m.accountId];
      return {
        userId: m.accountId,
        username: acct?.username ?? null,
        role: m.role,
        deviceCount: deviceCounts[m.accountId] ?? 0,
        lastSeen: lastSeenMap[m.accountId] ?? null,
        createdAt: m.createdAt,
      };
    });

    return reply.send({ workspaceId, members: enriched });
  });

  app.delete('/workspaces/:id/members/:uid', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const workspaceId = req.params.id;
    const targetUserId = req.params.uid;
    const ownerCheck = await requirePlanAndOwner(app, req, reply, workspaceId);
    if (!ownerCheck) return;

    if (targetUserId === req.userId) {
      return reply.status(400).send({ error: 'self_removal', message: 'Owners cannot remove themselves.' });
    }

    const removed = await transaction(async (client) => {
      const result = await client.query(
        'DELETE FROM workspace_members WHERE workspace_id = $1 AND account_id = $2',
        [workspaceId, targetUserId]
      );
      if (result.rowCount === 0) return false;
      await removeMemberKeyMaterial(client, workspaceId, targetUserId);
      return true;
    });
    if (!removed) {
      return reply.status(404).send({ error: 'not_found', message: 'Member not found in this workspace.' });
    }

    // Workspace removal drops the membership only. Account-scoped sessions are
    // NOT revoked here; that would log the member out of unrelated workspaces.
    // Per-request membership checks remain the access guard.
    return reply.send({ deleted: true, workspaceId, userId: targetUserId });
  });

  app.get('/workspaces/:id/devices', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const workspaceId = req.params.id;
    const ownerCheck = await requirePlanAndOwner(app, req, reply, workspaceId);
    if (!ownerCheck) return;

    const members = await WorkspaceMember.find({ workspaceId }).lean();
    const accountIds = members.map(m => m.accountId);

    const devices = accountIds.length > 0
      ? (await Device.find({ accountId: { $in: accountIds } }, { accountId: 1, deviceId: 1, label: 1, lastSeen: 1, createdAt: 1 }).lean())
      : [];

    const flat = devices.map(d => ({
      userId: d.accountId,
      deviceId: d.deviceId,
      label: d.label,
      lastSeen: d.lastSeen,
      createdAt: d.createdAt,
    }));

    const sessions = accountIds.length > 0
      ? (await Session.find(
          { accountId: { $in: accountIds }, workspaceId },
          { idHash: 1, accountId: 1, deviceLabel: 1, deviceId: 1, ipSubnet: 1, lastSeenAt: 1, revoked: 1, createdAt: 1 }
        ).lean())
      : [];

    const flatSessions = sessions.map(s => ({
      userId: s.accountId,
      idHash: s.idHash,
      deviceLabel: s.deviceLabel,
      deviceId: s.deviceId,
      ipSubnet: s.ipSubnet,
      lastSeenAt: s.lastSeenAt,
      revoked: Boolean(s.revoked),
      createdAt: s.createdAt,
    }));

    return reply.send({ workspaceId, devices: flat, sessions: flatSessions });
  });

  app.delete('/sessions/:hash', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const sessionHash = req.params.hash;
    if (!sessionHash || typeof sessionHash !== 'string') {
      return reply.status(400).send({ error: 'invalid_hash', message: 'Valid session hash required.' });
    }

    const session = await Session.findOne({ idHash: sessionHash }).lean();
    if (!session) {
      return reply.status(404).send({ error: 'not_found', message: 'Session not found.' });
    }

    if (!isEnterpriseMode()) {
      // Org-first, like the gate at admin.js:33. Reading only the account subscription
      // refuses a workspace owner whose team plan is carried by the org subscription,
      // which is how every team org is provisioned. The workspace comes from the
      // session being revoked, not from a route param that does not exist here.
      const { Subscription, OrgSubscription } = require('../models');
      const sub = await Subscription.findOne({ accountId: req.userId }).lean();
      const ws = session.workspaceId
        ? await Workspace.findById(session.workspaceId, { orgId: 1 }).lean()
        : null;
      const orgSub = ws?.orgId ? await OrgSubscription.findOne({ orgId: ws.orgId }).lean() : null;
      const plan = resolvePlanForAccount({ orgSub, sub });
      if (plan !== 'team' && plan !== 'enterprise') {
        return reply.status(403).send({ error: 'forbidden', message: 'Team or Enterprise plan required.' });
      }
    }

    if (session.accountId !== req.userId) {
      if (session.workspaceId) {
        const owned = await Workspace.find(
          { ownerId: req.userId, _id: session.workspaceId },
          { _id: 1 }
        ).lean();
        if (owned.length === 0) {
          return reply.status(403).send({
            error: 'forbidden',
            message: 'You can only revoke sessions issued by workspaces you own.',
          });
        }
      } else {
        return reply.status(403).send({
          error: 'forbidden',
          message: 'Account-wide sessions can only be revoked by the account owner.',
        });
      }
    }

    await Session.updateOne({ idHash: sessionHash }, { revoked: true });
    return reply.send({ revoked: true, sessionHash });
  });

  app.get('/workspaces/:id/audit', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const workspaceId = req.params.id;
    const access = await requireAuditAccess(app, req, reply, workspaceId);
    if (!access) return;

    const fromTs = parseInt(req.query.from, 10);
    const toTs = parseInt(req.query.to, 10);

    const filter = { workspaceId };
    if (Number.isFinite(fromTs) || Number.isFinite(toTs)) {
      filter.createdAt = {};
      if (Number.isFinite(fromTs)) filter.createdAt.$gte = new Date(fromTs);
      if (Number.isFinite(toTs)) filter.createdAt.$lte = new Date(toTs);
    }

    const requestedLimit = parseInt(req.query.limit ?? '100', 10);
    const limit = Math.min(Number.isFinite(requestedLimit) && requestedLimit > 0 ? requestedLimit : 100, 500);

    const logs = await AuditLog
      .find(filter)
      .sort({ createdAt: -1 })
      .limit(limit)
      .lean();

    const result = await Promise.all(logs.map((log) => serializeAuditLog(log, (err) => {
      console.warn('[admin] failed to decrypt audit metadata:', err?.message);
    })));

    return reply.send({ workspaceId, logs: result });
  });
}

module.exports = adminRoutes;
module.exports.requirePlanAndOwner = requirePlanAndOwner;
module.exports.requireAuditAccess = requireAuditAccess;

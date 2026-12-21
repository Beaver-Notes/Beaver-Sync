'use strict';

const { AuditLog, Workspace, OrgMember, OrgSubscription, Subscription } = require('../models');
const { serializeAuditLog } = require('../lib/audit');
const { requireAuditAccess } = require('./admin');
const { isEnterpriseMode } = require('../lib/license');
const { resolvePlanForAccount } = require('../lib/plans');

const AUDIT_BODY_LIMIT = parseInt(process.env.AUDIT_BODY_LIMIT_BYTES ?? '4096', 10);

const rateLimit = {
  config: {
    security: { public: false },
    rateLimit: {
      max: parseInt(process.env.AUDIT_RATE_LIMIT_PER_MINUTE ?? '30', 10),
      timeWindow: '1 minute',
    },
  },
  bodyLimit: AUDIT_BODY_LIMIT,
};

async function auditRoutes(app) {
  await app.register(require('../middleware/auth'));

  const protect = { preHandler: [app.authenticate] };

  app.get('/', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const workspaceId = req.query.workspaceId;
    const orgId = req.query.orgId;

    const fromTs = parseInt(req.query.from, 10);
    const toTs = parseInt(req.query.to, 10);
    const requestedLimit = parseInt(req.query.limit ?? '100', 10);
    const limit = Math.min(Number.isFinite(requestedLimit) && requestedLimit > 0 ? requestedLimit : 100, 500);

    const buildFilter = (base) => {
      const filter = { ...base };
      if (Number.isFinite(fromTs) || Number.isFinite(toTs)) {
        filter.createdAt = {};
        if (Number.isFinite(fromTs)) filter.createdAt.$gte = new Date(fromTs);
        if (Number.isFinite(toTs)) filter.createdAt.$lte = new Date(toTs);
      }
      return filter;
    };

    const listLogs = async (filter) => {
      const logs = await AuditLog
        .find(filter, { accountIdHash: 1, workspaceId: 1, action: 1, metadataSealed: 1, ipSubnet: 1, createdAt: 1 })
        .sort({ createdAt: -1 })
        .limit(limit)
        .lean();
      return Promise.all(logs.map((log) => serializeAuditLog(log)));
    };

    // Organisation-wide compliance audit: Enterprise org owners only. The
    // workspace set comes from the org row, never from caller-supplied ids, so
    // another org's logs cannot be pulled into the result.
    if (orgId !== undefined && orgId !== null && orgId !== '') {
      if (typeof orgId !== 'string') {
        return reply.status(400).send({ error: 'validation_error', message: 'orgId must be a string.' });
      }
      const membership = await OrgMember.findOne({ orgId, accountId: req.userId }).lean();
      if (!membership || membership.role !== 'owner') {
        return reply.status(403).send({ error: 'forbidden', message: 'Organization owner access required.' });
      }
      if (!isEnterpriseMode()) {
        const [orgSub, sub] = await Promise.all([
          OrgSubscription.findOne({ orgId }).lean(),
          Subscription.findOne({ accountId: req.userId }).lean(),
        ]);
        if (resolvePlanForAccount({ orgSub, sub }) !== 'enterprise') {
          return reply.status(403).send({ error: 'forbidden', message: 'Audit logs require an Enterprise plan.' });
        }
      }

      let filterBase;
      if (workspaceId !== undefined && workspaceId !== null && workspaceId !== '') {
        if (typeof workspaceId !== 'string') {
          return reply.status(400).send({ error: 'validation_error', message: 'workspaceId must be a string.' });
        }
        const ws = await Workspace.findById(workspaceId, { id: 1, orgId: 1 }).lean();
        if (!ws || ws.orgId !== orgId) {
          return reply.status(404).send({ error: 'not_found', message: 'Workspace not found in this organization.' });
        }
        filterBase = { workspaceId: ws.id };
      } else {
        const orgWorkspaces = await Workspace.find({ orgId }, { id: 1 }).lean();
        const workspaceIds = orgWorkspaces.map((ws) => ws.id);
        if (workspaceIds.length === 0) return reply.send({ logs: [] });
        filterBase = { workspaceId: { $in: workspaceIds } };
      }

      return reply.send({ logs: await listLogs(buildFilter(filterBase)) });
    }

    if (!workspaceId || typeof workspaceId !== 'string') {
      return reply.status(400).send({ error: 'validation_error', message: 'workspaceId query parameter is required.' });
    }

    // Workspace-scoped audit: workspace owner OR owner of the owning org, plan
    // resolved org-first. Enterprise-only because plans.js gates flags.audit.
    const access = await requireAuditAccess(app, req, reply, workspaceId);
    if (!access) return;

    return reply.send({ logs: await listLogs(buildFilter({ workspaceId })) });
  });
}

module.exports = auditRoutes;

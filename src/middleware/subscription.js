'use strict';

const fp = require('fastify-plugin');
const { Subscription, Workspace, WorkspaceMember } = require('../models');
const { getQuotaBytes, getDeviceLimit, isFreePlan, resolvePlanForAccount } = require('../lib/plans');
const { isEnterpriseMode } = require('../lib/license');
const { resolveOrgSubscription, orgIdFromReq } = require('../lib/plan-resolution');

async function subscriptionPlugin(app) {
  app.decorate('requireActiveSync', async function (req, reply) {
    if (isEnterpriseMode()) return;

    let sub = await Subscription.findOne({ accountId: req.userId }).lean();

    if (!sub) {
      await Subscription.create({
        accountId: req.userId,
        plan: 'free',
        status: 'active',
        storageQuotaBytes: 0,
        createdAt: new Date(),
      });
      sub = await Subscription.findOne({ accountId: req.userId }).lean();
    }

    const resolved = orgIdFromReq(req);
    let orgId = resolved.orgId;
    const workspaceId = resolved.workspaceId;
    if (!orgId && workspaceId && typeof workspaceId === 'string') {
      const ws = await Workspace.findById(workspaceId, { orgId: 1 }).lean();
      if (ws) orgId = ws.orgId;
    }
    const orgSub = orgId ? await resolveOrgSubscription(orgId, req.userId) : null;
    req.orgSubscription = orgSub || null;

    // Grace means billing is retrying, not that a paid write is authorised:
    // sends stay blocked with a renew prompt; pulls still work for collaboration.
    if (sub.status === 'expired' || sub.status === 'grace_period') {
      return reply.status(402).send({
        error: 'sync_inactive',
        message: 'Your subscription has expired. Renew to continue syncing.',
        upgradeUrl: 'https://beaver.app/sync',
      });
    }

    req.subscription = sub;
  });

  app.decorate('requirePaidWrite', async function (req, reply) {
    if (isEnterpriseMode()) return;

    const sub = req.subscription;
    const plan = resolvePlanForAccount({ orgSub: req.orgSubscription, sub });
    if (!sub || isFreePlan(plan)) {
      return reply.status(402).send({
        error: 'plan_upgrade_required',
        message: 'Cloud sync requires a paid plan. Upgrade to start syncing.',
        upgradeUrl: 'https://beaver.app/sync',
      });
    }
  });

  app.decorate('checkStorageQuota', async function (req, reply, ...args) {
    if (isEnterpriseMode()) return;

    const sub = req.subscription;
    if (!sub) return;

    // A hook is called with `(request, reply, done)`, so `args[0]` is Fastify's
    // callback on every real request, not a byte count: `number + function`
    // turned `projectedUsage` into a string, every comparison below was false and
    // no HTTP write was ever metered (S-36). Only a caller passing a number —
    // the unit tests — may set the size explicitly.
    const explicitBytes = typeof args[0] === 'number' ? args[0] : undefined;
    const bodyBytes = typeof req.body?.sizeBytes === 'number' ? req.body.sizeBytes : undefined;
    const headerBytes = parseInt(req.headers?.['content-length'] ?? '0', 10);
    const incomingBytes = explicitBytes
      ?? bodyBytes
      ?? (Number.isFinite(headerBytes) ? headerBytes : 0);

    const orgSub = req.orgSubscription;
    const effectivePlan = resolvePlanForAccount({ orgSub, sub });

    // Membership is checked for ANY workspaceId, not just when an org
    // subscription exists: otherwise a personal-plan caller can add a foreign
    // workspace id and get its storage ledger credited with their commits.
    //
    // The id does not always arrive in the body: a binary `PUT /assets/:key`
    // (what the client uses for any asset too large for the batch cap) has no
    // JSON body and carries it in the `x-workspace-id` header. Reading the body
    // alone metered those uploads against the account-level bucket, so a
    // workspace already past its quota kept accepting assets (S-36).
    const workspaceId = orgIdFromReq(req).workspaceId;
    if (workspaceId) {
      const membership = await WorkspaceMember.findOne({ workspaceId, accountId: req.userId }).lean();
      if (!membership) {
        return reply.status(403).send({ error: 'forbidden', message: 'Not a member of this workspace.' });
      }

      const allowedWriteRoles = new Set(['owner', 'editor']);
      if (!allowedWriteRoles.has(membership.role)) {
        return reply.status(403).send({ error: 'forbidden', message: 'Write access requires owner or editor role in this workspace.' });
      }

      const ws = await Workspace.findById(workspaceId, { storageUsedBytes: 1 }).lean();
      if (!ws) {
        return reply.status(404).send({ error: 'not_found', message: 'Workspace not found.' });
      }

      if (effectivePlan === 'enterprise') {
        req.workspaceId = workspaceId;
        return;
      }

      const quotaBytes = getQuotaBytes(effectivePlan, orgSub?.seats);
      const projectedUsage = ws.storageUsedBytes + incomingBytes;
      if (projectedUsage > quotaBytes) {
        const usedMB = (ws.storageUsedBytes / 1_048_576).toFixed(1);
        const quotaMB = (quotaBytes / 1_048_576).toFixed(0);
        return reply.status(507).send({
          error: 'storage_quota_exceeded',
          message: `Workspace storage full: ${usedMB} MB used of ${quotaMB} MB.`,
          storageUsedBytes: ws.storageUsedBytes,
          storageQuotaBytes: quotaBytes,
          upgradeUrl: 'https://beaver.app/sync',
        });
      }

      req.workspaceId = workspaceId;
      return;
    }

    if (effectivePlan === 'enterprise') return;

    const quotaBytes = getQuotaBytes(effectivePlan, orgSub?.seats);
    // A plan with no cloud storage has to refuse here too. This branch used to
    // return early on `quotaBytes <= 0`, so the same `0` meant "refused" for a
    // workspace write (S-37) and "unlimited" for an account-scoped one: a free
    // account could not sync a workspace and could still upload everything
    // outside one.
    if (quotaBytes <= 0) {
      return reply.status(507).send({
        error: 'storage_quota_exceeded',
        message: `${effectivePlan} includes no cloud storage.`,
        storageUsedBytes: sub.storageUsedBytes,
        storageQuotaBytes: 0,
        upgradeUrl: 'https://beaver.app/sync',
      });
    }

    const projectedUsage = sub.storageUsedBytes + incomingBytes;
    if (projectedUsage > quotaBytes) {
      const usedMB  = (sub.storageUsedBytes / 1_048_576).toFixed(1);
      const quotaMB = (quotaBytes / 1_048_576).toFixed(0);

      return reply.status(507).send({
        error: 'storage_quota_exceeded',
        message: `Storage full: ${usedMB} MB used of ${quotaMB} MB.`,
        storageUsedBytes: sub.storageUsedBytes,
        storageQuotaBytes: quotaBytes,
        upgradeUrl: 'https://beaver.app/sync',
      });
    }
  });

  app.decorate('checkDeviceLimit', async function (req, reply) {
    if (isEnterpriseMode()) return;

    const sub = req.subscription;
    if (!sub) return;

    const MAX_DEVICES = getDeviceLimit(resolvePlanForAccount({ orgSub: req.orgSubscription, sub }));
    if (MAX_DEVICES === null || MAX_DEVICES === undefined) return;

    const { Device } = require('../models');
    const deviceId = req.headers['x-device-id'];

    if (!deviceId) {
      return reply.status(400).send({
        error: 'missing_device_id',
        message: 'X-Device-Id header is required.',
      });
    }

    const existingDevice = await Device.findOne({ accountId: req.userId, deviceId }).lean();

    if (!existingDevice) {
      const deviceCount = await Device.countDocuments({ accountId: req.userId });
      if (deviceCount >= MAX_DEVICES) {
        return reply.status(403).send({
          error: 'device_limit_reached',
          message: `Your plan supports up to ${MAX_DEVICES} devices. Remove a device or upgrade.`,
          upgradeUrl: 'https://beaver.app/sync',
        });
      }
    }
  });
}

module.exports = fp(subscriptionPlugin);

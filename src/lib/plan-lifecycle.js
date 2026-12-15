'use strict';

const crypto = require('crypto');
const { Subscription, Workspace, OrgMember, OrgSubscription } = require('../models');
const { transaction } = require('../db');
const { lockAccountLifecycle } = require('./account-workspace-lifecycle');
const { getQuotaBytes, getHistoryDays, resolvePlanForAccount } = require('./plans');
const { isOrgParticipant } = require('./plan-resolution');

const DAY_MS = 24 * 60 * 60 * 1000;

// Plan ladder, lowest to highest. Used to sync an org subscription up to the
// tier the account actually paid for without ever lowering it — an org may sit
// on a contractually higher tier (e.g. enterprise) than the billing account.
const PLAN_RANK = { free: 0, starter: 1, pro: 2, team: 3, enterprise: 4 };

// Creates paid organization records around the account's existing personal
// workspace when possible. The account-scoped transaction lock makes retries
// converge on the same org/workspace; adoption changes only org_id, preserving
// the workspace ID, membership, sync state, and device-key envelopes.
async function ensurePaidProvisioning(accountId) {
  return transaction(async (client) => {
    await lockAccountLifecycle(client, accountId);

    const { rows: subscriptions } = await client.query(
      'SELECT plan, status FROM subscriptions WHERE account_id = $1 LIMIT 1',
      [accountId]
    );
    const sub = subscriptions[0];
    if (!sub || sub.plan === 'free') return { orgId: null, workspaceId: null };

    const { rows: existing } = await client.query(
      `SELECT w.id, w.org_id
         FROM workspaces w
         JOIN org_members m ON m.org_id = w.org_id
        WHERE m.account_id = $1 AND w.owner_id = $1
        ORDER BY w.created_at ASC, w.id ASC
        LIMIT 1`,
      [accountId]
    );
    if (existing[0]) {
      const orgId = existing[0].org_id;
      const { rows: orgSubscriptions } = await client.query(
        'SELECT plan, status, seats FROM org_subscriptions WHERE org_id = $1 LIMIT 1',
        [orgId]
      );
      const orgSub = orgSubscriptions[0];
      const orgRank = PLAN_RANK[orgSub?.plan] ?? -1;
      if (sub.status === 'active' && orgRank < PLAN_RANK[sub.plan]) {
        await client.query(
          `UPDATE org_subscriptions
              SET plan = $1, status = 'active', storage_quota_bytes = $2
            WHERE org_id = $3`,
          [sub.plan, getQuotaBytes(sub.plan, orgSub?.seats ?? 1), orgId]
        );
      }
      return { orgId, workspaceId: existing[0].id };
    }

    const { rows: personalWorkspaces } = await client.query(
      `SELECT id, created_at
         FROM workspaces
        WHERE owner_id = $1 AND org_id IS NULL
        ORDER BY created_at ASC, id ASC
        LIMIT 1`,
      [accountId]
    );

    const orgId = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const slug = `org-${crypto.randomUUID()}`;
    const quotaBytes = getQuotaBytes(sub.plan, 1);
    await client.query(
      'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1, $2, $3, $4)',
      [orgId, '', slug, createdAt]
    );
    await client.query(
      `INSERT INTO org_members (org_id, account_id, role, created_at)
       VALUES ($1, $2, 'owner', $3)`,
      [orgId, accountId, createdAt]
    );
    await client.query(
      `INSERT INTO org_subscriptions
        (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
       VALUES ($1, $2, $3, 'active', 1, $4, 0, $5)`,
      [crypto.randomUUID(), orgId, sub.plan, quotaBytes, createdAt]
    );

    let workspaceId;
    if (personalWorkspaces[0]) {
      workspaceId = personalWorkspaces[0].id;
      await client.query(
        'UPDATE workspaces SET org_id = $1 WHERE id = $2 AND owner_id = $3 AND org_id IS NULL',
        [orgId, workspaceId, accountId]
      );
    } else {
      workspaceId = crypto.randomUUID();
      await client.query(
        `INSERT INTO workspaces (id, name_encrypted, owner_id, org_id, created_at)
         VALUES ($1, '', $2, $3, $4)`,
        [workspaceId, accountId, orgId, createdAt]
      );
    }

    await client.query(
      `INSERT INTO workspace_members (workspace_id, account_id, role, created_at)
       VALUES ($1, $2, 'owner', $3)
       ON CONFLICT (workspace_id, account_id) DO UPDATE SET role = 'owner'`,
      [workspaceId, accountId, createdAt]
    );
    await client.query(
      `INSERT INTO sync_workspace_state (workspace_id, status, generation, updated_at)
       VALUES ($1, 'empty', 0, $2)
       ON CONFLICT (workspace_id) DO NOTHING`,
      [workspaceId, createdAt]
    );

    return { orgId, workspaceId };
  });
}

async function checkDowngrade(accountId, fromPlan, toPlan) {
  const sub = await Subscription.findOne({ accountId }).lean();
  const usedBytes = sub?.storageUsedBytes ?? 0;
  const newQuota = getQuotaBytes(toPlan);
  if (usedBytes > newQuota) {
    return { ok: false, reason: 'storage', usedBytes, quotaBytes: newQuota };
  }
  return { ok: true };
}

async function downgradeAtPeriodEnd(accountId) {
  const sub = await Subscription.findOne({ accountId }).lean();
  if (!sub || sub.plan === 'free') return { alreadyFree: true, ok: true };
  const renewsAtMs = sub.renewsAt ? new Date(sub.renewsAt).getTime() : 0;
  if (renewsAtMs && renewsAtMs > Date.now()) {
    return { pending: true, renewsAt: sub.renewsAt, ok: false };
  }
  const check = await checkDowngrade(accountId, sub.plan, 'free');
  if (!check.ok) return check;
  await Subscription.updateOne({ accountId }, { $set: { plan: 'free', status: 'expired', storageQuotaBytes: getQuotaBytes('free') } });
  try {
    const owned = await OrgMember.find({ accountId, role: 'owner' }).lean();
    for (const m of owned) {
      await OrgSubscription.updateOne({ orgId: m.orgId }, { $set: { plan: 'free', status: 'expired', storageQuotaBytes: getQuotaBytes('free') } });
    }
  } catch {}
  return { ok: true };
}

// Lower bound (epoch ms) for serving history to a plan. null days (enterprise)
// means unlimited history → returns 0 so no clamp applies.
function historyCutoffTs(plan, now = Date.now()) {
  const days = getHistoryDays(plan);
  if (days === null) return 0;
  return now - days * DAY_MS;
}

// Resolves the effective plan for an account (org subscription wins when the
// workspace belongs to a team/enterprise org AND the account participates in
// that org) and returns the history cutoff. A note collaborator who is not a
// workspace/org member must never inherit the org's window — their personal
// plan (free → 0 days) governs instead.
async function historyCutoffForAccount(accountId, workspaceId = null) {
  const sub = await Subscription.findOne({ accountId }).lean();
  let orgSub = null;
  if (workspaceId) {
    const ws = await Workspace.findById(workspaceId, { orgId: 1 }).lean();
    if (ws?.orgId && (await isOrgParticipant(ws.orgId, accountId))) {
      orgSub = await OrgSubscription.findOne({ orgId: ws.orgId }).lean();
    }
  }
  const plan = resolvePlanForAccount({ orgSub, sub });
  return { plan, cutoffTs: historyCutoffTs(plan) };
}

module.exports = { ensurePaidProvisioning, checkDowngrade, downgradeAtPeriodEnd, historyCutoffTs, historyCutoffForAccount };

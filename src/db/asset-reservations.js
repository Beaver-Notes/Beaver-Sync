'use strict';

const crypto = require('crypto');
const { query, transaction } = require('./postgres');
const { getQuotaBytes } = require('../lib/plans');
const { isEnterpriseMode } = require('../lib/license');

const RESERVATION_TTL_SECONDS = 3600;
// Expired pending reservations keep blocking quota and their uploaded object
// stays alive for this grace window before the reaper deletes it. Covers a
// confirm arriving just after the presign TTL and prevents cycling a batch
// through expiry to multiply orphaned R2 objects.
const PENDING_REAP_GRACE_SECONDS = 600;
const ASSET_RESERVATION_ADVISORY_KEY = 930746;

function hashAccountId(accountId) {
  const h = crypto.createHash('md5').update(String(accountId)).digest();
  return h.readInt32BE(0);
}

async function advisoryLock(client, accountId) {
  const key2 = hashAccountId(accountId);
  await client.query('SELECT pg_advisory_xact_lock($1, $2)', [ASSET_RESERVATION_ADVISORY_KEY, key2]);
}

// Sum of live pending reservations for scope. Parameterized SQL only.
async function sumPendingForAccount(accountId, workspaceId, client) {
  const q = client ? (t, p) => client.query(t, p) : query;
  let sql;
  let params;
  if (workspaceId) {
    sql = `SELECT COALESCE(SUM(size_bytes),0)::bigint AS total FROM asset_reservations WHERE account_id=$1 AND workspace_id=$2 AND status='pending' AND expires_at > NOW() - ($3 || ' seconds')::interval`;
    params = [accountId, workspaceId, String(PENDING_REAP_GRACE_SECONDS)];
  } else {
    sql = `SELECT COALESCE(SUM(size_bytes),0)::bigint AS total FROM asset_reservations WHERE account_id=$1 AND workspace_id IS NULL AND status='pending' AND expires_at > NOW() - ($2 || ' seconds')::interval`;
    params = [accountId, String(PENDING_REAP_GRACE_SECONDS)];
  }
  const { rows } = await q(sql, params);
  return Number(rows[0]?.total ?? 0);
}

// Resolve effective quota and used bytes for account/workspace. Uses parameterized queries via client if provided.
async function resolveQuotaAndUsed(accountId, workspaceId, client) {
  if (isEnterpriseMode()) return { quota: Number.MAX_SAFE_INTEGER, used: 0, plan: 'enterprise' };
  const q = client ? (t, p) => client.query(t, p) : query;

  // Try org/workspace path if workspaceId given
  if (workspaceId) {
    const { rows: wsRows } = await q('SELECT org_id, storage_used_bytes FROM workspaces WHERE id=$1', [workspaceId]);
    const ws = wsRows[0];
    if (ws) {
      // Resolve plan: prefer org subscription if member, else the workspace
      // owner's personal subscription (a free invited collaborator on a paid
      // owner's workspace is metered against the owner's plan, not their own).
      let plan = 'free';
      let seats = 1;
      const wsOwnerRows = await q('SELECT owner_id FROM workspaces WHERE id=$1', [workspaceId]);
      const wsOwnerId = wsOwnerRows.rows[0]?.owner_id ?? null;
      if (ws.org_id) {
        const { rows: orgSubRows } = await q('SELECT plan, seats FROM org_subscriptions WHERE org_id=$1', [ws.org_id]);
        const orgSub = orgSubRows[0];
        if (orgSub) {
          const { rows: mem } = await q('SELECT 1 FROM org_members WHERE org_id=$1 AND account_id=$2 LIMIT 1', [ws.org_id, accountId]);
          let isMember = mem.length > 0;
          if (!isMember) {
            const { rows: wm } = await q('SELECT 1 FROM workspace_members WHERE workspace_id=$1 AND account_id=$2 LIMIT 1', [workspaceId, accountId]);
            if (wm.length > 0) isMember = true;
          }
          if (isMember) {
            plan = orgSub.plan;
            seats = orgSub.seats ?? 1;
          }
        }
      }
      if (plan === 'free') {
        const ownerAccount = wsOwnerId || accountId;
        const { rows: subRows } = await q('SELECT plan FROM subscriptions WHERE account_id=$1', [ownerAccount]);
        if (subRows[0]?.plan) plan = subRows[0].plan;
      }
      // Check PLAN_OVERRIDE parity (non-prod)
      if (process.env.NODE_ENV !== 'production' && process.env.PLAN_OVERRIDE) {
        const { VALID_PLANS } = require('../lib/plans');
        if (VALID_PLANS.has(process.env.PLAN_OVERRIDE)) plan = process.env.PLAN_OVERRIDE;
      }
      let quota = getQuotaBytes(plan, seats);
      // Allow DB override for tests (org_subscriptions.storage_quota_bytes)
      if (ws.org_id) {
        const { rows: orgSubOverride } = await q('SELECT storage_quota_bytes FROM org_subscriptions WHERE org_id=$1', [ws.org_id]);
        const override = orgSubOverride[0]?.storage_quota_bytes;
        if (override != null && Number(override) > 0 && Number(override) < quota) quota = Number(override);
        if (override != null && Number(override) > 0 && plan === 'free') quota = Number(override);
      }
      const used = Number(ws.storage_used_bytes ?? 0);
      // Enterprise unlimited
      if (plan === 'enterprise') return { quota: Number.MAX_SAFE_INTEGER, used, plan };
      return { quota, used, plan };
    }
  }

  // Personal/account scope
  const { rows: subRows } = await q('SELECT plan, status, storage_used_bytes, storage_quota_bytes FROM subscriptions WHERE account_id=$1', [accountId]);
  const sub = subRows[0] || null;
  let plan = sub?.plan ?? 'free';
  const seats = 1;
  // Try org fallback via orgIdFromReq-style: if no workspace, plan is just sub plan
  if (process.env.NODE_ENV !== 'production' && process.env.PLAN_OVERRIDE) {
    const { VALID_PLANS } = require('../lib/plans');
    if (VALID_PLANS.has(process.env.PLAN_OVERRIDE)) plan = process.env.PLAN_OVERRIDE;
  }
  // Allow tests / admin to override quota via DB column (if set and < plan quota, honor it)
  let quota = getQuotaBytes(plan, seats);
  if (sub?.storage_quota_bytes != null && Number(sub.storage_quota_bytes) > 0 && Number(sub.storage_quota_bytes) < quota) {
    quota = Number(sub.storage_quota_bytes);
  }
  // Also handle free plan with explicit quota override (e.g., test sets 1024)
  if (sub?.storage_quota_bytes != null && Number(sub.storage_quota_bytes) > 0 && plan === 'free') {
    quota = Number(sub.storage_quota_bytes);
  }
  const used = Number(sub?.storage_used_bytes ?? 0);
  if (plan === 'enterprise') return { quota: Number.MAX_SAFE_INTEGER, used, plan };
  return { quota, used, plan };
}

/**
 * Attempt to reserve quota for presign batch.
 * Must be called within advisory lock to prevent concurrent overcommit.
 * Returns { ok: true, reservedBytes } or { ok: false, quota, used, pending, requested }.
 */
async function reserveForPresign({ accountId, workspaceId, items }) {
  // items: [{ assetKey, sizeBytes }]
  const requestedTotal = items.reduce((s, it) => s + (Number(it.sizeBytes) || 0), 0);

  // Fast path: enterprise or quota 0 edge? Still need transaction for consistency
  return transaction(async (client) => {
    await advisoryLock(client, accountId);

    const { quota, used } = await resolveQuotaAndUsed(accountId, workspaceId, client);
    // Unlimited enterprise
    if (quota === Number.MAX_SAFE_INTEGER) {
      // Insert reservations without quota check
      const now = new Date();
      const expiresAt = new Date(now.getTime() + RESERVATION_TTL_SECONDS * 1000);
      for (const it of items) {
        const id = crypto.randomUUID();
        await client.query(
          `INSERT INTO asset_reservations (id, account_id, workspace_id, asset_key, size_bytes, status, expires_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
          [id, accountId, workspaceId || null, it.assetKey, it.sizeBytes, 'pending', expiresAt.toISOString(), now.toISOString()]
        );
      }
      return { ok: true, reservedBytes: requestedTotal };
    }

    if (quota <= 0) {
      // No quota (free tier) -> block any positive size
      if (requestedTotal > 0) {
        const pending = await sumPendingForAccount(accountId, workspaceId, client);
        return { ok: false, quota, used, pending, requested: requestedTotal };
      }
    }

    const pending = await sumPendingForAccount(accountId, workspaceId, client);
    const projected = used + pending + requestedTotal;
    if (projected > quota) {
      return { ok: false, quota, used, pending, requested: requestedTotal };
    }

    const now = new Date();
    const expiresAt = new Date(now.getTime() + RESERVATION_TTL_SECONDS * 1000);
    for (const it of items) {
      const id = crypto.randomUUID();
      await client.query(
        `INSERT INTO asset_reservations (id, account_id, workspace_id, asset_key, size_bytes, status, expires_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [id, accountId, workspaceId || null, it.assetKey, it.sizeBytes, 'pending', expiresAt.toISOString(), now.toISOString()]
      );
    }
    return { ok: true, reservedBytes: requestedTotal };
  });
}

/**
 * Confirm reservations for keys that have been verified in R2.
 * Marks pending->confirmed and returns number confirmed.
 * Idempotent: second call for same keys is no-op.
 */
async function confirmReservations({ accountId, workspaceId, keys, sizeByKey }) {
  return transaction(async (client) => {
    await advisoryLock(client, accountId);
    const { quota, used } = await resolveQuotaAndUsed(accountId, workspaceId, client);
    const ws = workspaceId || null;
    const scopeSql = ws ? 'workspace_id=$2' : 'account_id=$2 AND workspace_id IS NULL';
    const scopeParam = ws ? ws : accountId;
    const toConfirm = [];
    const toInsert = [];
    let newTotal = 0;

    for (const assetKey of keys) {
      const sizeBytes = sizeByKey.get(assetKey);
      if (sizeBytes == null) continue;
      const confirmed = await client.query(
        `SELECT 1 FROM asset_reservations WHERE status='confirmed' AND asset_key=$1 AND ${scopeSql} LIMIT 1`,
        [assetKey, scopeParam]
      );
      if (confirmed.rows.length > 0) continue;
      const pending = await client.query(
        `SELECT id FROM asset_reservations
          WHERE status='pending' AND asset_key=$1 AND ${scopeSql}
            AND account_id=$3 AND expires_at > NOW()
          ORDER BY created_at DESC LIMIT 1 FOR UPDATE`,
        [assetKey, scopeParam, accountId]
      );
      if (pending.rows.length > 0) {
        toConfirm.push(pending.rows[0].id);
      } else {
        toInsert.push({ assetKey, sizeBytes });
      }
      newTotal += sizeBytes;
    }

    if (quota !== Number.MAX_SAFE_INTEGER && used + newTotal > quota) {
      return { ok: false, confirmed: 0, totalSizeBytes: 0, quota, used, requested: newTotal };
    }

    for (const id of toConfirm) {
      await client.query("UPDATE asset_reservations SET status='confirmed' WHERE id=$1", [id]);
    }
    const now = new Date().toISOString();
    for (const item of toInsert) {
      await client.query(
        `INSERT INTO asset_reservations (id, account_id, workspace_id, asset_key, size_bytes, status, expires_at, created_at)
         VALUES ($1,$2,$3,$4,$5,'confirmed',$6,$6)`,
        [crypto.randomUUID(), accountId, ws, item.assetKey, item.sizeBytes, now]
      );
    }
    if (newTotal > 0) {
      if (ws) {
        await client.query('UPDATE workspaces SET storage_used_bytes = storage_used_bytes + $1 WHERE id = $2', [newTotal, ws]);
      } else {
        await client.query('UPDATE subscriptions SET storage_used_bytes = storage_used_bytes + $1 WHERE account_id = $2', [newTotal, accountId]);
      }
    }
    return { ok: true, confirmed: toConfirm.length + toInsert.length, totalSizeBytes: newTotal };
  });
}

function reservationObjectKey(row) {
  const r2 = require('../services/r2');
  const { decodeAssetKey } = require('../routes/assets-shared');
  const decoded = decodeAssetKey(row.asset_key);
  if (row.workspace_id && decoded?.hashed && decoded.workspaceId === row.workspace_id) {
    return r2.sharedAssetKey(row.workspace_id, row.asset_key);
  }
  return r2.assetKey(row.account_id, row.asset_key);
}

/**
 * Reap expired pending reservations. Returns rows processed.
 * For an abandoned presign upload with no confirmed/active reservation in the
 * same scope, delete the R2 object too (DeleteObject is free on R2). This
 * closes the quota-cycling hole where a user reserves, uploads directly to R2,
 * never confirms, waits for expiry, and repeats. Uses the pending-expiry index;
 * never lists the bucket.
 */
async function reapExpiredReservations() {
  const r2 = require('../services/r2');
  const { rows } = await query(
    `SELECT id, account_id, workspace_id, asset_key
       FROM asset_reservations
      WHERE status='pending'
        AND expires_at <= NOW() - ($1 || ' seconds')::interval
      ORDER BY expires_at ASC
      LIMIT 200`,
    [String(PENDING_REAP_GRACE_SECONDS)]
  );
  let processed = 0;
  for (const row of rows) {
    try {
      const outcome = await transaction(async (client) => {
        // Same advisory lock confirmReservations takes: a confirm either wins
        // and is visible here (so we skip deletion), or waits until the reaper
        // has deleted the expired object/row.
        await advisoryLock(client, row.account_id);
        const locked = await client.query(
          `SELECT id, account_id, workspace_id, asset_key
             FROM asset_reservations
            WHERE id = $1 AND status = 'pending'
              AND expires_at <= NOW() - ($2 || ' seconds')::interval
            FOR UPDATE`,
          [row.id, String(PENDING_REAP_GRACE_SECONDS)]
        );
        if (locked.rows.length === 0) return 'gone';
        const current = locked.rows[0];
        const active = await client.query(
          `SELECT 1 FROM asset_reservations
            WHERE id <> $1 AND asset_key = $2
              AND (status = 'confirmed'
                   OR (status = 'pending' AND expires_at > NOW() - ($3 || ' seconds')::interval))
              AND (($4::text IS NOT NULL AND workspace_id = $4)
                   OR ($4::text IS NULL AND account_id = $5 AND workspace_id IS NULL))
            LIMIT 1`,
          [current.id, current.asset_key, String(PENDING_REAP_GRACE_SECONDS), current.workspace_id, current.account_id]
        );
        if (active.rows.length === 0 && typeof r2.del === 'function') {
          try {
            await r2.del(reservationObjectKey(current));
          } catch (err) {
            console.warn(`[asset-reservations] orphan delete failed for ${current.asset_key}:`, err?.message);
            // Keep the reservation row so the next sweep retries the delete;
            // dropping it would orphan the object forever and reopen cycling.
            return 'retry';
          }
        }
        await client.query('DELETE FROM asset_reservations WHERE id = $1', [current.id]);
        return 'deleted';
      });
      if (outcome === 'deleted') processed++;
    } catch (err) {
      console.warn('[asset-reservations] reap row failed:', err?.message);
    }
  }
  return processed;
}

module.exports = {
  RESERVATION_TTL_SECONDS,
  PENDING_REAP_GRACE_SECONDS,
  ASSET_RESERVATION_ADVISORY_KEY,
  hashAccountId,
  reserveForPresign,
  confirmReservations,
  reapExpiredReservations,
  sumPendingForAccount,
  resolveQuotaAndUsed,
};

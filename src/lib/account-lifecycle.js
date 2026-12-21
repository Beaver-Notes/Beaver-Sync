'use strict';

// Account deletion is a two-phase lifecycle: a password-confirmed request
// stores a plan and revokes every credential, then a purge worker applies the
// plan after a 30-day retention window. Data is untouched until the purge so a
// one-time restore token can bring the account back.

const crypto = require('crypto');
const { query, transaction } = require('../db/postgres');
const { hashSessionId } = require('./crypto');
const { deleteAccountData } = require('../repositories/account');

const DELETION_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const PENDING_DELETION_MESSAGE = 'This account is pending deletion. Restore it before signing in again.';

function pendingDeletionReply(reply) {
  return reply.status(403).send({
    error: 'account_pending_deletion',
    message: PENDING_DELETION_MESSAGE,
  });
}

function hashRestoreToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function restoreTokenMatches(stored, candidate) {
  if (typeof stored !== 'string' || typeof candidate !== 'string') return false;
  const a = Buffer.from(stored, 'hex');
  const b = Buffer.from(candidate, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function pendingDeletionError() {
  return Object.assign(
    new Error(PENDING_DELETION_MESSAGE),
    { statusCode: 403, code: 'account_pending_deletion' }
  );
}

async function isAccountPendingDeletion(accountId) {
  const { rows } = await query('SELECT 1 FROM account_deletions WHERE account_id = $1', [accountId]);
  return rows.length > 0;
}

async function getPendingDeletion(accountId) {
  const { rows } = await query(
    'SELECT account_id, requested_at, purge_after FROM account_deletions WHERE account_id = $1',
    [accountId]
  );
  return rows[0] || null;
}

// Every workspace the caller owns needs exactly one explicit action. There is
// no implicit delete: losing notes because a workspace id was forgotten is
// irreversible, while a 400 is not.
async function buildDeletionPlan(accountId, workspaceActions) {
  if (workspaceActions !== undefined && !Array.isArray(workspaceActions)) {
    return { error: 'invalid_workspace_actions' };
  }
  const entries = workspaceActions ?? [];
  const { rows: owned } = await query('SELECT id FROM workspaces WHERE owner_id = $1', [accountId]);
  const ownedIds = new Set(owned.map((row) => row.id));
  const seen = new Set();
  const plan = [];

  for (const entry of entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return { error: 'invalid_workspace_action' };
    }
    const { workspaceId, action } = entry;
    if (typeof workspaceId !== 'string' || !ownedIds.has(workspaceId)) {
      return { error: 'unknown_workspace', workspaceId: workspaceId ?? null };
    }
    if (seen.has(workspaceId)) {
      return { error: 'duplicate_workspace_action', workspaceId };
    }
    seen.add(workspaceId);

    if (action === 'delete') {
      plan.push({ workspaceId, action: 'delete' });
      continue;
    }
    if (action === 'transfer') {
      const newOwnerId = entry.newOwnerId;
      if (typeof newOwnerId !== 'string' || !newOwnerId || newOwnerId === accountId) {
        return { error: 'invalid_transfer_target', workspaceId };
      }
      const { rows } = await query(
        'SELECT role FROM workspace_members WHERE workspace_id = $1 AND account_id = $2',
        [workspaceId, newOwnerId]
      );
      if (!rows[0]) {
        return { error: 'invalid_transfer_target', workspaceId };
      }
      plan.push({ workspaceId, action: 'transfer', newOwnerId });
      continue;
    }
    return { error: 'invalid_action', workspaceId };
  }

  const missing = [...ownedIds].filter((id) => !seen.has(id));
  if (missing.length > 0) {
    return { error: 'workspace_action_required', workspaceId: missing[0] };
  }
  return { plan };
}

// Stores the plan, revokes every credential and returns the one-time restore
// token (only its hash is persisted). Returns null when a request already
// exists, so the caller can answer 409 without racing.
async function requestAccountDeletion(accountId, plan) {
  const restoreToken = crypto.randomBytes(32).toString('base64url');
  const restoreTokenHash = hashRestoreToken(restoreToken);
  const requestedAt = new Date();
  const purgeAfter = new Date(requestedAt.getTime() + DELETION_RETENTION_MS);

  try {
    await transaction(async (client) => {
      await client.query(
        `INSERT INTO account_deletions
           (account_id, requested_at, purge_after, plan, restore_token_hash, created_at)
         VALUES ($1, $2, $3, $4::jsonb, $5, $6)`,
        [
          accountId,
          requestedAt.toISOString(),
          purgeAfter.toISOString(),
          JSON.stringify({ workspaceActions: plan }),
          restoreTokenHash,
          requestedAt.toISOString(),
        ]
      );
      await client.query('UPDATE sessions SET revoked = 1 WHERE account_id = $1', [accountId]);
      await client.query('UPDATE refresh_tokens SET revoked = 1 WHERE account_id = $1', [accountId]);
      // Legacy bearer JWTs are stateless; this stamp is what revokes them.
      await client.query('UPDATE accounts SET jwt_revoked_at = NOW() WHERE id = $1', [accountId]);
    });
  } catch (err) {
    if (err?.code === '23505') return null;
    throw err;
  }
  return { restoreToken, purgeAfter };
}

async function restoreAccount(token) {
  const tokenHash = hashRestoreToken(token);
  const { rows } = await query(
    'SELECT account_id, restore_token_hash, purge_after FROM account_deletions WHERE restore_token_hash = $1',
    [tokenHash]
  );
  const row = rows[0];
  if (!row || !restoreTokenMatches(row.restore_token_hash, tokenHash)) {
    return { status: 'invalid' };
  }
  if (new Date(row.purge_after).getTime() <= Date.now()) {
    return { status: 'expired' };
  }
  const deleted = await query(
    'DELETE FROM account_deletions WHERE account_id = $1 AND restore_token_hash = $2',
    [row.account_id, tokenHash]
  );
  if (deleted.rowCount === 0) return { status: 'invalid' };
  return { status: 'restored' };
}

// Same object cleanup as the old immediate DELETE route: account-owned objects
// plus yjs snapshots of workspaces that are going away. Transferred workspaces
// survive, so their snapshots must not be erased.
async function cleanupAccountObjects(log, { accountId, purgedWorkspaceIds, deletedWorkspaceIds = [], transferredWorkspaceIds }) {
  const r2 = require('../services/r2');
  const keep = new Set(transferredWorkspaceIds);
  const workspaceIds = [...new Set([...purgedWorkspaceIds, ...deletedWorkspaceIds])].filter((id) => !keep.has(id));
  const prefixes = [`${accountId}/`, ...workspaceIds.map((id) => `yjs/${id}/`)];
  const keys = [...new Set((await Promise.all(prefixes.map((p) => r2.listKeys(p)))).flat())];
  const CONCURRENT = 8;
  for (let i = 0; i < keys.length; i += CONCURRENT) {
    await Promise.allSettled(keys.slice(i, i + CONCURRENT).map((key) => r2.del(key)));
  }
  log?.info?.({ accountId, deletedKeys: keys.length, workspaces: workspaceIds.length }, 'Account deletion R2 cleanup complete');
  return keys.length;
}

async function purgeAccountDeletion(accountId, log = console) {
  const outcome = await transaction(async (client) => {
    const { rows } = await client.query(
      'SELECT account_id, plan, purge_after FROM account_deletions WHERE account_id = $1 FOR UPDATE',
      [accountId]
    );
    const row = rows[0];
    if (!row) return null;
    // Re-check under the lock: another worker may have purged it, or the row
    // may not be due yet when passed explicitly.
    if (new Date(row.purge_after).getTime() > Date.now()) return null;

    const plan = typeof row.plan === 'string' ? JSON.parse(row.plan) : row.plan;
    const actions = Array.isArray(plan?.workspaceActions) ? plan.workspaceActions : [];
    const deletedWorkspaceIds = [];
    const transferredWorkspaceIds = [];

    for (const action of actions) {
      if (action?.action === 'delete' && typeof action.workspaceId === 'string') {
        const deleted = await client.query('DELETE FROM workspaces WHERE id = $1 AND owner_id = $2', [action.workspaceId, accountId]);
        // Only claim the R2 cleanup when we actually deleted it: a workspace
        // already transferred elsewhere must keep its snapshots.
        if (deleted.rowCount > 0) deletedWorkspaceIds.push(action.workspaceId);
        continue;
      }
      if (action?.action === 'transfer' && typeof action.workspaceId === 'string' && typeof action.newOwnerId === 'string') {
        const moved = await client.query(
          'UPDATE workspaces SET owner_id = $1 WHERE id = $2 AND owner_id = $3',
          [action.newOwnerId, action.workspaceId, accountId]
        );
        if (moved.rowCount > 0) {
          await client.query(
            `INSERT INTO workspace_members (workspace_id, account_id, role, created_at)
             VALUES ($1, $2, 'owner', $3)
             ON CONFLICT (workspace_id, account_id) DO UPDATE SET role = 'owner'`,
            [action.workspaceId, action.newOwnerId, new Date().toISOString()]
          );
          transferredWorkspaceIds.push(action.workspaceId);
        }
      }
    }

    const { purgedWorkspaceIds } = await deleteAccountData({
      userId: accountId,
      accountIdHash: hashSessionId(accountId),
      client,
    });
    return { accountId, deletedWorkspaceIds, transferredWorkspaceIds, purgedWorkspaceIds };
  });
  if (!outcome) return null;

  try {
    await cleanupAccountObjects(log, outcome);
  } catch (err) {
    // The account rows are already gone; object cleanup can only be logged.
    log?.error?.({ err, accountId }, 'Account deletion R2 cleanup failed');
  }
  return outcome;
}

async function purgeDueAccountDeletions({ log = console, limit = 100 } = {}) {
  const { rows } = await query(
    'SELECT account_id FROM account_deletions WHERE purge_after <= NOW() ORDER BY purge_after ASC LIMIT $1',
    [limit]
  );
  const purged = [];
  for (const row of rows) {
    try {
      const result = await purgeAccountDeletion(row.account_id, log);
      if (result) {
        purged.push(result);
        log?.info?.({ accountId: row.account_id }, 'Account deletion purged');
      }
    } catch (err) {
      log?.error?.({ err, accountId: row.account_id }, 'Account deletion purge failed');
    }
  }
  return purged;
}

module.exports = {
  pendingDeletionError,
  pendingDeletionReply,
  isAccountPendingDeletion,
  getPendingDeletion,
  buildDeletionPlan,
  requestAccountDeletion,
  restoreAccount,
  purgeDueAccountDeletions,
};

'use strict';

const { query, transaction } = require('../db/postgres');

// Seat licensing is not sold through self-serve checkout yet, so orgs created
// before billing provisioned seats sit on the default seats=1 while carrying
// real member counts. The cap only arms once billing has provisioned seats > 1;
// until a per-seat checkout exists it stays inert so those orgs keep working.
// Shared by every org-entry path so SSO JIT cannot bypass the same cap.
// Temporary members are not paid seats and never count toward the cap.
async function seatCapReached(orgId) {
  const { OrgSubscription, OrgMember } = require('../models');
  const sub = await OrgSubscription.findOne({ orgId }).lean();
  if (!sub || !Number.isInteger(sub.seats) || sub.seats <= 1) return false;
  const memberCount = await OrgMember.countDocuments({ orgId, role: { $ne: 'temporary_member' } });
  return memberCount >= sub.seats;
}

async function isScimDeprovisioned(accountId, orgId) {
  const { rows } = await query(
    'SELECT 1 FROM scim_deprovisioned_users WHERE org_id = $1 AND account_id = $2',
    [orgId, accountId]
  );
  return rows.length > 0;
}

async function markScimDeprovisioned(client, orgId, accountId, source = 'scim') {
  // A SCIM block is authoritative until the IdP reactivates the account, so a
  // later manual removal must not downgrade it. A manual block upgrades to
  // scim, never the other way around.
  await client.query(
    `INSERT INTO scim_deprovisioned_users (org_id, account_id, source)
     SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM accounts WHERE id = $2)
     ON CONFLICT (org_id, account_id) DO UPDATE
       SET source = CASE
         WHEN scim_deprovisioned_users.source = 'scim' THEN 'scim'
         ELSE EXCLUDED.source
       END`,
    [orgId, accountId, source]
  );
}

// Without `source` this clears any block (SCIM reactivation is authoritative).
// Admin re-entry paths pass 'manual' so an IdP block keeps its authority.
async function clearScimDeprovisioned(orgId, accountId, source = null) {
  if (source) {
    await query(
      'DELETE FROM scim_deprovisioned_users WHERE org_id = $1 AND account_id = $2 AND source = $3',
      [orgId, accountId, source]
    );
    return;
  }
  await query(
    'DELETE FROM scim_deprovisioned_users WHERE org_id = $1 AND account_id = $2',
    [orgId, accountId]
  );
}

// An admin-issued org invite is an explicit re-entry decision for manual
// removals. IdP (SCIM) blocks stay until the identity provider reactivates.
async function clearManualDeprovisionsForOrg(orgId) {
  await query(
    "DELETE FROM scim_deprovisioned_users WHERE org_id = $1 AND source = 'manual'",
    [orgId]
  );
}

// SCIM deprovisioning logs out only sessions and refresh tokens scoped to the
// target organization's workspaces (including org-scoped SSO sessions). Null
// workspace/password sessions and other organizations keep working.
async function revokeOrgSessionsForAccount(client, orgId, accountId) {
  await client.query(
    `UPDATE sessions SET revoked = 1
      WHERE account_id = $2
        AND workspace_id IN (SELECT id FROM workspaces WHERE org_id = $1)`,
    [orgId, accountId]
  );
  await client.query(
    `UPDATE refresh_tokens SET revoked = 1
      WHERE account_id = $2
        AND workspace_id IN (SELECT id FROM workspaces WHERE org_id = $1)`,
    [orgId, accountId]
  );
}

// Add-only membership grants: an existing owner/admin row must never be
// downgraded by a later JIT or invite join.
async function ensureOrgMembership(accountId, orgId, role = 'member', expiresAt = null) {
  if (await isScimDeprovisioned(accountId, orgId)) return false;
  await query(
    `INSERT INTO org_members (org_id, account_id, role, expires_at, created_at)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (org_id, account_id) DO NOTHING`,
    [orgId, accountId, role, expiresAt, new Date().toISOString()]
  );
  return true;
}

async function ensureWorkspaceMembership(accountId, workspaceId, role = 'editor') {
  const { rows } = await query('SELECT org_id FROM workspaces WHERE id = $1', [workspaceId]);
  const orgId = rows[0]?.org_id;
  if (orgId && await isScimDeprovisioned(accountId, orgId)) return false;
  await query(
    `INSERT INTO workspace_members (workspace_id, account_id, role, created_at)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (workspace_id, account_id) DO NOTHING`,
    [workspaceId, accountId, role, new Date().toISOString()]
  );
  return true;
}

// Only explicitly flagged default workspaces auto-join; removing the flag stops future auto-joins.
async function ensureDefaultOrgWorkspaceMembership(accountId, orgId, role = 'editor') {
  if (await isScimDeprovisioned(accountId, orgId)) return null;
  const { rows } = await query(
    `SELECT id FROM workspaces
      WHERE org_id = $1 AND is_default = TRUE
      ORDER BY created_at ASC, id ASC`,
    [orgId]
  );
  if (!rows.length) return null;
  for (const row of rows) {
    await ensureWorkspaceMembership(accountId, row.id, role);
  }
  return rows[0].id;
}

function isTemporaryExpired(membership) {
  if (!membership || membership.role !== 'temporary_member') return false;
  const raw = membership.expiresAt ?? membership.expires_at;
  if (!raw) return false;
  const ts = raw instanceof Date ? raw.getTime() : new Date(raw).getTime();
  return Number.isFinite(ts) && ts <= Date.now();
}

async function revokeOrgAccessForAccount(client, accountId, orgId) {
  await client.query(
    `DELETE FROM workspace_keys
      WHERE user_id = $1
        AND workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)`,
    [accountId, orgId]
  );
  // The account may still know every workspace key it held: flag the org's
  // workspaces so an online key-holder client rotates them.
  await client.query('UPDATE workspaces SET key_rotation_needed = TRUE WHERE org_id = $1', [orgId]);
  await client.query(
    `DELETE FROM workspace_members
      WHERE account_id = $1
        AND workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)`,
    [accountId, orgId]
  );
  await client.query('DELETE FROM org_keys WHERE org_id = $1 AND user_id = $2', [orgId, accountId]);
  await client.query(
    `DELETE FROM workspace_key_requests
      WHERE account_id = $1
        AND workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)`,
    [accountId, orgId]
  );
  await client.query('DELETE FROM org_members WHERE org_id = $1 AND account_id = $2', [orgId, accountId]);
  await client.query('DELETE FROM org_admin_role_assignments WHERE org_id = $1 AND account_id = $2', [orgId, accountId]);

  // Note-level grants are separate from workspace membership. The note ->
  // workspace mapping is durable through sync rows or an invitation that
  // already carries workspace_id; union both. It stays best-effort for a
  // note with neither, and key rotation protects future content.
  await client.query(
    `DELETE FROM note_keys
      WHERE user_id = $1
        AND note_id IN (
          SELECT DISTINCT note_id FROM yjs_doc_updates
           WHERE workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)
          UNION
          SELECT DISTINCT note_id FROM note_invitations
           WHERE workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)
        )`,
    [accountId, orgId]
  );
  await client.query(
    `DELETE FROM key_distribution_requests
      WHERE user_id = $1
        AND note_id IN (
          SELECT DISTINCT note_id FROM yjs_doc_updates
           WHERE workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)
          UNION
          SELECT DISTINCT note_id FROM note_invitations
           WHERE workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)
        )`,
    [accountId, orgId]
  );
  await client.query(
    `DELETE FROM note_invitations
      WHERE user_id = $1
        AND (
          workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)
          OR note_id IN (
            SELECT DISTINCT note_id FROM yjs_doc_updates
             WHERE workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)
          )
        )`,
    [accountId, orgId]
  );
  await client.query(
    `DELETE FROM note_join_requests
      WHERE account_id = $1
        AND note_id IN (
          SELECT DISTINCT note_id FROM yjs_doc_updates
           WHERE workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)
        )`,
    [accountId, orgId]
  );
  await client.query(
    `DELETE FROM workspace_invites
      WHERE invited_account_id = $1
        AND workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)`,
    [accountId, orgId]
  );
  await client.query(
    `DELETE FROM workspace_join_requests
      WHERE account_id = $1
        AND workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)`,
    [accountId, orgId]
  );
}

// Expiry auto-revokes org access: membership rows and wrapped keys only.
// Workspace notes are retained (no key rotation, no data deletion).
async function revokeExpiredTemporaryMembershipsForAccount(accountId) {
  const { rows } = await query(
    `SELECT org_id FROM org_members
      WHERE account_id = $1 AND role = 'temporary_member'
        AND expires_at IS NOT NULL AND expires_at <= NOW()`,
    [accountId]
  );
  if (!rows.length) return 0;
  await transaction(async (client) => {
    for (const row of rows) {
      await revokeOrgAccessForAccount(client, accountId, row.org_id);
    }
  });
  return rows.length;
}

async function revokeExpiredTemporaryMemberships(orgId = null) {
  const params = [];
  let orgFilter = '';
  if (orgId) {
    params.push(orgId);
    orgFilter = ` AND org_id = $${params.length}`;
  }
  const { rows } = await query(
    `SELECT org_id, account_id FROM org_members
      WHERE role = 'temporary_member'
        AND expires_at IS NOT NULL AND expires_at <= NOW()${orgFilter}`,
    params
  );
  if (!rows.length) return 0;
  await transaction(async (client) => {
    for (const row of rows) {
      await revokeOrgAccessForAccount(client, row.account_id, row.org_id);
    }
  });
  return rows.length;
}

module.exports = {
  isScimDeprovisioned,
  markScimDeprovisioned,
  clearScimDeprovisioned,
  clearManualDeprovisionsForOrg,
  revokeOrgSessionsForAccount,
  seatCapReached,
  ensureOrgMembership,
  ensureWorkspaceMembership,
  ensureDefaultOrgWorkspaceMembership,
  isTemporaryExpired,
  revokeOrgAccessForAccount,
  revokeExpiredTemporaryMembershipsForAccount,
  revokeExpiredTemporaryMemberships,
};

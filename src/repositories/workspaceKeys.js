'use strict';

const { query, transaction } = require('../db');

// Add-only per-device fan-out: never overwrites an existing envelope, so a
// key-holding member can re-wrap the workspace key for a newly-linked device
// without rotating (splitting) the workspace key. Legacy rows have
// device_id NULL and are never touched. Returns the number inserted.
async function addRecipientsIfAbsent(workspaceId, recipients) {
  const now = new Date().toISOString();
  let inserted = 0;
  for (const r of recipients) {
    const { rowCount } = await query(
      `INSERT INTO workspace_keys (workspace_id, user_id, device_id, wrapped_key, created_at)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (workspace_id, user_id, device_id) DO NOTHING`,
      [workspaceId, r.userId, r.deviceId || 'default', r.wrappedKey, now]
    );
    inserted += rowCount;
  }
  return inserted;
}

// Which (user, device) pairs already hold an envelope, for hasEnvelope flags.
// generation is included so a rotation caller can bind its key-holder check to
// the exact envelope generation it observed.
async function listEnvelopes(workspaceId) {
  const { rows } = await query(
    'SELECT user_id, device_id, wrapped_key, generation FROM workspace_keys WHERE workspace_id = $1',
    [workspaceId]
  );
  return rows;
}

// A member or their envelopes were removed, but the workspace key itself may
// still be known to them. Flag the workspace so an online key-holder client
// rotates it; the server never holds a key and cannot rotate on its own.
async function markRotationNeeded(db, { workspaceId = null, orgId = null } = {}) {
  if (workspaceId) {
    await db.query('UPDATE workspaces SET key_rotation_needed = TRUE WHERE id = $1', [workspaceId]);
  } else if (orgId) {
    await db.query('UPDATE workspaces SET key_rotation_needed = TRUE WHERE org_id = $1', [orgId]);
  }
}

// One departing workspace member: drop their workspace envelopes, their
// per-note envelopes and note invitations for notes in this workspace, and flag
// the workspace for rotation. Runs on a transaction client together with the
// membership delete so the rows never disagree. The note -> workspace mapping
// is only durable through sync rows, so the note cleanup is best-effort; the
// rotation marker is what protects future content.
async function removeMemberKeyMaterial(client, workspaceId, accountId) {
  await client.query(
    'DELETE FROM workspace_keys WHERE workspace_id = $1 AND user_id = $2',
    [workspaceId, accountId]
  );
  // A removed member has no key left to request, so their queued asks go too.
  await client.query(
    'DELETE FROM workspace_key_requests WHERE workspace_id = $1 AND account_id = $2',
    [workspaceId, accountId]
  );
  // A note's workspace is durable through sync rows or an invitation that
  // already carries workspace_id. Union both so a shared note that has not
  // been pushed yet is still swept.
  await client.query(
    `DELETE FROM note_keys
      WHERE user_id = $1
        AND note_id IN (
          SELECT DISTINCT note_id FROM yjs_doc_updates WHERE workspace_id = $2
          UNION
          SELECT DISTINCT note_id FROM note_invitations WHERE workspace_id = $2
        )`,
    [accountId, workspaceId]
  );
  await client.query(
    `DELETE FROM note_invitations
      WHERE user_id = $1
        AND (
          workspace_id = $2
          OR note_id IN (
            SELECT DISTINCT note_id FROM yjs_doc_updates WHERE workspace_id = $2
          )
        )`,
    [accountId, workspaceId]
  );
  await markRotationNeeded(client, { workspaceId });
}

// Client-driven workspace-key rotation. The server only stores opaque wrapped
// strings: it never mints, unwraps or re-wraps a key. The workspace row lock
// serializes concurrent rotations; a caller whose observed envelope generation
// is stale gets a conflict instead of overwriting the winner's envelopes. Every
// current member must be covered by at least one recipient row, otherwise the
// rotation would strand them and is refused before any write.
async function rotateWorkspaceKey({ workspaceId, recipients, nameEncrypted, vaultWrappedKeys, observedGeneration }) {
  const now = new Date().toISOString();
  return transaction(async (client) => {
    const workspace = await client.query(
      'SELECT vault_wrapped_keys FROM workspaces WHERE id = $1 FOR UPDATE',
      [workspaceId]
    );
    if (workspace.rowCount === 0) return { notFound: true };

    const gen = await client.query(
      'SELECT COALESCE(MAX(generation), 0) AS generation FROM workspace_keys WHERE workspace_id = $1',
      [workspaceId]
    );
    const current = Number(gen.rows[0]?.generation ?? 0);
    if (current !== Number(observedGeneration)) return { conflict: true };
    if (workspace.rows[0].vault_wrapped_keys && !vaultWrappedKeys) return { vaultRequired: true };

    const members = await client.query(
      'SELECT account_id FROM workspace_members WHERE workspace_id = $1',
      [workspaceId]
    );
    const recipientIds = new Set(recipients.map((r) => r.userId));
    const missingUserIds = members.rows
      .map((m) => m.account_id)
      .filter((id) => !recipientIds.has(id));
    if (missingUserIds.length > 0) return { incomplete: true, missingUserIds };

    const generation = current + 1;
    await client.query('DELETE FROM workspace_keys WHERE workspace_id = $1', [workspaceId]);
    // Every member is re-wrapped under the new key by this rotation, so no
    // pending request survives it (a stale one would ask for an old key).
    await client.query('DELETE FROM workspace_key_requests WHERE workspace_id = $1', [workspaceId]);
    for (const r of recipients) {
      await client.query(
        `INSERT INTO workspace_keys (workspace_id, user_id, device_id, wrapped_key, generation, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [workspaceId, r.userId, r.deviceId || 'default', r.wrappedKey, generation, now]
      );
    }
    if (vaultWrappedKeys) {
      await client.query(
        `UPDATE workspaces
            SET name_encrypted = $1, vault_wrapped_keys = $2, key_rotation_needed = FALSE
          WHERE id = $3`,
        [nameEncrypted, vaultWrappedKeys, workspaceId]
      );
    } else {
      await client.query(
        'UPDATE workspaces SET name_encrypted = $1, key_rotation_needed = FALSE WHERE id = $2',
        [nameEncrypted, workspaceId]
      );
    }
    return { stored: recipients.length, generation };
  });
}

// A member can hold several envelopes (one per device) plus the legacy
// account-level one (device_id NULL). Callers try them in order, so put the
// session's own device first, then the legacy envelope, then the rest.
function orderEnvelopes(envelopes, sessionDeviceId) {
  const rank = (e) => {
    if (sessionDeviceId && e.deviceId === sessionDeviceId) return 0;
    if (e.deviceId == null) return 1;
    return 2;
  };
  return [...envelopes].sort((a, b) => rank(a) - rank(b));
}

// Scalar `wrappedKey` is a convenience for older clients; newer ones use the
// `wrappedKeys` list. Never hand a caller a foreign device's envelope: return
// the session device's own envelope when present, else the legacy account-level
// one, else null so the client falls back to re-wrapping.
function selectScalarEnvelope(envelopes, sessionDeviceId) {
  const ordered = orderEnvelopes(envelopes, sessionDeviceId);
  const own = sessionDeviceId
    ? ordered.find((e) => e.deviceId === sessionDeviceId)
    : null;
  if (own) return own.wrappedKey;
  const legacy = ordered.find((e) => e.deviceId == null);
  return legacy ? legacy.wrappedKey : null;
}

module.exports = {
  addRecipientsIfAbsent,
  listEnvelopes,
  markRotationNeeded,
  removeMemberKeyMaterial,
  rotateWorkspaceKey,
  orderEnvelopes,
  selectScalarEnvelope,
};

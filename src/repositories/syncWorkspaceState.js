'use strict';

const { query, transaction } = require('../db');
const { reconcileNoteOwnership } = require('./noteClaims');
const { lockNoteBindings, findNoteBindingConflicts } = require('../persistence/note-binding');

async function createEmptyState(workspaceId, updatedAt) {
  await query(
    'INSERT INTO sync_workspace_state (workspace_id, status, generation, updated_at) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING',
    [workspaceId, 'empty', 0, updatedAt ?? new Date().toISOString()]
  );
}

async function getStatus(workspaceId) {
  const { rows } = await query('SELECT status, generation, initialization_expires_at FROM sync_workspace_state WHERE workspace_id = $1', [workspaceId]);
  return rows[0] ?? null;
}

async function listDocuments(workspaceId) {
  const { rows } = await query(`
    SELECT note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, snapshot_ts
    FROM sync_document_state WHERE workspace_id = $1
    UNION
    SELECT note_id, 0, NULL, 0, 0, 0
    FROM yjs_doc_updates u WHERE workspace_id = $1
      AND NOT EXISTS (
        SELECT 1 FROM sync_document_state s
        WHERE s.workspace_id = $1 AND s.note_id = u.note_id
      )
    ORDER BY note_id
  `, [workspaceId]);
  return rows;
}

async function getVaultKeyParams(workspaceId, accountId = null) {
  const { rows } = await query(`
    SELECT id, owner_id, key_params_blob, created_at, updated_at
    FROM vault_key_params WHERE workspace_id = $1
  `, [workspaceId]);
  if (rows[0]) return rows[0];
  // Phase 2: one vault per account. Legacy workspaces predate per-workspace
  // vault_key_params and only have the owner's account-scoped row; expose that
  // fallback only to the workspace owner, never to an invited member/viewer.
  if (!accountId) return null;
  const { rows: accountRows } = await query(`
    SELECT a.id, a.owner_id, a.key_params_blob, a.created_at, a.updated_at
    FROM account_vault_key_params a
    JOIN workspaces w ON w.owner_id = a.account_id
    WHERE w.id = $1 AND w.owner_id = $2
  `, [workspaceId, accountId]);
  return accountRows[0] ?? null;
}

async function claimInitialization({ workspaceId, token, expiresAt, now, deviceId = null }) {
  // A workspace whose `sync_workspace_state` row was never provisioned (created
  // before every creation path wrote it, or lost to a partial restore) can never
  // claim: the UPDATE below matches no row and the route answers 409 for a
  // workspace that is genuinely uninitialized. `readState` reports such a
  // workspace as `empty`, so provision the row it implies before claiming.
  await createEmptyState(workspaceId, now);
  const result = await query(`
    UPDATE sync_workspace_state
    SET status = 'initializing', initialization_token = $1,
        initialization_expires_at = $2, initialization_device_id = $5::text, updated_at = $3
    WHERE workspace_id = $4
      AND (status = 'empty' OR (status = 'initializing' AND (
        initialization_expires_at <= $3
        OR ($5::text IS NOT NULL AND initialization_device_id = $5::text)
      )))
  `, [token, expiresAt, now, workspaceId, deviceId]);
  return result.rowCount > 0;
}

async function getInitializationClaim(workspaceId) {
  const { rows } = await query(`
    SELECT initialization_token, initialization_expires_at
    FROM sync_workspace_state WHERE workspace_id = $1 AND status = 'initializing'
  `, [workspaceId]);
  return rows[0] ?? null;
}

// Lease heartbeat: the holder extends its own claim while seeding. Only a
// live lease with the matching token renews; an expired lease is gone.
async function renewInitializationClaim({ workspaceId, token, expiresAt, now }) {
  const result = await query(`
    UPDATE sync_workspace_state
    SET initialization_expires_at = $1, updated_at = $2
    WHERE workspace_id = $3 AND status = 'initializing'
      AND initialization_token = $4 AND initialization_expires_at > $2
  `, [expiresAt, now, workspaceId, token]);
  return result.rowCount > 0;
}

// Atomic: validates the claim token, upserts document mappings, flips the
// workspace to initialized. Resolves to `{ error, purged }`, where `error` is
// null on success (or an error code) and `purged` lists the pre-claim rows
// removed by reconciliation so the caller can audit them.
async function completeInitialization({ workspaceId, token, generation, documents, now }) {
  return transaction(async (client) => {
    const { rows } = await client.query(`
      SELECT initialization_token, initialization_expires_at
      FROM sync_workspace_state
      WHERE workspace_id = $1 AND status = 'initializing'
      FOR UPDATE
    `, [workspaceId]);
    const state = rows[0];
    if (!state || state.initialization_token !== token) return { error: 'invalid_token', purged: [] };
    if (!state.initialization_expires_at || state.initialization_expires_at <= now) return { error: 'expired_token', purged: [] };

    const bindingIds = await lockNoteBindings(client, documents.map((document) => document.noteId));
    const conflicts = await findNoteBindingConflicts(client, workspaceId, bindingIds);
    if (conflicts.size > 0) {
      return { error: 'note_workspace_mismatch', purged: [], conflictingNoteIds: [...conflicts].sort() };
    }

    // Documents newly mapped to this workspace are becoming server-known here;
    // purge any collaboration row squatted while they were unpushed. The
    // purged counts are returned so the route can audit them exactly like the
    // push path does.
    let purged = [];
    const docNoteIds = [...new Set(documents.map((d) => d.noteId))];
    if (docNoteIds.length > 0) {
      const { rows: knownRows } = await client.query(`
        SELECT DISTINCT note_id FROM yjs_doc_updates WHERE note_id = ANY($1)
        UNION
        SELECT note_id FROM sync_document_state WHERE note_id = ANY($1)
      `, [docNoteIds]);
      const known = new Set(knownRows.map((r) => r.note_id));
      purged = await reconcileNoteOwnership(
        client,
        workspaceId,
        docNoteIds.filter((id) => !known.has(id))
      );
    }

    if (documents.length > 0) {
      const columnCount = 8;
      const placeholders = documents.map((_, i) => {
        const b = i * columnCount;
        return `($${b + 1}, $${b + 2}, $${b + 3}, $${b + 4}, $${b + 5}, $${b + 6}, $${b + 7}, $${b + 8})`;
      }).join(', ');
      const values = [];
      for (const d of documents) {
        values.push(
          workspaceId, d.noteId, d.snapshotGeneration, d.snapshotKey ?? null,
          d.checkpointTs, d.checkpointSequence, d.snapshotTs ?? 0, now
        );
      }
      const upsertSql = `
        INSERT INTO sync_document_state
          (workspace_id, note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, snapshot_ts, updated_at)
        VALUES ${placeholders}
        ON CONFLICT(workspace_id, note_id) DO UPDATE SET
          snapshot_generation = excluded.snapshot_generation,
          snapshot_key = excluded.snapshot_key,
          checkpoint_ts = excluded.checkpoint_ts,
          checkpoint_sequence = excluded.checkpoint_sequence,
          snapshot_ts = excluded.snapshot_ts,
          updated_at = excluded.updated_at
      `;
      await client.query(upsertSql, values);
    }
    const finished = await client.query(`
      UPDATE sync_workspace_state
      SET status = 'initialized', generation = $1, initialization_token = NULL,
          initialization_expires_at = NULL, initialization_device_id = NULL, updated_at = $2
      WHERE workspace_id = $3 AND status = 'initializing' AND initialization_token = $4
    `, [generation, now, workspaceId, token]);
    if (finished.rowCount !== 1) return { error: 'invalid_token', purged: [] };
    return { error: null, purged };
  });
}

async function resetState({ workspaceId, now }) {
  await transaction(async (client) => {
    await client.query(`
      UPDATE sync_workspace_state
      SET status = 'empty', generation = 0, initialization_token = NULL,
          initialization_expires_at = NULL, initialization_device_id = NULL, updated_at = $1
      WHERE workspace_id = $2
    `, [now, workspaceId]);
    await client.query('DELETE FROM sync_document_state WHERE workspace_id = $1', [workspaceId]);
    await client.query('DELETE FROM yjs_doc_updates WHERE workspace_id = $1', [workspaceId]);
    // Keep vault_key_params: members need them to rejoin after a reset.
  });
}

async function listDownloadableSnapshots(workspaceId, noteIds) {
  const { rows } = await query(`
    SELECT note_id, snapshot_generation, snapshot_key, snapshot_ts
    FROM sync_document_state
    WHERE workspace_id = $1 AND note_id = ANY($2)
      AND snapshot_key IS NOT NULL AND snapshot_key != ''
  `, [workspaceId, noteIds]);
  return rows;
}

module.exports = {
  createEmptyState,
  getStatus,
  listDocuments,
  getVaultKeyParams,
  claimInitialization,
  getInitializationClaim,
  renewInitializationClaim,
  completeInitialization,
  resetState,
  listDownloadableSnapshots,
};

#!/usr/bin/env node
'use strict';

// Remove cloud-sync snapshots accidentally stored for free-plan-owned
// workspaces by the old unguarded /sync/snapshot-promote path. Only touches
// workspaces with no journal rows (snapshot-only leftovers), deletes their
// snapshot objects first, then rows, then resets the state row to empty.
//
// Usage: node scripts/cleanup-free-plan-snapshots.js [--apply]
// Dry-run by default. Run after the server migration has added
// initialization_device_id.

const path = require('node:path');

try {
  require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
} catch {
  /* .env optional; deployment provides env */
}

const { query, close } = require('../src/db');
const storage = require('../src/services/r2');

const apply = process.argv.includes('--apply');

(async () => {
  const rows = (await query(`
    SELECT d.workspace_id, d.note_id, d.snapshot_generation, d.snapshot_key
    FROM sync_document_state d
    JOIN workspaces w ON w.id = d.workspace_id
    LEFT JOIN subscriptions s ON s.account_id = w.owner_id
    WHERE coalesce(s.plan, 'free') = 'free'
      AND NOT EXISTS (
        SELECT 1 FROM org_subscriptions os
        WHERE os.org_id = w.org_id AND os.plan <> 'free'
      )
      AND NOT EXISTS (
        SELECT 1 FROM yjs_doc_updates u WHERE u.workspace_id = d.workspace_id
      )
    ORDER BY d.workspace_id, d.note_id
  `)).rows;

  const workspaces = [...new Set(rows.map((r) => r.workspace_id))];
  console.log(
    `[cleanup-free-snapshots] free-owned snapshot-only workspaces=${workspaces.length} docs=${rows.length} apply=${apply}`
  );
  for (const id of workspaces) console.log(`  ${id}`);
  if (!rows.length) return;
  if (!apply) {
    console.log('Dry run. Pass --apply to delete snapshot objects + rows and reset state to empty.');
    return;
  }

  for (const row of rows) {
    if (row.snapshot_key && typeof storage.del === 'function') {
      await storage.del(row.snapshot_key);
    }
  }
  for (const row of rows) {
    await query(
      'DELETE FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2',
      [row.workspace_id, row.note_id]
    );
  }
  const now = new Date().toISOString();
  for (const workspaceId of workspaces) {
    await query(`
      UPDATE sync_workspace_state
      SET status = 'empty', generation = 0, initialization_token = NULL,
          initialization_expires_at = NULL, initialization_device_id = NULL,
          updated_at = $1
      WHERE workspace_id = $2
    `, [now, workspaceId]);
  }
  console.log(`[cleanup-free-snapshots] deleted ${rows.length} snapshot docs across ${workspaces.length} workspaces`);
})().catch((err) => {
  console.error('[cleanup-free-snapshots] failed:', err.message);
  process.exitCode = 1;
}).finally(async () => {
  await close().catch(() => {});
});

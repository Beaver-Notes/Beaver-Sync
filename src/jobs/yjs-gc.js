'use strict';

const crypto = require('crypto');
const { query } = require('../db/postgres');
const { historyCutoffTs } = require('../lib/plan-lifecycle');

const GC_ADVISORY_KEY = 930745;

function getIntervalMs() {
  const raw = process.env.YJS_GC_INTERVAL_MS;
  if (raw === undefined || raw === '') return 0;
  const n = parseInt(raw, 10);
  return Number.isNaN(n) || n < 0 ? 0 : n;
}

function hashWorkspaceId(id) {
  const h = crypto.createHash('md5').update(String(id)).digest();
  return h.readInt32BE(0);
}

async function tryAdvisoryLock(workspaceId) {
  const key2 = hashWorkspaceId(workspaceId);
  const { rows } = await query('SELECT pg_try_advisory_lock($1, $2) AS locked', [GC_ADVISORY_KEY, key2]);
  return rows[0]?.locked === true;
}

async function unlockAdvisory(workspaceId) {
  const key2 = hashWorkspaceId(workspaceId);
  try { await query('SELECT pg_advisory_unlock($1, $2)', [GC_ADVISORY_KEY, key2]); } catch {}
}

async function tryGlobalLock() {
  const { rows } = await query('SELECT pg_try_advisory_lock($1) AS locked', [GC_ADVISORY_KEY]);
  return rows[0]?.locked === true;
}
async function unlockGlobal() {
  try { await query('SELECT pg_advisory_unlock($1)', [GC_ADVISORY_KEY]); } catch {}
}

async function resolveWorkspacePlan(workspaceId) {
  const { rows: wsRows } = await query('SELECT owner_id, org_id FROM workspaces WHERE id = $1', [workspaceId]);
  if (!wsRows[0]) return { plan: 'free', cutoffTs: historyCutoffTs('free'), ownerId: null, orgId: null };
  const ownerId = wsRows[0].owner_id;
  const orgId = wsRows[0].org_id;
  const { rows: subRows } = await query('SELECT plan FROM subscriptions WHERE account_id = $1', [ownerId]);
  let plan = subRows[0]?.plan ?? 'free';
  if (orgId) {
    const { rows: orgSubRows } = await query('SELECT plan FROM org_subscriptions WHERE org_id = $1', [orgId]);
    const orgPlan = orgSubRows[0]?.plan;
    if (orgPlan) {
      const { rows: mem } = await query('SELECT 1 FROM org_members WHERE org_id = $1 AND account_id = $2 LIMIT 1', [orgId, ownerId]);
      if (mem.length) plan = orgPlan;
      else {
        const { rows: wm } = await query('SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND account_id = $2 LIMIT 1', [workspaceId, ownerId]);
        if (wm.length) plan = orgPlan;
      }
    }
  }
  // PLAN_OVERRIDE bypass for test parity with plan-resolution (non-prod)
  if (process.env.NODE_ENV !== 'production' && process.env.PLAN_OVERRIDE) {
    const { VALID_PLANS } = require('../lib/plans');
    if (VALID_PLANS.has(process.env.PLAN_OVERRIDE)) plan = process.env.PLAN_OVERRIDE;
  }
  return { plan, cutoffTs: historyCutoffTs(plan), ownerId, orgId };
}

async function compactNote(workspaceId, noteId, cutoffTs) {
  // A promoted snapshot records the client checkpoint it covers; reclaim only
  // those rows. Legacy snapshots without coverage stay untouched (the old
  // conservative path below keeps its aged-row accounting for tests/alerts).
  const stateRows = await query(
    'SELECT snapshot_covered FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2',
    [workspaceId, noteId]
  );
  let covered = null;
  try {
    covered = stateRows.rows[0]?.snapshot_covered
      ? JSON.parse(stateRows.rows[0].snapshot_covered)
      : null;
  } catch {
    // Malformed coverage is treated as absent; rows stay until a valid snapshot.
  }
  if (covered && typeof covered === 'object' && Object.keys(covered).length > 0) {
    const { deleteUpdatesCovered } = require('../persistence/yjs-queries');
    const res = await deleteUpdatesCovered(workspaceId, noteId, covered);
    return { compacted: res.deleted, reclaimed: res.bytes };
  }
  const { rows } = await query(
    'SELECT created_at FROM yjs_doc_updates WHERE workspace_id = $1 AND note_id = $2',
    [workspaceId, noteId]
  );
  const agedCount = rows.filter((row) => new Date(row.created_at).getTime() < cutoffTs).length;
  if (agedCount === 0) return { compacted: 0, reclaimed: 0 };

  // Snapshot objects consumed by clients are authenticated envelopes encrypted
  // with a workspace or note key. The server has no such key, so a raw Yjs
  // snapshot would be undecipherable to bootstrap clients. Generation alone
  // also cannot prove that an uploaded envelope covers particular journal rows.
  // Keep the journal as the source of truth until the protocol carries verifiable
  // per-device coverage and lets a key-holding client perform compaction.
  return { compacted: 0, reclaimed: 0, skipped: agedCount };
}

async function migrateLegacyDocuments() {
  // Legacy yjs_documents rows are the only copy of a note's updates. Fold them
  // into the journal under the migration lock before the sweep below deletes
  // them; migrateYjsDocumentsToJournal is idempotent and no-ops when empty.
  const { migrateYjsDocumentsToJournal } = require('../db/migrate-postgres');
  await migrateYjsDocumentsToJournal();
}

async function sweepOrphanedRelayArtifacts() {
  try {
    const { rows } = await query('SELECT doc_name FROM yjs_documents');
    if (rows.length === 0) return 0;
    // Delete all orphaned after Item 1 migration - they are superseded
    const result = await query('DELETE FROM yjs_documents');
    return result.rowCount ?? rows.length;
  } catch (e) {
    if (String(e.message).includes('does not exist')) return 0;
    throw e;
  }
}

async function runGc(opts = {}) {
  const now = opts.now ?? Date.now();
  const start = Date.now();

  // Piggyback: reap expired asset reservations (04.1). Best-effort, advisory-locked inside helper.
  let reapedReservations = 0;
  try {
    const { reapExpiredReservations } = require('../db/asset-reservations');
    reapedReservations = await reapExpiredReservations();
  } catch (err) {
    console.warn('[yjs-gc] asset reservation reap failed:', err.message);
  }

  // Global advisory lock so scale-out instances don't double-run batch
  const locked = await tryGlobalLock();
  if (!locked) {
    console.log('[yjs-gc] skipped: gc already running (advisory lock held)');
    return { skipped: true, reason: 'locked', reapedReservations };
  }

  let docsCompacted = 0;
  let bytesReclaimed = 0;
  let workspacesProcessed = 0;
  let notesProcessed = 0;
  let notesSkipped = 0;
  try {
    // Collect workspace ids that have yjs data
    const { rows: wsRows } = await query(
      `SELECT DISTINCT workspace_id FROM yjs_doc_updates
       UNION SELECT workspace_id FROM sync_document_state
       UNION SELECT workspace_id FROM sync_workspace_state`
    );
    const workspaceIds = wsRows.map((r) => r.workspace_id).filter(Boolean);

    for (const workspaceId of workspaceIds) {
      // Per-workspace advisory lock (additive, try)
      const wsLocked = await tryAdvisoryLock(workspaceId);
      if (!wsLocked) continue;
      try {
        const { plan, cutoffTs } = await resolveWorkspacePlan(workspaceId);

        // List note ids for workspace (union of journal + snapshot state)
        const { rows: noteRows } = await query(
          `SELECT DISTINCT note_id FROM yjs_doc_updates WHERE workspace_id=$1
           UNION SELECT note_id FROM sync_document_state WHERE workspace_id=$1`,
          [workspaceId]
        );
        const noteIds = noteRows.map((r) => r.note_id).filter(Boolean);
        workspacesProcessed++;

        for (const noteId of noteIds) {
          notesProcessed++;
          const res = await compactNote(workspaceId, noteId, cutoffTs, plan, now);
          if (res.compacted > 0) {
            docsCompacted++;
            bytesReclaimed += res.reclaimed;
          }
          notesSkipped += res.skipped ?? 0;
        }
      } finally {
        await unlockAdvisory(workspaceId);
      }
    }

    await migrateLegacyDocuments();
    const swept = await sweepOrphanedRelayArtifacts();

    const duration = Date.now() - start;
    console.log(`[yjs-gc] workspaces=${workspacesProcessed} notes=${notesProcessed} compacted=${docsCompacted} skipped=${notesSkipped} reclaimed=${bytesReclaimed} swept=${swept} reapedReservations=${reapedReservations} duration=${duration}ms`);
    return { workspacesProcessed, notesProcessed, docsCompacted, notesSkipped, bytesReclaimed, swept, reapedReservations, duration };
  } finally {
    await unlockGlobal();
  }
}

let timer = null;

function startGcScheduler(app) {
  const interval = getIntervalMs();
  if (!interval) {
    app.log.info('[yjs-gc] disabled (YJS_GC_INTERVAL_MS=0)');
    return null;
  }
  app.log.info(`[yjs-gc] scheduler enabled interval=${interval}ms`);
  timer = setInterval(() => {
    runGc().catch((err) => {
      try { app.log.error({ err: err.message }, '[yjs-gc] run failed'); } catch { console.error('[yjs-gc] run failed', err.message); }
    });
  }, interval);
  if (timer.unref) timer.unref();
  app.addHook('onClose', async () => {
    if (timer) clearInterval(timer);
    timer = null;
  });
  return timer;
}

function stopGcScheduler() {
  if (timer) clearInterval(timer);
  timer = null;
}

module.exports = { getIntervalMs, runGc, startGcScheduler, stopGcScheduler, sweepOrphanedRelayArtifacts, GC_ADVISORY_KEY, tryGlobalLock, unlockGlobal };

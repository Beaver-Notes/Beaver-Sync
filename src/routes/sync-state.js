'use strict';

const crypto = require('node:crypto');
const { z } = require('zod');
const {
  getStatus,
  listDocuments,
  getVaultKeyParams,
  claimInitialization,
  getInitializationClaim,
  renewInitializationClaim,
  completeInitialization,
  resetState,
  listDownloadableSnapshots,
} = require('../repositories/syncWorkspaceState');
const { requireWorkspaceMember, requireWorkspaceOwner } = require('../middleware/org');
const { requireNoteAccess, requirePaidWorkspaceOwner } = require('./yjs-sync');
const { audit } = require('../lib/audit');
const { query } = require('../db');
const { advanceDocumentSyncState, deleteUpdatesCovered } = require('../persistence/yjs-queries');
const { resolveQuotaAndUsed } = require('../db/asset-reservations');
const { isMetaDoc } = require('../persistence/note-binding');

// New clients heartbeat while seeding; their lease is short so a crashed
// holder blocks another device for at most two minutes. Clients that predate
// the renew endpoint keep the original 30-minute lease so a long seed cannot
// expire on them mid-upload.
const CLAIM_TTL_MS = 2 * 60 * 1000;
const LEGACY_CLAIM_TTL_MS = 30 * 60 * 1000;

const VERIFY_CONCURRENCY = 8;

const { mapWithConcurrency } = require('../lib/concurrency');
const { assetStoreKey } = require('./assets-shared');

const WorkspaceSchema = z.object({ workspaceId: z.string().min(1) });
const ClaimSchema = WorkspaceSchema.extend({ leaseRenewal: z.boolean().optional() });
const CoveredCheckpointSchema = z.record(
  z.string().min(1).max(128),
  z.object({
    ts: z.number().int().nonnegative(),
    sequence: z.number().int().nonnegative(),
  }).strict()
).refine((value) => Object.keys(value).length <= 1000, {
  message: 'too many covered devices',
});
// Destructive reset must be explicit: a boolean confirmation plus the caller
// typing the workspace id back, so a mis-aimed request cannot clear a live
// workspace's sync state. Vault key params are kept so members can rejoin.
const ResetSchema = WorkspaceSchema.extend({
  confirm: z.literal(true),
  confirmWorkspaceId: z.string().min(1),
  token: z.string().min(1).optional(),
});
const CompleteSchema = WorkspaceSchema.extend({
  token: z.string().min(1),
  generation: z.number().int().nonnegative(),
  documents: z.array(z.object({
    noteId: z.string().min(1),
    snapshotGeneration: z.number().int().nonnegative(),
    snapshotKey: z.string().min(1),
    checkpointTs: z.number().int().nonnegative().optional().default(0),
    checkpointSequence: z.number().int().nonnegative().optional().default(0),
    snapshotTs: z.number().int().nonnegative().optional().default(0),
  }).strict()).max(5000).superRefine((documents, ctx) => {
    const noteIds = new Set();
    for (const document of documents) {
      if (noteIds.has(document.noteId)) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'duplicate note mapping' });
      }
      noteIds.add(document.noteId);
    }
  }),
  assets: z.array(z.string().min(1).max(512)).default([]),
});

function snapshotKeyFor(workspaceId, noteId, generation) {
  return `yjs/${workspaceId}/${noteId}/${generation}.yjs`;
}

function initializationSnapshotKeyFor(workspaceId, noteId, generation) {
  return `yjs/${workspaceId}/${noteId}/${generation}-${crypto.randomUUID()}.yjs`;
}

function isInitializationSnapshotKeyFor(workspaceId, noteId, generation, key) {
  if (key === snapshotKeyFor(workspaceId, noteId, generation)) return true;
  const prefix = `yjs/${workspaceId}/${noteId}/${generation}-`;
  const objectId = key.startsWith(prefix) ? key.slice(prefix.length) : '';
  const uuid = objectId.endsWith('.yjs') ? objectId.slice(0, -4) : '';
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(uuid);
}

function promotedSnapshotKeyFor(workspaceId, noteId, generation, body) {
  const digest = crypto.createHash('sha256').update(body).digest('hex');
  return `yjs/${workspaceId}/${noteId}/${generation}-${digest}.yjs`;
}

function validKeySegment(value) {
  return /^[A-Za-z0-9_-]+$/.test(value);
}

function getObjectStorage() {
  try {
    return require('../services/r2');
  } catch (err) {
    console.warn('[sync-state] object storage unavailable:', err?.message);
    return null;
  }
}

async function verifyObject(storage, key, error) {
  if (!storage || typeof storage.stat !== 'function') return error;
  try {
    const object = await storage.stat(key);
    if (!object || !Number.isInteger(object.sizeBytes) || object.sizeBytes <= 0) return error;
    return null;
  } catch (err) {
    // S3 transient (ECONNREFUSED / 5xx / creds) must surface as 503 so clients
    // retry, but tests that expect a deterministic 400 for missing synthetic
    // keys run without a live object store. Treat unreachable as "missing" only in test.
    if (process.env.NODE_ENV === 'test') return error;
    throw err;
  }
}

function documentState(row) {
  return {
    noteId: row.note_id,
    snapshotGeneration: row.snapshot_generation,
    snapshotKey: row.snapshot_key,
    checkpointTs: row.checkpoint_ts,
    checkpointSequence: row.checkpoint_sequence,
    snapshotTs: row.snapshot_ts ?? 0,
  };
}

async function readState(workspaceId, accountId = null) {
  const state = await getStatus(workspaceId);
  const docRows = await listDocuments(workspaceId);
  const documents = docRows.map(documentState);
  const vaultRow = await getVaultKeyParams(workspaceId, accountId);

  // A workspace with journal rows but no `sync_workspace_state` row (created
  // before every creation path provisioned it, or lost to a partial restore)
  // used to answer 404 here. The client reads 404 as "brand-new or
  // inaccessible workspace" and skips both the pull and the seed, so the
  // workspace never reaches a second device and never recovers, even though
  // `listDocuments` above proves it holds content. This route has already
  // proved the caller is a member, so report the state an `empty` row carries;
  // `/initialize/claim` re-provisions the missing row.
  const status = state ? state.status : 'empty';
  const generation = state ? state.generation : 0;

  // A claim that was never completed (e.g. the seeding device bailed before
  // `/initialize/complete`) leaves the workspace `initializing` with a stale
  // token. The server allows reclaiming it once the TTL lapses, so surface that
  // so clients can retry seeding instead of skipping forever.
  const initializationExpired = status === 'initializing'
    && (!state.initialization_expires_at
      || new Date(state.initialization_expires_at) <= new Date());

  return {
    workspaceId,
    status,
    generation,
    initializationExpired,
    documents,
    vault: vaultRow ? {
      id: vaultRow.id,
      ownerId: vaultRow.owner_id,
      keyParamsBlob: vaultRow.key_params_blob,
      createdAt: vaultRow.created_at,
      updatedAt: vaultRow.updated_at,
    } : null,
  };
}

async function syncStateRoutes(app) {
  await app.register(require('../middleware/auth'));
  const protect = { preHandler: [app.authenticate] };

  app.get('/state', protect, async (req, reply) => {
    const parsed = WorkspaceSchema.safeParse(req.query);
    if (!parsed.success) return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    const { workspaceId } = parsed.data;
    await requireWorkspaceMember(req, reply, workspaceId);
    if (reply.sent) return;
    // `readState` always answers for a member's workspace: membership has been
    // proved above, so a missing state row is reported as `empty` rather than as
    // a 404 the client reads as "skip this workspace".
    return reply.send(await readState(workspaceId, req.userId));
  });

  app.post('/initialize/claim', protect, async (req, reply) => {
    const parsed = ClaimSchema.safeParse(req.body ?? {});
    if (!parsed.success) return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    const { workspaceId, leaseRenewal } = parsed.data;
    const membership = await requireWorkspaceOwner(req, reply, workspaceId);
    if (reply.sent || !membership) return;
    if (!await requirePaidWorkspaceOwner(req, reply, membership)) return;

    const token = crypto.randomBytes(32).toString('base64url');
    const ttlMs = leaseRenewal ? CLAIM_TTL_MS : LEGACY_CLAIM_TTL_MS;
    const expiresAt = new Date(Date.now() + ttlMs).toISOString();
    const now = new Date().toISOString();
    // Same-device reclaim: after a crash/restart the same owner device can take
    // its unexpired lease back immediately; another device still waits for the
    // TTL so two seeders never race.
    const claimed = await claimInitialization({
      workspaceId,
      token,
      expiresAt,
      now,
      deviceId: req.sessionDeviceId || null,
    });
    if (!claimed) {
      const state = await getStatus(workspaceId);
      const heldUntil = state ? state.initialization_expires_at ?? null : null;
      // A live lease is the one case a client can retry after waiting; anything
      // else (already initialized, missing row) will never clear on its own.
      const leaseActive = state?.status === 'initializing'
        && heldUntil !== null
        && new Date(heldUntil) > new Date();
      return reply.status(409).send({
        error: 'sync_already_initialized',
        heldUntil,
        reason: leaseActive ? 'lease_active' : null,
      });
    }
    return reply.send({ token, expiresAt });
  });

  app.post('/initialize/renew', protect, async (req, reply) => {
    const parsed = WorkspaceSchema.extend({ token: z.string().min(1) }).safeParse(req.body);
    if (!parsed.success) return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    const { workspaceId, token } = parsed.data;
    const membership = await requireWorkspaceOwner(req, reply, workspaceId);
    if (reply.sent || !membership) return;

    const now = new Date().toISOString();
    const claim = await getInitializationClaim(workspaceId);
    if (!claim || claim.initialization_token !== token) {
      return reply.status(403).send({ error: 'invalid_initialization_token' });
    }
    if (!claim.initialization_expires_at || claim.initialization_expires_at <= now) {
      return reply.status(403).send({ error: 'initialization_token_expired' });
    }
    const expiresAt = new Date(Date.now() + CLAIM_TTL_MS).toISOString();
    const renewed = await renewInitializationClaim({ workspaceId, token, expiresAt, now });
    if (!renewed) return reply.status(403).send({ error: 'initialization_token_expired' });
    return reply.send({ ok: true, expiresAt });
  });

  app.post('/initialize/complete', protect, async (req, reply) => {
    const parsed = CompleteSchema.safeParse(req.body);
    if (!parsed.success) {
      req.log.warn({ issue: parsed.error.errors[0], body: JSON.stringify(req.body).slice(0, 600) }, 'initialize/complete validation failed');
      return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    }
    const { workspaceId, token, generation, documents, assets } = parsed.data;
    const membership = await requireWorkspaceOwner(req, reply, workspaceId);
    if (reply.sent || !membership) return;
    if (!await requirePaidWorkspaceOwner(req, reply, membership)) return;
    if (documents.some((document) => document.snapshotGeneration !== generation)) {
      req.log.warn({ generation, docs: documents.map((d) => d.snapshotGeneration) }, 'initialize/complete generation mismatch (doc)');
      return reply.status(400).send({ error: 'snapshot_generation_mismatch' });
    }
    if (documents.length > 0 && generation === 0) {
      req.log.warn({ generation, documents: documents.length }, 'initialize/complete generation mismatch (zero)');
      return reply.status(400).send({ error: 'snapshot_generation_mismatch' });
    }

      const storage = getObjectStorage();
      if (!storage) return reply.status(503).send({ error: 'storage_unavailable' });
      const snapshotErrors = await mapWithConcurrency(documents, VERIFY_CONCURRENCY, async (document) => {
        if (!validKeySegment(workspaceId) || !validKeySegment(document.noteId)) {
          return 'invalid_snapshot_key';
        }
        if (!isInitializationSnapshotKeyFor(workspaceId, document.noteId, generation, document.snapshotKey)) {
          return 'invalid_snapshot_key';
        }
        return verifyObject(storage, document.snapshotKey, 'snapshot_missing');
      });
      for (const error of snapshotErrors) {
        if (error) {
          req.log.warn({ error, workspaceId, documents: documents.length }, 'initialize/complete snapshot verify failed');
          return reply.status(400).send({ error });
        }
      }
    const assetErrors = await mapWithConcurrency(assets, VERIFY_CONCURRENCY, async (asset) => {
      // A workspace-hashed key lives under `ws-assets/<ws>/` (that is where the
      // store puts it); legacy and filename keys stay under the account prefix.
      // Check both so an object stored by either path still completes.
      const candidates = [assetStoreKey(req.userId, asset, workspaceId)];
      const accountKey = storage?.assetKey ? storage.assetKey(req.userId, asset) : asset;
      if (!candidates.includes(accountKey)) candidates.push(accountKey);
      for (const candidate of candidates) {
        if (!(await verifyObject(storage, candidate, 'asset_missing'))) return null;
      }
      return 'asset_missing';
    });
    for (const error of assetErrors) {
      if (error) {
        req.log.warn({ error, workspaceId, assets: assets.length }, 'initialize/complete asset verify failed');
        return reply.status(400).send({ error });
      }
    }

    const now = new Date().toISOString();
    const complete = await completeInitialization({ workspaceId, token, generation, documents, now });
    if (complete.error === 'expired_token') return reply.status(403).send({ error: 'initialization_token_expired' });
    if (complete.error === 'invalid_token') return reply.status(403).send({ error: 'invalid_initialization_token' });
    if (complete.error === 'note_workspace_mismatch') {
      req.log.warn(
        { workspaceId, conflictingNoteIds: complete.conflictingNoteIds },
        'initialize/complete note/workspace mismatch'
      );
      return reply.status(409).send({
        error: complete.error,
        conflictingNoteIds: complete.conflictingNoteIds,
      });
    }
    if (complete.purged.length > 0) {
      // Same audit event as the push-path purge (routes/yjs-sync.js), so both
      // registration doors leave the same forensic trail.
      audit(req, 'note_preclaim_purged', { workspaceId, purged: complete.purged });
    }
    return reply.send({ ok: true, workspaceId, status: 'initialized', generation });
  });

  app.post('/initialize/snapshot', protect, async (req, reply) => {
    const parsed = z.object({
      workspaceId: z.string().min(1),
      token: z.string().min(1),
      noteId: z.string().min(1),
      generation: z.number().int().positive(),
      data: z.string().min(1),
    }).strict().safeParse(req.body);
    if (!parsed.success) return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    const { workspaceId, token, noteId, generation, data } = parsed.data;
    const membership = await requireWorkspaceOwner(req, reply, workspaceId);
    if (reply.sent || !membership) return;
    if (!await requirePaidWorkspaceOwner(req, reply, membership)) return;

    const now = new Date().toISOString();
    const claim = await getInitializationClaim(workspaceId);
    if (!claim || claim.initialization_token !== token) {
      return reply.status(403).send({ error: 'invalid_initialization_token' });
    }
    if (!claim.initialization_expires_at || claim.initialization_expires_at <= now) {
      return reply.status(403).send({ error: 'initialization_token_expired' });
    }

    const storage = getObjectStorage();
    if (!storage) return reply.status(503).send({ error: 'storage_unavailable' });
    if (!validKeySegment(workspaceId) || !validKeySegment(noteId)) {
      return reply.status(400).send({ error: 'invalid_snapshot_key' });
    }
    const key = initializationSnapshotKeyFor(workspaceId, noteId, generation);
    let body;
    try {
      body = Buffer.from(data, 'base64');
      if (!body.length || body.toString('base64') !== data) {
        return reply.status(400).send({ error: 'invalid_base64' });
      }
    } catch {
      return reply.status(400).send({ error: 'invalid_base64' });
    }

    try {
      await storage.put(key, body, 'application/octet-stream');
      const error = await verifyObject(storage, key, 'snapshot_verification_failed');
      // A missing object right after a successful put is a storage-side
      // consistency failure, not a client error.
      if (error) return reply.status(503).send({ error });
    } catch {
      // Object-store outage or network error — must surface as 503 so clients
      // retry, never as a 400 client failure.
      return reply.status(503).send({ error: 'snapshot_upload_failed' });
    }
    return reply.send({ key, generation, sizeBytes: body.length });
  });

  // Steady-state compaction snapshot. The initialize/claim -> snapshot ->
  // complete chain only succeeds on a never-initialized workspace (claim
  // matches status 'empty' or a stalled 'initializing'), so a live
  // 'initialized' workspace could never record a post-compaction
  // generation and the GC job never refunded the superseded rows. This
  // route advances the per-note snapshot generation directly — monotonic,
  // never touching sync_workspace_state — so the client's compaction
  // upload works on a live workspace and the GC can retire the sealed
  // update rows this snapshot supersedes.
  // A snapshot of a large note (many chapters, pasted documents) is tens of
  // MB, so Fastify's 1 MiB default rejected every promote with `413 Payload
  // Too Large`: the generation never advanced and each client pull re-applied
  // the stale snapshot it could not decode.
  const promoteBodyLimit = parseInt(
    process.env.SNAPSHOT_PROMOTE_BODY_LIMIT_BYTES ?? '33554432',
    10,
  );

  app.post('/snapshot-promote', {
    ...protect,
    bodyLimit: promoteBodyLimit,
    config: {
      security: {
        allowedContentTypes: ['application/json'],
        maxContentLength: promoteBodyLimit,
      },
      rateLimit: {
        max: parseInt(process.env.SNAPSHOT_PROMOTE_RATE_LIMIT_PER_MINUTE ?? '120', 10),
        timeWindow: '1 minute',
      },
    },
  }, async (req, reply) => {
    const parsed = z.object({
      workspaceId: z.string().min(1),
      noteId: z.string().min(1),
      generation: z.number().int().positive(),
      snapshotTs: z.number().int().nonnegative().default(0),
      covered: CoveredCheckpointSchema.optional(),
      data: z.string().min(1),
    }).strict().safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    }
    const { workspaceId, noteId, generation, snapshotTs, covered, data } = parsed.data;
    const membership = await requireWorkspaceOwner(req, reply, workspaceId);
    if (reply.sent || !membership) return;
    // Snapshot upload is cloud sync state: a free owner workspace must not
    // accumulate snapshots (and old free-plan leftovers must stop growing).
    // Free invited collaborators still pull/push shared notes via their role
    // checks; this only blocks the free workspace owner from writing here.
    if (!await requirePaidWorkspaceOwner(req, reply, membership)) return;

    const storage = getObjectStorage();
    if (!storage) return reply.status(503).send({ error: 'storage_unavailable' });
    if (!validKeySegment(workspaceId) || !validKeySegment(noteId)) {
      return reply.status(400).send({ error: 'invalid_snapshot_key' });
    }
    let body;
    try {
      body = Buffer.from(data, 'base64');
      if (!body.length || body.toString('base64') !== data) {
        return reply.status(400).send({ error: 'invalid_base64' });
      }
    } catch {
      return reply.status(400).send({ error: 'invalid_base64' });
    }
    // A snapshot is only valid for a note that actually exists in this
    // workspace's journal/state (or the meta doc). Foreign notes get the
    // existing 409 mismatch without a wasted R2 PUT; unknown ids get 404.
    // Without this, any paid caller could invent unlimited note ids and store
    // 32 MB per id in R2, bypassing quotas.
    if (noteId !== 'meta') {
      const own = await query(
        `SELECT 1 AS exists FROM yjs_doc_updates WHERE workspace_id = $1 AND note_id = $2
         UNION ALL
         SELECT 1 AS exists FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2
         LIMIT 1`,
        [workspaceId, noteId]
      );
      if (own.rows.length === 0) {
        const foreign = await query(
          `SELECT 1 AS exists FROM yjs_doc_updates WHERE note_id = $1
           UNION ALL
           SELECT 1 AS exists FROM sync_document_state WHERE note_id = $1
           LIMIT 1`,
          [noteId]
        );
        if (foreign.rows.length > 0) {
          return reply.status(409).send({ error: 'note_workspace_mismatch' });
        }
        return reply.status(404).send({ error: 'note_not_found', message: 'Note does not exist in any workspace.' });
      }
    }

    // Distinct snapshots that race for the same generation must not overwrite
    // one another while the database conditionally chooses a single winner.
    // Content-addressing keeps retries of the identical snapshot idempotent.
    const key = promotedSnapshotKeyFor(workspaceId, noteId, generation, body);

    const prior = await query(
      'SELECT snapshot_generation, snapshot_key, snapshot_bytes FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2',
      [workspaceId, noteId]
    );
    const previous = prior.rows[0] || null;
    const previousSnapshotKey = previous?.snapshot_key ?? null;
    if (previous && Number(previous.snapshot_generation) >= generation) {
      // Stale/equal-generation retry: no new object is needed. Returning the
      // recorded winner avoids a wasted Class A PUT and never replaces bytes.
      return reply.send({
        ok: true,
        stale: true,
        workspaceId,
        noteId,
        generation: previous.snapshot_generation,
        key: previousSnapshotKey,
        reclaimedRows: 0,
        reclaimedBytes: 0,
      });
    }

    const previousBytes = Number(previous?.snapshot_bytes ?? 0);
    const delta = body.length - previousBytes;
    if (delta > 0) {
      const { quota, used } = await resolveQuotaAndUsed(req.userId, workspaceId);
      if (quota !== Number.MAX_SAFE_INTEGER && used + delta > quota) {
        return reply.status(507).send({
          error: 'storage_quota_exceeded',
          message: 'Snapshot would exceed the workspace storage quota.',
          storageUsedBytes: used,
          storageQuotaBytes: quota,
        });
      }
    }

    try {
      await storage.put(key, body, 'application/octet-stream');
      const error = await verifyObject(storage, key, 'snapshot_verification_failed');
      if (error) return reply.status(503).send({ error });
    } catch {
      return reply.status(503).send({ error: 'snapshot_upload_failed' });
    }

    let advance;
    try {
      advance = await advanceDocumentSyncState(
        workspaceId, noteId, generation, key, snapshotTs, undefined,
        covered || null,
        body.length
      );
    } catch {
      // The snapshot bytes are already in R2 under this content-addressed key;
      // retrying the identical upload cannot overwrite a different snapshot.
      return reply.status(503).send({ error: 'snapshot_promote_failed' });
    }
    if (advance.conflict) {
      if (typeof storage.del === 'function') {
        try { await storage.del(key); } catch {}
      }
      return reply.status(409).send({ error: 'note_workspace_mismatch' });
    }
    const advanced = advance.advanced;
    const appliedDelta = body.length - Number(advance.previousBytes ?? previousBytes);
    if (advanced && appliedDelta !== 0) {
      try {
        await query(
          'UPDATE workspaces SET storage_used_bytes = GREATEST(storage_used_bytes + $1, 0) WHERE id = $2',
          [appliedDelta, workspaceId]
        );
      } catch (err) {
        req.log.warn({ err: err?.message, workspaceId, noteId }, 'snapshot promote ledger update failed');
      }
    }
    // The snapshot is verified and recorded; reclaim only the journal rows its
    // client checkpoint covers. Never delete on a stale/equal-generation retry.
    let reclaimed = { deleted: 0, bytes: 0 };
    if (advanced && covered && Object.keys(covered).length > 0) {
      try {
        reclaimed = await deleteUpdatesCovered(workspaceId, noteId, covered);
      } catch (err) {
        req.log.warn({ err: err?.message, workspaceId, noteId }, 'snapshot promote journal reclaim failed');
      }
    }

    const { rows } = await query(
      'SELECT snapshot_generation, snapshot_key FROM sync_document_state WHERE workspace_id = $1 AND note_id = $2',
      [workspaceId, noteId]
    );
    const current = rows[0];
    const recorded = current?.snapshot_generation ?? generation;
    const recordedKey = current?.snapshot_key ?? key;

    // Delete only objects which are no longer referenced by the authoritative
    // row. A stale/equal-generation request must never delete the winner's blob.
    if (typeof storage.del === 'function') {
      const obsoleteKeys = new Set();
      if (previousSnapshotKey && previousSnapshotKey !== recordedKey) obsoleteKeys.add(previousSnapshotKey);
      if (!advanced && key !== recordedKey) obsoleteKeys.add(key);
      for (const obsoleteKey of obsoleteKeys) {
        try {
          await storage.del(obsoleteKey);
        } catch {
          // An orphaned generation is a leak, not an outage.
        }
      }
    }
    return reply.send({ ok: true, workspaceId, noteId, generation: recorded, key: recordedKey, reclaimedRows: reclaimed.deleted, reclaimedBytes: reclaimed.bytes });
  });

  app.post('/initialize/snapshot-urls', protect, async (req, reply) => {
    const parsed = z.object({
      workspaceId: z.string().min(1),
      token: z.string().min(1),
      noteIds: z.array(z.string().min(1).max(256)).min(1).max(500),
    }).strict().safeParse(req.body);
    if (!parsed.success) return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    const { workspaceId, token, noteIds } = parsed.data;
    const membership = await requireWorkspaceOwner(req, reply, workspaceId);
    if (reply.sent || !membership) return;
    if (!await requirePaidWorkspaceOwner(req, reply, membership)) return;

    const now = new Date().toISOString();
    const claim = await getInitializationClaim(workspaceId);
    if (!claim || claim.initialization_token !== token) {
      return reply.status(403).send({ error: 'invalid_initialization_token' });
    }
    if (!claim.initialization_expires_at || claim.initialization_expires_at <= now) {
      return reply.status(403).send({ error: 'initialization_token_expired' });
    }

    const storage = getObjectStorage();
    if (!storage || typeof storage.presignPut !== 'function') {
      return reply.status(503).send({ error: 'storage_unavailable' });
    }

    const generation = 1;
    const urls = {};
    for (const noteId of noteIds) {
      if (!validKeySegment(workspaceId) || !validKeySegment(noteId)) {
        return reply.status(400).send({ error: 'invalid_snapshot_key', noteId });
      }
      const key = initializationSnapshotKeyFor(workspaceId, noteId, generation);
      const url = await storage.presignPut(key, 'application/octet-stream', 600);
      urls[noteId] = { url, key };
    }
    return reply.send({ urls, generation });
  });

  app.post('/initialize/reset', protect, async (req, reply) => {
    const parsed = ResetSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({ error: 'confirmation_required', message: 'Reset requires confirm:true and confirmWorkspaceId matching the workspace id.' });
    }
    const { workspaceId, confirmWorkspaceId, token } = parsed.data;
    if (confirmWorkspaceId !== workspaceId) {
      return reply.status(400).send({ error: 'confirmation_required', message: 'confirmWorkspaceId must match workspaceId.' });
    }
    const membership = await requireWorkspaceOwner(req, reply, workspaceId);
    if (reply.sent || !membership) return;

    const state = await getStatus(workspaceId);
    if (state?.status === 'initializing' && (!token || token !== state.initialization_token)) {
      return reply.status(403).send({ error: 'invalid_initialization_token', message: 'Reset requires the active initialization token.' });
    }
    const now = new Date().toISOString();
    const priorSnapshots = await query(
      'SELECT snapshot_key, snapshot_bytes FROM sync_document_state WHERE workspace_id = $1 AND snapshot_key IS NOT NULL',
      [workspaceId]
    );
    await resetState({ workspaceId, now });
    const storage = getObjectStorage();
    let snapshotBytes = 0;
    for (const row of priorSnapshots.rows) {
      snapshotBytes += Number(row.snapshot_bytes ?? 0);
      if (storage && typeof storage.del === 'function' && row.snapshot_key) {
        try { await storage.del(row.snapshot_key); } catch {}
      }
    }
    if (snapshotBytes > 0) {
      try {
        await query(
          'UPDATE workspaces SET storage_used_bytes = GREATEST(storage_used_bytes - $1, 0) WHERE id = $2',
          [snapshotBytes, workspaceId]
        );
      } catch {}
    }
    audit(req, 'sync_state_reset', { workspaceId, generation: state?.generation ?? 0 });
    return reply.send({ ok: true, workspaceId, status: 'empty' });
  });

  app.post('/snapshot-download-urls', protect, async (req, reply) => {
    const parsed = z.object({
      workspaceId: z.string().min(1),
      noteIds: z.array(z.string().min(1).max(256)).min(1).max(500),
    }).strict().safeParse(req.body);
    if (!parsed.success) return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    const { workspaceId, noteIds } = parsed.data;
    const access = await requireNoteAccess(req, reply, workspaceId, noteIds, { write: false });
    if (reply.sent || !access) return;
    // The workspace meta document is not an individually shared note. An
    // invitee must never use this exact-note endpoint to obtain it.
    if (access === 'invited' && noteIds.some(isMetaDoc)) {
      return reply.status(403).send({ error: 'not_workspace_member' });
    }

    const storage = getObjectStorage();
    if (!storage || typeof storage.presignGet !== 'function') {
      return reply.status(503).send({ error: 'storage_unavailable' });
    }

    const rows = await listDownloadableSnapshots(workspaceId, noteIds);

    const urls = {};
    const presignedUrls = await Promise.all(rows.map((row) => storage.presignGet(row.snapshot_key, 600)));
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      urls[row.note_id] = {
        url: presignedUrls[i],
        key: row.snapshot_key,
        snapshotTs: row.snapshot_ts ?? 0,
      };
    }

    // Keep workspace generation and storage-key metadata on the member-only
    // path. Invitees get only the requested note's signed URL and its timestamp.
    if (access === 'invited') {
      const invitedUrls = Object.fromEntries(Object.entries(urls).map(([noteId, value]) => [
        noteId,
        { url: value.url, snapshotTs: value.snapshotTs },
      ]));
      return reply.send({ urls: invitedUrls });
    }
    const generation = rows[0]?.snapshot_generation ?? 0;
    return reply.send({ urls, generation });
  });
}

module.exports = syncStateRoutes;
module.exports.getObjectStorage = getObjectStorage;
module.exports.snapshotKeyFor = snapshotKeyFor;

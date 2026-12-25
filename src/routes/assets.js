'use strict';

const r2 = require('../services/r2');
const { query } = require('../db');
const { Subscription, Workspace, WorkspaceMember } = require('../models');
const {
  MAX_ASSET_SIZE_BYTES,
  ASSET_URL_TTL_SECONDS,
  isValidAssetKey,
  storeAssetBatch,
  workspaceFromKeys,
  recordAssetReservation,
  ledgerWorkspaceForAsset,
  debitAssetStorage,
  assetStoreKey,
  resolveAssetLocation,
  decodeAssetKey,
} = require('./assets-shared');
const { registerAssetProxyRoutes } = require('./assets-proxy');
const { enqueue: emitWebhookEvent } = require('../lib/webhook-delivery');
const { registerAssetPresignRoutes } = require('./assets-presign');
const { resolveQuotaAndUsed } = require('../db/asset-reservations');

async function assetRoutes(app) {
  await app.register(require('../middleware/auth'));

  const protect = {
    preHandler: [app.authenticate],
  };

  const protectWrite = {
    preHandler: [app.authenticate, app.requireActiveSync, app.requirePaidWrite, app.checkStorageQuota],
  };

  const BATCH_MAX_ITEMS = 20;
  const BATCH_MAX_BODY_BYTES = 10 * 1024 * 1024;

  // Actual decoded payload size, independent of the Content-Length header (a
  // chunked or lying header must not bypass the quota preHandler).
  async function assertActualQuota(req, reply, incomingBytes, workspaceId) {
    if (!(incomingBytes > 0)) return true;
    const { quota, used } = await resolveQuotaAndUsed(req.userId, workspaceId || null);
    if (quota !== Number.MAX_SAFE_INTEGER && used + incomingBytes > quota) {
      reply.status(507).send({
        error: 'storage_quota_exceeded',
        message: 'Storage quota exceeded.',
        storageUsedBytes: used,
        storageQuotaBytes: quota,
      });
      return false;
    }
    return true;
  }

  async function batchBytesWithinQuota(req, reply, assets) {
    let incoming = 0;
    for (const item of assets) {
      if (typeof item?.data === 'string') {
        incoming += Buffer.from(item.data, 'base64').length;
      }
    }
    const workspaceId = req.workspaceId || await workspaceFromKeys(req.userId, assets);
    return assertActualQuota(req, reply, incoming, workspaceId);
  }

  // A batch that stored nothing is a failure, not a success with an empty
  // `results` array the client may ignore.
  const CLIENT_BATCH_ERRORS = new Set(['invalid_key', 'empty_body', 'too_large']);
  function sendBatchResult(reply, results, total) {
    const uploaded = results.filter((r) => r.status === 'uploaded').length;
    const updated = results.filter((r) => r.status === 'updated').length;
    const skipped = results.filter((r) => r.status === 'already_exists').length;
    if (uploaded === 0 && updated === 0 && skipped === 0) {
      const storageFailure = results.some((r) => r.status === 'error' && !CLIENT_BATCH_ERRORS.has(r.error));
      return reply.status(storageFailure ? 502 : 400).send({
        error: 'batch_failed',
        message: 'No assets were stored.',
        results, uploaded, updated, skipped, total,
      });
    }
    return reply.send({ results, uploaded, updated, skipped, total });
  }

  app.post('/batch', {
    ...protectWrite,
    bodyLimit: BATCH_MAX_BODY_BYTES,
    config: {
      rateLimit: {
        max: parseInt(process.env.ASSET_WRITE_RATE_LIMIT_PER_MINUTE ?? '30', 10),
        timeWindow: '1 minute',
      },
    },
  }, async (req, reply) => {
    const { assets } = req.body || {};
    if (!Array.isArray(assets) || assets.length === 0) {
      return reply.status(400).send({ error: 'invalid_body', message: 'Body must contain an assets array.' });
    }
    if (assets.length > BATCH_MAX_ITEMS) {
      return reply.status(400).send({ error: 'too_many_items', message: `Max ${BATCH_MAX_ITEMS} assets per batch.` });
    }
    if (!await batchBytesWithinQuota(req, reply, assets)) return;

    const results = await storeAssetBatch(req, assets);
    return sendBatchResult(reply, results, assets.length);
  });

  // Used during initial workspace seed to upload many assets at once.
  const SEED_BATCH_MAX_ITEMS = 50;
  const SEED_BATCH_MAX_BODY_BYTES = 100 * 1024 * 1024;

  app.post('/seed-batch', {
    ...protectWrite,
    bodyLimit: SEED_BATCH_MAX_BODY_BYTES,
    config: {
      rateLimit: {
        max: parseInt(process.env.SEED_BATCH_RATE_LIMIT_PER_MINUTE ?? '30', 10),
        timeWindow: '1 minute',
      },
    },
  }, async (req, reply) => {
    const { assets } = req.body || {};
    if (!Array.isArray(assets) || assets.length === 0) {
      return reply.status(400).send({ error: 'invalid_body', message: 'Body must contain an assets array.' });
    }
    if (assets.length > SEED_BATCH_MAX_ITEMS) {
      return reply.status(400).send({ error: 'too_many_items', message: `Max ${SEED_BATCH_MAX_ITEMS} assets per batch.` });
    }
    if (!await batchBytesWithinQuota(req, reply, assets)) return;

    const results = await storeAssetBatch(req, assets);
    return sendBatchResult(reply, results, assets.length);
  });

  await registerAssetProxyRoutes(app);

  app.get('/', {
    ...protect,
    config: {
      rateLimit: {
        max: parseInt(process.env.ASSET_LIST_RATE_LIMIT_PER_MINUTE ?? '30', 10),
        timeWindow: '1 minute',
      },
    },
  }, async (req, reply) => {
    // Serve the manifest from the confirmed asset ledger, not R2 ListObjects:
    // every sync tick asks for this list, and listing R2 is a Class A operation
    // (plus pagination) that grows with the account. The ledger already records
    // every uploaded asset key, including shared workspace uploads.
    const memberShips = await WorkspaceMember.find({ accountId: req.userId }, { workspaceId: 1 }).lean();
    const workspaceIds = memberShips.map((m) => m.workspaceId).filter(Boolean);
    const invited = await query(
      'SELECT DISTINCT workspace_id FROM note_invitations WHERE user_id = $1 AND workspace_id IS NOT NULL',
      [req.userId]
    );
    for (const row of invited.rows) {
      if (row.workspace_id) workspaceIds.push(row.workspace_id);
    }
    const uniqueWorkspaceIds = [...new Set(workspaceIds)];
    const { rows } = await query(
      `SELECT asset_key, MAX(created_at) AS updated_at, MAX(size_bytes) AS size_bytes
       FROM asset_reservations
       WHERE status = 'confirmed'
         AND (account_id = $1 OR workspace_id = ANY($2::text[]))
       GROUP BY asset_key`,
      [req.userId, uniqueWorkspaceIds]
    );
    const assetKeys = rows.map((row) => row.asset_key);
    // `keys` stays for older clients; `assets` carries the monotonic version
    // (epoch ms of the last confirmed content) new clients compare to detect
    // a same-key replacement uploaded by another device.
    const assets = rows.map((row) => {
      const version = new Date(row.updated_at).getTime();
      return {
        key: row.asset_key,
        version: Number.isFinite(version) ? version : 0,
        sizeBytes: Number(row.size_bytes) || 0,
      };
    });

    // Workspace scoping can no longer be done server-side: asset keys are now
    // opaque (`assets--<encrypted token>`) and the server must not be able to
    // read the workspace id. The account-global list is returned; the client
    // decrypts each key and filters locally. `?workspaceId=` is accepted and
    // ignored for backward compatibility (it previously filtered, which would
    // now silently drop every opaque asset).
    return reply.send({
      keys: assetKeys,
      assets,
      count: assetKeys.length,
    });
  });

  app.put('/:key', {
    ...protectWrite,
    bodyLimit: MAX_ASSET_SIZE_BYTES,
    config: {
      security: {
        allowedContentTypes: ['application/octet-stream'],
        maxContentLength: MAX_ASSET_SIZE_BYTES,
        requireContentLength: true,
      },
      rateLimit: {
        max: parseInt(process.env.ASSET_WRITE_RATE_LIMIT_PER_MINUTE ?? '30', 10),
        timeWindow: '1 minute',
      },
    },
  }, async (req, reply) => {
    const assetKey = req.params.key;

    if (!isValidAssetKey(assetKey)) {
      return reply.status(400).send({
        error: 'invalid_key',
        message: 'Asset key must be a non-empty name without path separators.',
      });
    }

    const contentLength = parseInt(req.headers['content-length'] ?? '0', 10);
    if (contentLength > MAX_ASSET_SIZE_BYTES) {
      return reply.status(413).send({
        error: 'payload_too_large',
        message: `Assets must be under ${MAX_ASSET_SIZE_BYTES / 1_048_576}MB.`,
      });
    }

    // Workspace context resolves BEFORE any write: a shared-namespace key must
    // only be creatable by a verified owner/editor of that workspace, so the
    // 404/403 checks below have to precede the stat/put, not follow it.
    // (A binary PUT carries no JSON body, so checkStorageQuota never set
    // req.workspaceId — read the client's x-workspace-id header instead.)
    const headerWorkspaceId = req.workspaceId ?? req.headers['x-workspace-id'];
    const decodedKey = decodeAssetKey(assetKey);
    let validWorkspace = null;
    if (headerWorkspaceId) {
      const ws = await Workspace.findById(headerWorkspaceId);
      if (!ws) {
        return reply.status(404).send({ error: 'workspace_not_found', message: 'Workspace not found.' });
      }
      if (decodedKey?.hashed && decodedKey.workspaceId && decodedKey.workspaceId !== headerWorkspaceId) {
        return reply.status(403).send({ error: 'workspace_mismatch', message: 'Asset key belongs to another workspace.' });
      }
      const member = await WorkspaceMember.findOne({ workspaceId: headerWorkspaceId, accountId: req.userId }).lean();
      if (!member || !['owner', 'editor'].includes(member.role)) {
        return reply.status(403).send({ error: 'forbidden', message: 'Not allowed to write to this workspace.' });
      }
      validWorkspace = headerWorkspaceId;
    } else if (decodedKey?.hashed && decodedKey.workspaceId) {
      // A workspace-hashed key is a shared-namespace write even without the
      // header; require a writer role instead of falling into a private copy.
      const member = await WorkspaceMember.findOne({ workspaceId: decodedKey.workspaceId, accountId: req.userId }).lean();
      if (!member || !['owner', 'editor'].includes(member.role)) {
        return reply.status(403).send({ error: 'forbidden', message: 'Not allowed to write to this workspace.' });
      }
      validWorkspace = decodedKey.workspaceId;
    }

    const key = assetStoreKey(req.userId, assetKey, validWorkspace);
    const quotaWorkspace = validWorkspace ?? req.workspaceId ?? null;

    const body = req.body;
    if (!body || body.length === 0) {
      return reply.status(400).send({
        error: 'empty_body',
        message: 'Asset body cannot be empty.',
      });
    }

    let existing;
    try {
      existing = await r2.stat(key);
    } catch (err) {
      if (err.name === 'ECONNREFUSED' || err.name === 'NetworkingError' || err.$metadata?.httpStatusCode === 502) {
        return reply.status(503).send({
          error: 'storage_unavailable',
          message: 'Asset storage is not available. Please try again later.',
        });
      }
      throw err;
    }
    if (existing) {
      // Same key: identical bytes are an idempotent retry, different bytes are
      // a replacement. Keeping the first upload silently lost the second
      // device's file; replacing advances the manifest version so peers
      // re-download the new content.
      if ((existing.sizeBytes ?? 0) === body.length) {
        let current;
        try {
          current = await r2.get(key);
        } catch (err) {
          if (err.name === 'ECONNREFUSED' || err.name === 'NetworkingError' || err.$metadata?.httpStatusCode === 502) {
            return reply.status(503).send({ error: 'storage_unavailable', message: 'Asset storage is not available. Please try again later.' });
          }
          throw err;
        }
        if (current && current.equals(body)) {
          const recorded = await recordAssetReservation(req.userId, validWorkspace ?? null, assetKey, current.length);
          return reply.send({ assetKey, status: 'already_exists', sizeBytes: current.length, version: recorded.version });
        }
      }
      const delta = body.length - (existing.sizeBytes ?? 0);
      if (delta > 0 && !await assertActualQuota(req, reply, delta, quotaWorkspace)) return;
      await r2.put(key, body, 'application/octet-stream');
      if (delta !== 0) {
        if (validWorkspace) {
          await Workspace.updateOne({ _id: validWorkspace }, { $inc: { storageUsedBytes: delta } });
        } else if (req.workspaceId) {
          await Workspace.updateOne({ _id: req.workspaceId }, { $inc: { storageUsedBytes: delta } });
        } else {
          await Subscription.updateOne({ accountId: req.userId }, { $inc: { storageUsedBytes: delta } });
        }
      }
      const recorded = await recordAssetReservation(req.userId, validWorkspace ?? null, assetKey, body.length, { touch: true });
      emitWebhookEvent('asset.uploaded', { accountId: req.userId, workspaceId: req.workspaceId ?? null, assetKey, sizeBytes: body.length });
      return reply.send({ assetKey, status: 'updated', sizeBytes: body.length, version: recorded.version });
    }

    if (!await assertActualQuota(req, reply, body.length, quotaWorkspace)) return;
    let raced = false;
    try {
      await r2.put(key, body, 'application/octet-stream', { ifNoneMatch: true });
    } catch (err) {
      if (err && (err.name === 'PreconditionFailed' || err.$metadata?.httpStatusCode === 412)) {
        raced = true;
      } else {
        throw err;
      }
    }
    if (raced) {
      const current = await r2.get(key).catch(() => null);
      if (current && current.equals(body)) {
        const recorded = await recordAssetReservation(req.userId, validWorkspace ?? null, assetKey, current.length);
        return reply.send({ assetKey, status: 'already_exists', sizeBytes: current.length, version: recorded.version });
      }
      const racedDelta = body.length - (current ? current.length : 0);
      if (racedDelta > 0 && !await assertActualQuota(req, reply, racedDelta, quotaWorkspace)) return;
      await r2.put(key, body, 'application/octet-stream');
      if (racedDelta !== 0) {
        if (validWorkspace) {
          await Workspace.updateOne({ _id: validWorkspace }, { $inc: { storageUsedBytes: racedDelta } });
        } else if (req.workspaceId) {
          await Workspace.updateOne({ _id: req.workspaceId }, { $inc: { storageUsedBytes: racedDelta } });
        } else {
          await Subscription.updateOne({ accountId: req.userId }, { $inc: { storageUsedBytes: racedDelta } });
        }
      }
      const recorded = await recordAssetReservation(req.userId, validWorkspace ?? null, assetKey, body.length, { touch: true });
      return reply.send({ assetKey, status: 'updated', sizeBytes: body.length, version: recorded.version });
    }

    const sizeBytes = body.length;

    if (validWorkspace) {
      await Workspace.updateOne(
        { _id: validWorkspace },
        { $inc: { storageUsedBytes: sizeBytes } }
      );
    } else if (req.workspaceId) {
      await Workspace.updateOne(
        { _id: req.workspaceId },
        { $inc: { storageUsedBytes: sizeBytes } }
      );
    } else {
      await Subscription.updateOne(
        { accountId: req.userId },
        { $inc: { storageUsedBytes: sizeBytes } }
      );
    }
    // Ledger row with a workspace id: a later delete debits the workspace
    // bucket. Account-scoped rows carry NULL workspace_id.
    const recorded = await recordAssetReservation(req.userId, validWorkspace ?? null, assetKey, sizeBytes);

    emitWebhookEvent('asset.uploaded', { accountId: req.userId, workspaceId: req.workspaceId ?? null, assetKey, sizeBytes });
    return reply.status(201).send({ assetKey, sizeBytes, version: recorded.version });
  });

  app.get('/:key', {
    ...protect,
    config: {
      rateLimit: {
        max: parseInt(process.env.ASSET_READ_RATE_LIMIT_PER_MINUTE ?? '120', 10),
        timeWindow: '1 minute',
      },
    },
  }, async (req, reply) => {
    const assetKey = req.params.key;

    if (!isValidAssetKey(assetKey)) {
      return reply.status(400).send({ error: 'invalid_key', message: 'Invalid asset key.' });
    }

    let located;
    try {
      located = await resolveAssetLocation(req.userId, assetKey);
    } catch (err) {
      if (err.statusCode === 503) {
        return reply.status(503).send({
          error: 'storage_unavailable',
          message: 'Asset storage is not available. Please try again later.',
        });
      }
      throw err;
    }
    if (!located) {
      app.recordSecurityEvent(req, 'asset_access_denied', { assetKey });
      return reply.status(404).send({ error: 'not_found', message: 'Asset not found.' });
    }
    const key = located.key;

    const url = await r2.presignGet(key, ASSET_URL_TTL_SECONDS);

    return reply.send({
      url,
      expiresInSeconds: ASSET_URL_TTL_SECONDS,
      expiresAt: new Date(Date.now() + ASSET_URL_TTL_SECONDS * 1000).toISOString(),
    });
  });

  app.get('/:key/content', {
    ...protect,
    config: {
      rateLimit: {
        max: parseInt(process.env.ASSET_READ_RATE_LIMIT_PER_MINUTE ?? '120', 10),
        timeWindow: '1 minute',
      },
    },
  }, async (req, reply) => {
    const assetKey = req.params.key;

    if (!isValidAssetKey(assetKey)) {
      return reply.status(400).send({ error: 'invalid_key', message: 'Invalid asset key.' });
    }

    let located;
    try {
      located = await resolveAssetLocation(req.userId, assetKey);
    } catch (err) {
      if (err.statusCode === 503) {
        return reply.status(503).send({
          error: 'storage_unavailable',
          message: 'Asset storage is not available. Please try again later.',
        });
      }
      throw err;
    }
    if (!located) {
      app.recordSecurityEvent(req, 'asset_access_denied', { assetKey });
      return reply.status(404).send({ error: 'not_found', message: 'Asset not found.' });
    }
    const key = located.key;

    const stream = await r2.getStream(key);
    if (!stream) {
      return reply.status(404).send({ error: 'not_found', message: 'Asset not found.' });
    }

    return reply.type('application/octet-stream').send(stream);
  });

  app.delete('/:key', {
    ...protect,
    config: {
      rateLimit: {
        max: parseInt(process.env.ASSET_DELETE_RATE_LIMIT_PER_MINUTE ?? '20', 10),
        timeWindow: '1 minute',
      },
    },
  }, async (req, reply) => {
    const assetKey = req.params.key;

    if (!isValidAssetKey(assetKey)) {
      return reply.status(400).send({ error: 'invalid_key', message: 'Invalid asset key.' });
    }

    let located;
    try {
      located = await resolveAssetLocation(req.userId, assetKey);
    } catch (err) {
      if (err.statusCode === 503) {
        return reply.status(503).send({
          error: 'storage_unavailable',
          message: 'Asset storage is not available. Please try again later.',
        });
      }
      throw err;
    }
    if (!located) {
      app.recordSecurityEvent(req, 'asset_delete_denied', { assetKey });
      return reply.status(404).send({ error: 'not_found', message: 'Asset not found.' });
    }

    // SC-3-03: deletion is destructive and debits the ledger, so anything the
    // caller does not hold in their own account prefix may only be removed by
    // an owner/editor of the workspace it belongs to. A viewer or note-only
    // invitee must never reach the shared copy — or the inviter's private copy
    // that the invitation fallback resolves — let alone delete it.
    if (located.key !== r2.assetKey(req.userId, assetKey)) {
      const decoded = decodeAssetKey(assetKey);
      const member = decoded?.workspaceId
        ? await WorkspaceMember.findOne({ workspaceId: decoded.workspaceId, accountId: req.userId }).lean()
        : null;
      if (!member || !['owner', 'editor'].includes(member.role)) {
        app.recordSecurityEvent(req, 'asset_delete_denied', { assetKey, reason: 'role' });
        return reply.status(403).send({ error: 'forbidden', message: 'Only workspace owners and editors can delete shared assets.' });
      }
    }

    await r2.del(located.key);

    // Shared objects carry their workspace in the key itself; debit the
    // workspace directly. The per-account ledger lookup would otherwise read
    // the first uploader's account row, not the workspace that owns the copy.
    let workspaceId;
    if (located.shared) {
      workspaceId = decodeAssetKey(assetKey)?.workspaceId ?? null;
    } else {
      workspaceId = await ledgerWorkspaceForAsset(req.userId, assetKey);
    }
    await debitAssetStorage(req.userId, workspaceId, located.sizeBytes);
    // Keep the DB-backed asset manifest accurate: a deleted object must not
    // remain listed forever. Also drop the reservation row so the ledger index
    // mirrors R2.
    if (located.shared) {
      await query(
        'DELETE FROM asset_reservations WHERE asset_key = $1 AND workspace_id = $2',
        [assetKey, workspaceId]
      );
    } else {
      await query(
        'DELETE FROM asset_reservations WHERE asset_key = $1 AND account_id = $2 AND workspace_id IS NULL',
        [assetKey, req.userId]
      );
    }

    return reply.send({ deleted: true, assetKey });
  });

  await registerAssetPresignRoutes(app, protect);
}

module.exports = assetRoutes;

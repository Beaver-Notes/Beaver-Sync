'use strict';

const crypto = require('crypto');
const r2 = require('../services/r2');
const { query } = require('../db');
const { Subscription, Workspace, WorkspaceMember } = require('../models');

const MAX_ASSET_SIZE_BYTES = parseInt(
  process.env.ASSET_MAX_SIZE_BYTES ?? String(100 * 1024 * 1024),
  10
);
const ASSET_URL_TTL_SECONDS = Math.min(
  parseInt(process.env.ASSET_URL_TTL_SECONDS ?? '300', 10),
  900
);
// Asset keys arrive percent-encoded: the client serializes
// `encode_uri_component(ty)--encode_uri_component(note)--encode_uri_component(file)`
// and the URL path is decoded once on the way in. So a key may legally contain
// `%XX` escapes plus the client's unreserved set (`-_.!~*'()`); a raw/legacy
// key may contain arbitrary unicode (spaces, parens, `+`, `'`). Aligning with
// the Rust `safe_segment` (minus our per-key traversal guard) is what lets
// `Résumé (final)+v2.pdf` upload at all.
const ASSET_KEY_MAX_LENGTH = 4096;

function hasControlChars(value) {
  for (const ch of value) {
    const code = ch.codePointAt(0);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function isValidAssetKey(key) {
  if (typeof key !== 'string' || key.length === 0 || key.length > ASSET_KEY_MAX_LENGTH) return false;

  let decoded;
  try {
    decoded = decodeURIComponent(key);
  } catch {
    // A bare `%` that is not a valid escape can only come from a raw key the
    // client would have encoded; refuse rather than guess.
    return false;
  }

  for (const value of decoded === key ? [key] : [key, decoded]) {
    if (hasControlChars(value)) return false;
    if (value.includes('/') || value.includes('\\')) return false;
    // `.`, `..`, and dotfiles: the Rust `safe_segment` rejects these too.
    // Embedded `..` (e.g. `report..final.pdf`) stays legal — it is not a path.
    if (value.startsWith('.')) return false;
  }
  return true;
}
const ASSET_UPLOAD_CONCURRENCY = 8;

// A new-scheme key embeds its workspace. The seeding path uploads without that
// context, and without it the object lands in the uploader's private prefix,
// where no other member's resolver looks — the attachment then reads as
// missing on every peer. Only a member may claim the key's workspace.
async function workspaceFromKeys(userId, assets) {
  for (const item of assets) {
    const decoded = decodeAssetKey(item?.key);
    if (!decoded?.hashed || !decoded.workspaceId) continue;
    const member = await WorkspaceMember.findOne({ workspaceId: decoded.workspaceId, accountId: userId }).lean();
    if (member && ['owner', 'editor'].includes(member.role)) return decoded.workspaceId;
  }
  return null;
}

// The confirmed ledger doubles as the asset manifest served by GET /assets.
// Every successful upload must land a row here (account-scoped rows carry a
// NULL workspace_id), otherwise the object exists in R2 but no listing shows
// it. Idempotent so re-uploads and presign confirmations do not pile up rows.
// `touch` marks a content replacement: created_at advances monotonically so
// peers see a newer manifest version and re-download the new bytes.
function reservationVersion(row) {
  const ms = new Date(row.created_at).getTime();
  return Number.isFinite(ms) ? ms : Date.now();
}

async function recordAssetReservation(accountId, workspaceId, assetKey, sizeBytes, options = {}) {
  const ws = workspaceId ?? null;
  const existing = await query(
    `SELECT id, created_at FROM asset_reservations
      WHERE status = 'confirmed' AND asset_key = $1
        AND (workspace_id = $2 OR ($2 IS NULL AND account_id = $3 AND workspace_id IS NULL))
      ORDER BY created_at DESC LIMIT 1`,
    [assetKey, ws, accountId]
  );
  if (existing.rows.length > 0) {
    const row = existing.rows[0];
    if (!options.touch) return { version: reservationVersion(row), created: false };
    const updated = await query(
      `UPDATE asset_reservations
          SET size_bytes = $1,
              created_at = GREATEST(clock_timestamp(), created_at + interval '1 millisecond')
        WHERE id = $2
        RETURNING created_at`,
      [sizeBytes, row.id]
    );
    return { version: reservationVersion(updated.rows[0] || row), created: false, touched: true };
  }
  const inserted = await query(
    `INSERT INTO asset_reservations (id, account_id, workspace_id, asset_key, size_bytes, status, expires_at, created_at)
     VALUES ($1,$2,$3,$4,$5,'confirmed',clock_timestamp(),clock_timestamp())
     RETURNING created_at`,
    [crypto.randomUUID(), accountId, ws, assetKey, sizeBytes]
  );
  return { version: reservationVersion(inserted.rows[0]), created: true };
}

// Shared per-asset upload pipeline used by /batch and /seed-batch.
// Runs the R2 puts with bounded concurrency and applies a single aggregated
// storage-usage increment at the end.
async function storeAssetBatch(req, assets) {
  const workspaceId = req.workspaceId || (await workspaceFromKeys(req.userId, assets));
  const results = new Array(assets.length);
  let uploadedBytesAccount = 0;
  let uploadedBytesWorkspace = 0;

  const storeOne = async (index) => {
    const item = assets[index];
    const assetKey = item?.key;
    const dataB64 = item?.data;

    if (!assetKey || !dataB64 || !isValidAssetKey(assetKey)) {
      results[index] = { key: assetKey || '?', status: 'error', error: 'invalid_key' };
      return;
    }

    const body = Buffer.from(dataB64, 'base64');
    if (body.length === 0) {
      results[index] = { key: assetKey, status: 'error', error: 'empty_body' };
      return;
    }
    if (body.length > MAX_ASSET_SIZE_BYTES) {
      results[index] = { key: assetKey, status: 'skipped', error: 'too_large' };
      return;
    }

    const r2Key = assetStoreKey(req.userId, assetKey, workspaceId);
    try {
      await r2.put(r2Key, body, 'application/octet-stream', { ifNoneMatch: true });
    } catch (err) {
      if (!(err && (err.name === 'PreconditionFailed' || err.$metadata?.httpStatusCode === 412))) {
        results[index] = { key: assetKey, status: 'error', error: err.message };
        return;
      }
      // Same key, possibly different bytes (two devices attached different
      // content under the same filename). Identical bytes are a retry; newer
      // bytes replace the object so the manifest version advances and peers
      // re-download instead of silently keeping the first upload.
      let existingSize;
      try {
        existingSize = (await r2.stat(r2Key))?.sizeBytes ?? 0;
      } catch { existingSize = 0; }
      if (existingSize === body.length) {
        let current;
        try {
          current = await r2.get(r2Key);
        } catch (getErr) {
          results[index] = { key: assetKey, status: 'error', error: getErr.message };
          return;
        }
        if (current && current.equals(body)) {
          results[index] = { key: assetKey, status: 'already_exists', sizeBytes: current.length };
          return;
        }
        existingSize = current ? current.length : existingSize;
      }
      try {
        await r2.put(r2Key, body, 'application/octet-stream');
      } catch (putErr) {
        results[index] = { key: assetKey, status: 'error', error: putErr.message };
        return;
      }
      const delta = body.length - existingSize;
      if (workspaceId) uploadedBytesWorkspace += delta;
      else uploadedBytesAccount += delta;
      results[index] = { key: assetKey, status: 'updated', sizeBytes: body.length };
      return;
    }

    if (workspaceId) {
      uploadedBytesWorkspace += body.length;
    } else {
      uploadedBytesAccount += body.length;
    }
    results[index] = { key: assetKey, status: 'uploaded', sizeBytes: body.length };
  };

  let cursor = 0;
  const workers = [];
  for (let w = 0; w < ASSET_UPLOAD_CONCURRENCY; w++) {
    workers.push((async () => {
      while (cursor < assets.length) {
        const index = cursor++;
        await storeOne(index);
      }
    })());
  }
  await Promise.all(workers);

  if (uploadedBytesAccount !== 0) {
    await Subscription.updateOne(
      { accountId: req.userId },
      { $inc: { storageUsedBytes: uploadedBytesAccount } }
    );
  }
  if (uploadedBytesWorkspace !== 0) {
    await Workspace.updateOne(
      { _id: workspaceId },
      { $inc: { storageUsedBytes: uploadedBytesWorkspace } }
    );
  }
  // Record which ledger credited each asset (and its manifest entry), so a
  // later delete debits the same one and GET /assets can list it without R2.
  for (const r of results) {
    if (!r || (r.status !== 'uploaded' && r.status !== 'updated' && r.status !== 'already_exists')) continue;
    const recorded = await recordAssetReservation(
      req.userId, workspaceId, r.key, r.sizeBytes ?? 0, { touch: r.status === 'updated' }
    );
    if (recorded?.version) r.version = recorded.version;
  }

  return results;
}

// Flat-key helper shared by the asset GC job. New uploads use the
// deterministic filename-hash scheme
// (`assets--<uri(ws)>--<uri(note)>--<base64url(hash))`, see Rust
// `encode_asset_key`). That form reveals workspace+note (the orphan-GC key
// input) while the filename stays one-way; it is decoded here with
// `filename: null, hashed: true` so the GC can reclaim it. Legacy item-3 keys
// are opaque (`assets--<encrypted token>`): nothing is derivable, so they stay
// undecodable and are never GC candidates. Legacy 3/4-segment keys with a
// readable filename are also decoded.
// Mirror of Rust `decode_asset_key`: 4 segments is the new scheme (hash) or
// legacy workspace-scoped (filename), 3 is legacy (workspaceId null). Returns
// null for anything malformed, another type, or an opaque token.
// `assets--`. Mirrors Rust `ASSET_KEY_WIRE_PREFIX`.
const ASSET_KEY_WIRE_PREFIX = 'assets--';

const FILENAME_HASH_LENGTH = 43;

// Minimum opaque-token size: a 24-byte nonce plus a 16-byte Poly1305 tag.
// Mirrors the length check in Rust `decode_opaque_asset_key`, but needs no key
// material, so the server can apply it. Without this a real opaque token that
// happens to contain '--' (about 2% of them, since base64url includes '-')
// splits into 3 segments and is then read as a legacy `ty--note--file` key,
// which made the GC delete assets it had no way of proving were orphans.
const OPAQUE_TOKEN_MIN_BLOB_BYTES = 24 + 16;

function isOpaqueToken(key) {
  if (!key.startsWith(ASSET_KEY_WIRE_PREFIX)) return false;
  const token = key.slice(ASSET_KEY_WIRE_PREFIX.length);
  if (!/^[A-Za-z0-9_-]+$/.test(token)) return false;
  const blob = Buffer.from(token, 'base64url');
  // Canonical round-trip rejects keys that are only incidentally base64url,
  // the same guard `isFilenameHash` uses.
  if (blob.toString('base64url') !== token) return false;
  return blob.length >= OPAQUE_TOKEN_MIN_BLOB_BYTES;
}

// `base64url-no-pad(32 bytes)` is exactly 43 chars. Mirrors Rust
// `is_filename_hash`; the GC uses it to flag new-scheme keys.
function isFilenameHash(segment) {
  if (typeof segment !== 'string' || segment.length !== FILENAME_HASH_LENGTH) return false;
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) return false;
  const bytes = Buffer.from(segment, 'base64url');
  return bytes.length === 32 && bytes.toString('base64url') === segment;
}

function decodeAssetKey(key) {
  if (typeof key !== 'string' || key.includes('/') || key.includes('\\') || key.includes('\0')) {
    return null;
  }
  const decode = (value) => {
    try {
      return decodeURIComponent(value);
    } catch {
      return null;
    }
  };
  // Pin the fixed-width hash from the right: a note id may end with '-' (and a
  // hash may begin with one), so `split('--')` eats that dash, reads the key as
  // legacy and strands the object in the uploader's private prefix — invisible
  // to every other workspace member.
  if (key.length > 45) {
    const hash = key.slice(-43);
    if (isFilenameHash(hash)) {
      const head = key.slice(0, -45).split('--');
      if (head.length === 3 && head[0] === 'assets') {
        const workspaceId = decode(head[1]);
        const noteId = decode(head[2]);
        if (workspaceId === null || noteId === null) return null;
        return { type: 'assets', workspaceId, noteId, filename: null, hashed: true };
      }
    }
  }
  const parts = key.split('--');
  if (parts.length === 3) {
    // An opaque token that contains '--' also lands here, so reject it before
    // reading a note id out of ciphertext. The 4-segment branch needs no such
    // check: a new-scheme key is pinned by its 43-char hash.
    if (isOpaqueToken(key)) return null;
    const [type, noteId, filename] = parts.map(decode);
    if (type === null || noteId === null || filename === null) return null;
    return { type, workspaceId: null, noteId, filename };
  }
  if (parts.length === 4) {
    // New scheme: `assets--<ws>--<note>--<hash>` has a real workspace/note but
    // a one-way filename. Decode the location, keep the hash opaque to callers.
    if (parts[0] === 'assets' && isFilenameHash(parts[3])) {
      const workspaceId = decode(parts[1]);
      const noteId = decode(parts[2]);
      if (workspaceId === null || noteId === null) return null;
      return { type: 'assets', workspaceId, noteId, filename: null, hashed: true };
    }
    const [type, workspaceId, noteId, filename] = parts.map(decode);
    if (type === null || workspaceId === null || noteId === null || filename === null) return null;
    return { type, workspaceId, noteId, filename };
  }
  return null;
}

// Which ledger did this asset's upload credit? The presign/confirm flow stamps
// `workspace_id` on the reservation, so it is the authoritative record. Legacy
// direct uploads have no reservation and fall back to the account ledger.
async function ledgerWorkspaceForAsset(accountId, assetKey) {
  const { rows } = await query(
    `SELECT workspace_id FROM asset_reservations
      WHERE account_id = $1 AND asset_key = $2 AND workspace_id IS NOT NULL
      ORDER BY created_at DESC LIMIT 1`,
    [accountId, assetKey]
  );
  return rows[0]?.workspace_id ?? null;
}

// Debit the same ledger that was credited. GREATEST(...,0) keeps the schema's
// CHECK(storage_used_bytes >= 0) from turning a stale double-delete into a 500.
async function debitAssetStorage(accountId, workspaceId, sizeBytes) {
  if (!sizeBytes) return;
  if (workspaceId) {
    await query('UPDATE workspaces SET storage_used_bytes = GREATEST(storage_used_bytes - $1, 0) WHERE id = $2', [sizeBytes, workspaceId]);
  } else {
    await query('UPDATE subscriptions SET storage_used_bytes = GREATEST(storage_used_bytes - $1, 0) WHERE account_id = $2', [sizeBytes, accountId]);
  }
}

async function creditAssetStorage(accountId, workspaceId, sizeBytes) {
  if (!sizeBytes) return;
  if (workspaceId) {
    await query('UPDATE workspaces SET storage_used_bytes = storage_used_bytes + $1 WHERE id = $2', [sizeBytes, workspaceId]);
  } else {
    await query('UPDATE subscriptions SET storage_used_bytes = storage_used_bytes + $1 WHERE account_id = $2', [sizeBytes, accountId]);
  }
}

// Where an upload lands. New-scheme flat keys embed the workspace id, so when
// that workspace matches the caller's (verified) workspace context the object
// goes into the shared prefix and every member converges on the identical
// location — one R2 object and one meter increment instead of one per member.
// Legacy/opaque keys stay account-scoped: their location must not change.
function assetStoreKey(userId, assetKey, workspaceId) {
  const decoded = decodeAssetKey(assetKey);
  if (
    workspaceId && decoded?.hashed &&
    decoded.workspaceId === workspaceId
  ) {
    return r2.sharedAssetKey(workspaceId, assetKey);
  }
  return r2.assetKey(userId, assetKey);
}

// Where an asset actually lives. The account prefix is checked first (legacy
// copies, or an upload from before the shared store); a miss on a new-scheme
// key falls back to the shared prefix, which any workspace member may read.
// Returns null when the object exists nowhere readable.
async function resolveAssetLocation(userId, assetKey) {
  const accountKey = r2.assetKey(userId, assetKey);
  try {
    const existing = await r2.stat(accountKey);
    if (existing) return { key: accountKey, shared: false, sizeBytes: existing.sizeBytes };
  } catch (err) {
    if (err.name === 'ECONNREFUSED' || err.name === 'NetworkingError' || err.$metadata?.httpStatusCode === 502) {
      const e = new Error('storage_unavailable');
      e.statusCode = 503;
      throw e;
    }
    throw err;
  }
  const decoded = decodeAssetKey(assetKey);
  if (!decoded?.workspaceId && !decoded?.noteId) return null;
  const member = await WorkspaceMember.findOne({ workspaceId: decoded.workspaceId, accountId: userId }).lean();
  if (!member) {
    // Note-only shares: an invited collaborator is not a workspace member, but
    // the note's assets must resolve — the shared object is the only copy.
    const { NoteInvitation } = require('../models');
    const invite = await NoteInvitation.findOne({ noteId: decoded.noteId, userId }).lean();
    if (!invite) return null;
    const sharedWorkspaceId = decoded.workspaceId || invite.workspace_id;
    if (sharedWorkspaceId) {
      const sharedKey = r2.sharedAssetKey(sharedWorkspaceId, assetKey);
      const existing = await r2.stat(sharedKey);
      if (existing) return { key: sharedKey, shared: true, sizeBytes: existing.sizeBytes };
    }
    // Pre-shared-store copy: the uploader's account prefix.
    if (invite.invited_by) {
      const uploaderKey = r2.assetKey(invite.invited_by, assetKey);
      const existing = await r2.stat(uploaderKey);
      if (existing) return { key: uploaderKey, shared: false, sizeBytes: existing.sizeBytes };
    }
    return null;
  }
  const sharedKey = r2.sharedAssetKey(decoded.workspaceId, assetKey);
  const existing = await r2.stat(sharedKey);
  if (existing) return { key: sharedKey, shared: true, sizeBytes: existing.sizeBytes };
  // Seeded before the workspace context reached the upload path: the only copy
  // sits in the workspace owner's private prefix, so members would read the
  // attachment as missing until it is uploaded again.
  const ws = await Workspace.findById(decoded.workspaceId, { ownerId: 1 }).lean();
  if (ws?.ownerId) {
    const ownerKey = r2.assetKey(ws.ownerId, assetKey);
    const ownerCopy = await r2.stat(ownerKey);
    if (ownerCopy) return { key: ownerKey, shared: false, sizeBytes: ownerCopy.sizeBytes };
  }
  return null;
}

module.exports = {
  MAX_ASSET_SIZE_BYTES,
  ASSET_URL_TTL_SECONDS,
  ASSET_KEY_MAX_LENGTH,
  isValidAssetKey,
  ASSET_UPLOAD_CONCURRENCY,
  storeAssetBatch,
  workspaceFromKeys,
  recordAssetReservation,
  ledgerWorkspaceForAsset,
  creditAssetStorage,
  debitAssetStorage,
  decodeAssetKey,
  isFilenameHash,
  assetStoreKey,
  resolveAssetLocation,
};

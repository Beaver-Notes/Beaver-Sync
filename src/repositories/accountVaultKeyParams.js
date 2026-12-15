'use strict';

// Phase 2 — one vault key per account.
//
// The account-scoped row is adopted from the OLDEST per-workspace
// `vault_key_params` row the account itself published (the workspace it created
// first). Adoption is:
//   * deterministic — same row every time,
//   * idempotent   — a second call returns the same row,
//   * non-destructive — per-workspace rows are only read, never deleted or
//     rewritten, so old clients and already-sealed workspace data keep working.

const crypto = require('crypto');
const { query } = require('../db');

const SELECT_COLUMNS = 'id, account_id, owner_id, key_params_blob, created_at, updated_at';

async function getAccountVaultKeyParams(accountId) {
  const { rows } = await query(
    `SELECT ${SELECT_COLUMNS} FROM account_vault_key_params WHERE account_id = $1`,
    [accountId]
  );
  return rows[0] ?? null;
}

// Adopt the account's oldest published params into the account scope. Returns
// the adopted row, or null when the account has never published per-workspace
// params. Selecting only its OWN rows (owner_id = account) means a workspace the
// account merely belongs to can never seed its account vault.
async function adoptAccountVaultKeyParams(accountId) {
  const existing = await getAccountVaultKeyParams(accountId);
  if (existing) return existing;

  const { rows } = await query(
    `SELECT owner_id, key_params_blob
       FROM vault_key_params
      WHERE owner_id = $1
      ORDER BY created_at ASC, id ASC
      LIMIT 1`,
    [accountId]
  );
  const source = rows[0];
  if (!source) return null;

  const now = new Date().toISOString();
  await query(
    `INSERT INTO account_vault_key_params
       (id, account_id, owner_id, key_params_blob, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6)
     ON CONFLICT (account_id) DO NOTHING`,
    [crypto.randomUUID(), accountId, source.owner_id, source.key_params_blob, now, now]
  );
  return getAccountVaultKeyParams(accountId);
}

// Publish this account's own local key params. Never rewrites an existing
// account vault to a different blob (returns null so the route can 409);
// republishing the identical blob is idempotent.
function isSameVaultRewrap(existingBlob, nextBlob) {
  let prev;
  let next;
  try {
    prev = JSON.parse(existingBlob);
    next = JSON.parse(nextBlob);
  } catch {
    return false;
  }
  if (!prev || !next || typeof prev !== 'object' || typeof next !== 'object') return false;
  const identity = ['version', 'kdf', 'saltHex', 'argon2MemoryKib', 'argon2Iterations', 'argon2Parallelism'];
  if (identity.some((field) => prev[field] !== next[field])) return false;
  const prevWrapped = prev.wrappedItemsKey;
  const nextWrapped = next.wrappedItemsKey;
  if (!prevWrapped || !nextWrapped) return false;
  return ['nonce', 'cipher'].every(
    (field) => typeof prevWrapped[field] === 'string' && prevWrapped[field]
      && typeof nextWrapped[field] === 'string' && nextWrapped[field]
  );
}

async function publishAccountVaultKeyParams(accountId, ownerId, keyParamsBlob) {
  const existing = await getAccountVaultKeyParams(accountId);
  if (existing) {
    if (existing.key_params_blob === keyParamsBlob) return existing;
    // A passphrase change rewraps the same DEK with a new KEK: vault identity
    // stays put, only the wrapper changes. Other devices must see the new
    // wrapper or they keep trying the old passphrase (C-05/C-23).
    if (!isSameVaultRewrap(existing.key_params_blob, keyParamsBlob)) return null;
    const now = new Date().toISOString();
    await query(
      'UPDATE account_vault_key_params SET key_params_blob = $1, updated_at = $2 WHERE account_id = $3',
      [keyParamsBlob, now, accountId]
    );
    return getAccountVaultKeyParams(accountId);
  }

  const now = new Date().toISOString();
  await query(
    `INSERT INTO account_vault_key_params
       (id, account_id, owner_id, key_params_blob, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6)
     ON CONFLICT (account_id) DO NOTHING`,
    [crypto.randomUUID(), accountId, ownerId, keyParamsBlob, now, now]
  );
  return getAccountVaultKeyParams(accountId);
}

module.exports = {
  getAccountVaultKeyParams,
  adoptAccountVaultKeyParams,
  publishAccountVaultKeyParams,
};

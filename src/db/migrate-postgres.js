'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { query, getPool } = require('./postgres');

const SCHEMA_ADVISORY_LOCK_KEY = 930743;

async function ensureSchema() {
  const schemaPath = path.join(__dirname, 'schema.postgres.sql');
  if (!fs.existsSync(schemaPath)) {
    throw new Error('schema.postgres.sql not found; Postgres backend requires it');
  }

  const lockClient = await getPool().connect();
  try {
    await lockClient.query('SELECT pg_advisory_lock($1)', [SCHEMA_ADVISORY_LOCK_KEY]);
    const schema = fs.readFileSync(schemaPath, 'utf8');
    await query(schema);
    // 02.1: username is a display label, not unique — drop legacy UNIQUE constraint
    try {
      await query('ALTER TABLE accounts DROP CONSTRAINT IF EXISTS accounts_username_key');
    } catch {}
    try {
      await query('DROP INDEX IF EXISTS accounts_username_key');
    } catch {}
    // 02.2: recovery code — single active per account, HMAC-hashed
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS recovery_code_hash TEXT');
    } catch {}
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS recovery_code_generated_at TIMESTAMPTZ');
    } catch {}
    // 02.3: email verification soft gate — bool + single-use hashed token 24h TTL
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT FALSE');
    } catch {}
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS verification_token_hash TEXT');
    } catch {}
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS verification_expires_at TIMESTAMPTZ');
    } catch {}
    // 02.4: password reset — single-use hashed token 1h TTL
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS password_reset_token_hash TEXT');
    } catch {}
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS password_reset_expires_at TIMESTAMPTZ');
    } catch {}
    // 02.5: TOTP 2FA encrypted secret + pending + replay protection
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS totp_secret_encrypted TEXT');
    } catch {}
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS totp_pending_secret_encrypted TEXT');
    } catch {}
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS totp_pending_expires_at TIMESTAMPTZ');
    } catch {}
    try {
      await query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS totp_last_timestep BIGINT');
    } catch {}
    try {
      await query(`CREATE TABLE IF NOT EXISTS mfa_challenges (
        id_hash TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        expires_at TIMESTAMPTZ NOT NULL
      )`);
    } catch {}
    // backfill for legacy workspaces table created before vault_wrapped_keys/emoji/color existed
    try {
      await query('ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS vault_wrapped_keys TEXT');
    } catch {}
    try {
      await query('ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS emoji TEXT');
    } catch {}
    try {
      await query('ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS color TEXT');
    } catch {}
    // Organisations get the same optional icon/colour as workspaces.
    try {
      await query('ALTER TABLE organizations ADD COLUMN IF NOT EXISTS emoji TEXT');
    } catch {}
    try {
      await query('ALTER TABLE organizations ADD COLUMN IF NOT EXISTS color TEXT');
    } catch {}
    try {
      await query('ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS org_id TEXT REFERENCES organizations(id)');
    } catch {}
    // Workspace key envelopes are per-device now, so an account's second device
    // can unwrap its own envelope. Existing rows keep device_id NULL and stay
    // readable as a legacy account-level envelope. The old PK on
    // (workspace_id, user_id) must go or only one device could ever hold a row.
    try {
      await query('ALTER TABLE workspace_keys ADD COLUMN IF NOT EXISTS device_id TEXT');
    } catch {}
    try {
      await query('ALTER TABLE workspace_keys DROP CONSTRAINT IF EXISTS workspace_keys_pkey');
    } catch {}
    try {
      await query('CREATE UNIQUE INDEX IF NOT EXISTS idx_workspace_keys_device ON workspace_keys(workspace_id, user_id, device_id)');
    } catch {}
    // Workspace admin is a valid invitable role. Widen the legacy CHECK that
    // only allowed editor/viewer; fresh schema already has admin so this only
    // replaces an existing old constraint, idempotently.
    try {
      await query(`DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'workspace_invites'::regclass
      AND conname = 'workspace_invites_role_check'
      AND pg_get_constraintdef(oid) NOT LIKE '%admin%'
  ) THEN
    ALTER TABLE workspace_invites DROP CONSTRAINT workspace_invites_role_check;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'workspace_invites'::regclass
      AND conname = 'workspace_invites_role_check'
  ) THEN
    ALTER TABLE workspace_invites ADD CONSTRAINT workspace_invites_role_check CHECK (role IN ('editor', 'viewer', 'admin'));
  END IF;
END $$`);
    } catch {}
    // Membership admin is an Enterprise organization role with membership-only
    // powers. Widen the legacy CHECK idempotently; existing rows stay unchanged.
    try {
      await query(`DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'org_members'::regclass
      AND conname = 'org_members_role_check'
      AND pg_get_constraintdef(oid) NOT LIKE '%membership_admin%'
  ) THEN
    ALTER TABLE org_members DROP CONSTRAINT org_members_role_check;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'org_members'::regclass
      AND conname = 'org_members_role_check'
  ) THEN
    ALTER TABLE org_members ADD CONSTRAINT org_members_role_check CHECK (role IN ('owner', 'admin', 'membership_admin', 'member'));
  END IF;
END $$`);
    } catch {}
    // 04.1: asset quota reservations (presign preflight + reap)
    try {
      await query(`CREATE TABLE IF NOT EXISTS asset_reservations (
        id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
        asset_key TEXT NOT NULL,
        size_bytes BIGINT NOT NULL CHECK(size_bytes >= 0),
        status TEXT NOT NULL CHECK(status IN ('pending', 'confirmed')),
        expires_at TIMESTAMPTZ NOT NULL,
        created_at TIMESTAMPTZ NOT NULL
      )`);
    } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_asset_reservations_account ON asset_reservations(account_id, status, expires_at)'); } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_asset_reservations_expires ON asset_reservations(expires_at) WHERE status = \'pending\''); } catch {}
    // L8: collaborator removal rotates the note key. The generation stamps each
    // rotation so a replay of a pre-rotation envelope is distinguishable and
    // the current generation is server-recorded.
    try {
      await query('ALTER TABLE note_keys ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 0');
    } catch {}
    // Client-driven workspace-key rotation: the generation stamps each
    // rotation of the workspace key, and the marker asks an online key-holder
    // client to rotate after a member was removed. The server never mints or
    // decrypts a workspace key.
    try {
      await query('ALTER TABLE workspace_keys ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 0');
    } catch {}
    try {
      await query('ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS key_rotation_needed BOOLEAN NOT NULL DEFAULT FALSE');
    } catch {}
    // Workspace key request queue: a member without an envelope asks a holder
    // to wrap one. Metadata only; the server never stores key material here.
    try {
      await query(`CREATE TABLE IF NOT EXISTS workspace_key_requests (
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        account_id   TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        device_id    TEXT NOT NULL DEFAULT 'default',
        requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (workspace_id, account_id, device_id)
      )`);
    } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_workspace_key_requests_workspace ON workspace_key_requests(workspace_id, requested_at)'); } catch {}
    // Invitations carry the owning workspace so shared-with-me can resolve a note
    // before its first push. Nullable, and SET NULL rather than CASCADE so
    // deleting a workspace cannot silently delete a live share.
    try {
      await query('ALTER TABLE note_invitations ADD COLUMN IF NOT EXISTS workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL');
    } catch {}
    // Activity kind moves into the client-encrypted payload. Legacy rows keep
    // their readable kind; new writes store NULL (drop the NOT NULL so an
    // upgraded database accepts them).
    try {
      await query('ALTER TABLE note_activity ALTER COLUMN kind DROP NOT NULL');
    } catch {}
    // 02.6: server-sealed columns renamed from *_encrypted (server holds the key);
    // dead columns dropped: commits.payload_encrypted, note_comments.anchor_{from,to}
    // Each rename is guarded on catalog state: schema.postgres.sql runs first and
    // may have pre-created the _sealed column, so an unconditional RENAME would
    // fail on the duplicate and silently strand the existing _encrypted data.
    const renames = [
      ['accounts', 'email_encrypted', 'email_sealed'],
      ['accounts', 'totp_secret_encrypted', 'totp_secret_sealed'],
      ['accounts', 'totp_pending_secret_encrypted', 'totp_pending_secret_sealed'],
      ['email_aliases', 'email_encrypted', 'email_sealed'],
      ['audit_logs', 'metadata_encrypted', 'metadata_sealed'],
      ['sso_configs', 'idp_cert_encrypted', 'idp_cert_sealed'],
      ['sso_configs', 'sp_private_key_encrypted', 'sp_private_key_sealed'],
      ['sso_configs', 'oidc_client_secret_encrypted', 'oidc_client_secret_sealed']
    ];
    for (const [table, from, to] of renames) {
      try {
        await query(`DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns
             WHERE table_name = '${table}' AND column_name = '${from}')
     AND NOT EXISTS (SELECT 1 FROM information_schema.columns
                     WHERE table_name = '${table}' AND column_name = '${to}') THEN
    ALTER TABLE ${table} RENAME COLUMN ${from} TO ${to};
  END IF;
END $$`);
      } catch {}
    }
    try { await query('ALTER TABLE commits DROP COLUMN IF EXISTS payload_encrypted'); } catch {}
    try { await query('ALTER TABLE note_comments DROP COLUMN IF EXISTS anchor_from'); } catch {}
    try { await query('ALTER TABLE note_comments DROP COLUMN IF EXISTS anchor_to'); } catch {}
    // Per-user encrypted reactions (emoji list is note-key encrypted, like bodies).
    try { await query('ALTER TABLE note_comments DROP COLUMN IF EXISTS reactions'); } catch {}
    try {
      await query(`CREATE TABLE IF NOT EXISTS note_comment_reactions (
        id               TEXT PRIMARY KEY,
        comment_id       TEXT NOT NULL REFERENCES note_comments(id) ON DELETE CASCADE,
        user_id          TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        emojis_encrypted TEXT NOT NULL,
        emojis_iv        TEXT NOT NULL,
        created_at       TEXT NOT NULL
      )`);
    } catch {}
    try {
      await query('CREATE INDEX IF NOT EXISTS idx_note_comment_reactions_comment ON note_comment_reactions(comment_id)');
    } catch {}
    // Phase 0: server-held scoped admin policies (org/workspace), versioned.
    try {
      await query(`CREATE TABLE IF NOT EXISTS scope_policies (
        scope_type TEXT NOT NULL CHECK (scope_type IN ('org', 'workspace')),
        scope_id   TEXT NOT NULL,
        policy     JSONB NOT NULL DEFAULT '{}'::jsonb,
        revision   INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0),
        updated_by TEXT,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (scope_type, scope_id)
      )`);
    } catch {}
    // Auth provenance for security.requireSso. Existing session/refresh rows
    // predate the column and default to 'legacy' (non-SSO), never 'sso', so
    // enabling the policy cannot silently bless old credentials.
    try {
      await query("ALTER TABLE sessions ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'legacy'");
    } catch {}
    try {
      await query("ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'legacy'");
    } catch {}
    try {
      await query('ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL');
    } catch {}
    for (const table of ['sessions', 'refresh_tokens']) {
      try {
        await query(`DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = '${table}'::regclass
       AND conname = '${table}_auth_method_check'
  ) THEN
    ALTER TABLE ${table} ADD CONSTRAINT ${table}_auth_method_check
      CHECK (auth_method IN ('password', 'passkey', 'sso', 'legacy', 'unknown'));
  END IF;
END $$`);
      } catch {}
    }
    // Initialization lease claimant: the same device may reclaim its own
    // unexpired lease after a crash; another device still waits for expiry.
    try { await query('ALTER TABLE sync_workspace_state ADD COLUMN IF NOT EXISTS initialization_device_id TEXT'); } catch {}
    // Coverage checkpoint of the latest promoted snapshot; lets the server
    // reclaim journal rows the snapshot supersedes and tell stale pullers to
    // bootstrap that snapshot instead of silently missing deleted rows.
    try { await query('ALTER TABLE sync_document_state ADD COLUMN IF NOT EXISTS snapshot_covered TEXT'); } catch {}
    // Size of the current snapshot object in R2, metered against the workspace
    // storage quota so arbitrary snapshot uploads cannot grow storage forever.
    try { await query('ALTER TABLE sync_document_state ADD COLUMN IF NOT EXISTS snapshot_bytes BIGINT NOT NULL DEFAULT 0'); } catch {}
    // Redesign 2026: org-scoped workspace access matrix, invite lifecycle
    // metadata, org-scoped SSO configs and small JPEG avatars. All additive so
    // existing workspace SSO configs and legacy invites remain valid.
    try { await query('ALTER TABLE sso_configs ADD COLUMN IF NOT EXISTS org_id TEXT REFERENCES organizations(id) ON DELETE CASCADE'); } catch {}
    try { await query('ALTER TABLE sso_configs ALTER COLUMN workspace_id DROP NOT NULL'); } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_sso_configs_org ON sso_configs(org_id)'); } catch {}
    try { await query('ALTER TABLE workspace_invites ADD COLUMN IF NOT EXISTS id TEXT'); } catch {}
    try { await query('ALTER TABLE workspace_invites ADD COLUMN IF NOT EXISTS invited_account_id TEXT REFERENCES accounts(id) ON DELETE SET NULL'); } catch {}
    try { await query('ALTER TABLE workspace_invites ADD COLUMN IF NOT EXISTS invited_by TEXT REFERENCES accounts(id) ON DELETE SET NULL'); } catch {}
    try { await query('ALTER TABLE workspace_invites ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ'); } catch {}
    try { await query("UPDATE workspace_invites SET id = md5(random()::text || clock_timestamp()::text) WHERE id IS NULL"); } catch {}
    try { await query("ALTER TABLE workspace_invites ALTER COLUMN id SET DEFAULT md5(random()::text || clock_timestamp()::text)"); } catch {}
    try { await query('ALTER TABLE workspace_invites ALTER COLUMN id SET NOT NULL'); } catch {}
    try { await query('CREATE UNIQUE INDEX IF NOT EXISTS idx_workspace_invites_id ON workspace_invites(id)'); } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_workspace_invites_workspace ON workspace_invites(workspace_id)'); } catch {}
    for (const table of ['accounts', 'workspaces', 'organizations']) {
      try { await query(`ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS image_jpeg BYTEA`); } catch {}
      try { await query(`ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS image_updated_at TIMESTAMPTZ`); } catch {}
    }
    // Temporary members, default workspaces, scoped org admin roles, SCIM.
    try { await query('ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS is_default BOOLEAN NOT NULL DEFAULT FALSE'); } catch {}
    try { await query('ALTER TABLE org_members ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ'); } catch {}
    try { await query('ALTER TABLE org_invites ADD COLUMN IF NOT EXISTS duration_days INTEGER'); } catch {}
    try { await query('ALTER TABLE org_invites ADD COLUMN IF NOT EXISTS invited_email_hmac TEXT'); } catch {}
    try {
      await query(`DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'org_members'::regclass
      AND conname = 'org_members_role_check'
      AND pg_get_constraintdef(oid) NOT LIKE '%temporary_member%'
  ) THEN
    ALTER TABLE org_members DROP CONSTRAINT org_members_role_check;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'org_members'::regclass
      AND conname = 'org_members_role_check'
  ) THEN
    ALTER TABLE org_members ADD CONSTRAINT org_members_role_check
      CHECK (role IN ('owner', 'admin', 'membership_admin', 'member', 'temporary_member'));
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'org_invites'::regclass
      AND conname = 'org_invites_role_check'
      AND pg_get_constraintdef(oid) NOT LIKE '%temporary_member%'
  ) THEN
    ALTER TABLE org_invites DROP CONSTRAINT org_invites_role_check;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'org_invites'::regclass
      AND conname = 'org_invites_role_check'
  ) THEN
    ALTER TABLE org_invites ADD CONSTRAINT org_invites_role_check
      CHECK (role IN ('member', 'admin', 'temporary_member'));
  END IF;
END $$`);
    } catch {}
    try { await query("CREATE INDEX IF NOT EXISTS idx_org_members_expires ON org_members(expires_at) WHERE role = 'temporary_member'"); } catch {}
    try {
      await query(`CREATE TABLE IF NOT EXISTS org_admin_roles (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )`);
    } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_org_admin_roles_org ON org_admin_roles(org_id)'); } catch {}
    try {
      await query(`CREATE TABLE IF NOT EXISTS org_admin_role_assignments (
        org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        role_id TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (org_id, account_id, role_id)
      )`);
    } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_org_admin_role_assignments_account ON org_admin_role_assignments(account_id)'); } catch {}
    try {
      await query(`CREATE TABLE IF NOT EXISTS scim_tokens (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_used_at TIMESTAMPTZ
      )`);
    } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_scim_tokens_org ON scim_tokens(org_id)'); } catch {}
    try {
      await query(`CREATE TABLE IF NOT EXISTS scim_groups (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        display_name TEXT NOT NULL,
        external_id TEXT,
        workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
        role TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('editor', 'viewer', 'admin')),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )`);
    } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_scim_groups_org ON scim_groups(org_id)'); } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_scim_groups_workspace ON scim_groups(workspace_id)'); } catch {}
    try {
      await query(`CREATE TABLE IF NOT EXISTS scim_group_members (
        group_id TEXT NOT NULL REFERENCES scim_groups(id) ON DELETE CASCADE,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        PRIMARY KEY (group_id, account_id)
      )`);
    } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_scim_group_members_account ON scim_group_members(account_id)'); } catch {}
    try {
      await query(`CREATE TABLE IF NOT EXISTS scim_deprovisioned_users (
        org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        deprovisioned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        source TEXT NOT NULL DEFAULT 'scim',
        PRIMARY KEY (org_id, account_id)
      )`);
    } catch {}
    // Existing rows predate the source column and stay valid as SCIM blocks.
    try { await query("ALTER TABLE scim_deprovisioned_users ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'scim'"); } catch {}
    try {
      await query(`CREATE TABLE IF NOT EXISTS account_deletions (
        account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        requested_at TIMESTAMPTZ NOT NULL,
        purge_after TIMESTAMPTZ NOT NULL,
        plan JSONB NOT NULL,
        restore_token_hash TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL
      )`);
    } catch {}
    try { await query('CREATE INDEX IF NOT EXISTS idx_account_deletions_purge ON account_deletions(purge_after)'); } catch {}
    // Legacy production workspaces predate the initialize flow: they already
    // carry journal rows or promoted snapshots while their state row is still
    // 'empty'. Mark those initialized once so new clients can pull them; truly
    // empty workspaces keep the normal seed/claim path. Idempotent.
    // A workspace only accumulates cloud sync data when its owner is on a
    // paid plan (or the workspace has a paid org). Free-owned snapshot rows
    // left by the old unguarded snapshot-promote path are not migrated to
    // initialized; they stay empty and are cleaned up separately.
    await query(`
      INSERT INTO sync_workspace_state (workspace_id, status, generation, updated_at)
      SELECT DISTINCT src.workspace_id, 'initialized', 1, $1
      FROM (
        SELECT workspace_id FROM yjs_doc_updates
        UNION
        SELECT workspace_id FROM sync_document_state
      ) src
      JOIN workspaces w ON w.id = src.workspace_id
      WHERE NOT EXISTS (
        SELECT 1 FROM sync_workspace_state s WHERE s.workspace_id = src.workspace_id
      )
      AND (
        EXISTS (
          SELECT 1 FROM subscriptions sub
          WHERE sub.account_id = w.owner_id AND sub.plan <> 'free'
        )
        OR EXISTS (
          SELECT 1 FROM org_subscriptions os
          WHERE os.org_id = w.org_id AND os.plan <> 'free'
        )
      )
      ON CONFLICT (workspace_id) DO NOTHING
    `, [new Date().toISOString()]);
    await query(`
      UPDATE sync_workspace_state s
      SET status = 'initialized',
          generation = GREATEST(s.generation, 1),
          initialization_token = NULL,
          initialization_expires_at = NULL,
          initialization_device_id = NULL,
          updated_at = $1
      WHERE s.status = 'empty'
        AND (
          EXISTS (SELECT 1 FROM yjs_doc_updates u WHERE u.workspace_id = s.workspace_id)
          OR EXISTS (SELECT 1 FROM sync_document_state d WHERE d.workspace_id = s.workspace_id)
        )
        AND EXISTS (
          SELECT 1 FROM workspaces w
          WHERE w.id = s.workspace_id
            AND (
              EXISTS (
                SELECT 1 FROM subscriptions sub
                WHERE sub.account_id = w.owner_id AND sub.plan <> 'free'
              )
              OR EXISTS (
                SELECT 1 FROM org_subscriptions os
                WHERE os.org_id = w.org_id AND os.plan <> 'free'
              )
            )
        )
    `, [new Date().toISOString()]);
  } finally {
    try {
      await lockClient.query('SELECT pg_advisory_unlock($1)', [SCHEMA_ADVISORY_LOCK_KEY]);
    } finally {
      lockClient.release();
    }
  }
}

/**
 * One-shot migration: fold yjs_documents rows into yjs_doc_updates journal.
 * Runs under advisory lock; idempotent (skips if journal already has data >= snapshot generation).
 * Returns migration counts for recording.
 */
async function migrateYjsDocumentsToJournal() {
  const lockClient = await getPool().connect();
  try {
    await lockClient.query('SELECT pg_advisory_lock($1)', [SCHEMA_ADVISORY_LOCK_KEY]);

    // Check if yjs_documents table exists and has rows
    const { rows: docRows } = await lockClient.query(`
      SELECT doc_name, blob, updated_at FROM yjs_documents
    `)

    if (docRows.length === 0) {
      return { migrated: 0, skipped: 0, deleted: 0 }
    }

    const { parseRoomName } = require('../persistence/yjs')
    let migrated = 0
    let skipped = 0
    let deleted = 0

    for (const row of docRows) {
      const parsed = parseRoomName(row.doc_name)
      if (!parsed || !parsed.noteId) {
        console.warn(`[migration] Skipping invalid doc_name: ${row.doc_name}`)
        skipped++
        continue
      }

      const { workspaceId, noteId } = parsed

      // An orphan whose workspace was deleted has nowhere to land in the
      // journal (FK on workspace_id). Skipping leaves it for the GC sweep.
      const { rows: wsRows } = await lockClient.query(
        'SELECT 1 FROM workspaces WHERE id = $1', [workspaceId]
      )
      if (wsRows.length === 0) {
        console.warn(`[migration] Skipping doc with missing workspace: ${row.doc_name}`)
        skipped++
        continue
      }

      // Check if journal already has data for this document (idempotency)
      const { rows: journalRows } = await lockClient.query(`
        SELECT COUNT(*)::int AS count FROM yjs_doc_updates
        WHERE workspace_id = $1 AND note_id = $2
      `, [workspaceId, noteId])

      if (journalRows[0]?.count > 0) {
        console.log(`[migration] Journal already has data for ${workspaceId}/${noteId}, skipping`)
        skipped++
        // Still delete the yjs_documents row since journal is authoritative
        await lockClient.query('DELETE FROM yjs_documents WHERE doc_name = $1', [row.doc_name])
        deleted++
        continue
      }

      // Insert the blob as a journal update
      // Use a synthetic device_id/clock to represent the pre-migration state
      const deviceId = 'relay'
      const clock = Math.floor(new Date(row.updated_at).getTime() / 1000) // seconds since epoch
      const ts = clock * 1000 // milliseconds
      const updateId = `migration-${crypto.randomUUID()}`

      await lockClient.query(`
        INSERT INTO yjs_doc_updates (id, workspace_id, note_id, update_data, update_encrypted, device_id, clock, ts, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        ON CONFLICT (workspace_id, note_id, device_id, clock) DO NOTHING
      `, [updateId, workspaceId, noteId, row.blob, 0, deviceId, clock, ts, row.updated_at])

      // Delete the yjs_documents row
      await lockClient.query('DELETE FROM yjs_documents WHERE doc_name = $1', [row.doc_name])

      migrated++
      deleted++
      console.log(`[migration] Migrated ${row.doc_name} -> journal (${row.blob?.byteLength ?? 0} bytes)`)
    }

    return { migrated, skipped, deleted }
  } finally {
    try {
      await lockClient.query('SELECT pg_advisory_unlock($1)', [SCHEMA_ADVISORY_LOCK_KEY])
    } finally {
      lockClient.release()
    }
  }
}

module.exports = { ensureSchema, migrateYjsDocumentsToJournal };

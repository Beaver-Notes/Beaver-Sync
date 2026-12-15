'use strict';

const crypto = require('crypto');
const { transaction } = require('../db');
const { getQuotaBytes } = require('./plans');
const { wrapForRecipient, validatePublicKey } = require('./recipient-wrap');

const DEFAULT_WORKSPACE_EMOJI = '📁';
const DEFAULT_WORKSPACE_COLOR = '#6366f1';

function toClientEnvelope(envelope) {
  return {
    kemCt: Buffer.from(envelope.kemCt, 'base64').toString('hex'),
    iv: Buffer.from(envelope.iv, 'base64').toString('hex'),
    ct: Buffer.concat([
      Buffer.from(envelope.ct, 'base64'),
      Buffer.from(envelope.tag, 'base64'),
    ]).toString('hex'),
  };
}

async function lockAccountLifecycle(client, accountId) {
  await client.query(
    'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
    [`account-workspace:${accountId}`]
  );
}

async function ensurePersonalWorkspace(accountId) {
  return transaction(async (client) => {
    await lockAccountLifecycle(client, accountId);

    const { rows } = await client.query(
      `SELECT id, name_encrypted, owner_id, org_id, emoji, color, created_at
         FROM workspaces
        WHERE owner_id = $1
        ORDER BY created_at ASC, id ASC
        LIMIT 1`,
      [accountId]
    );

    let workspace = rows[0];
    if (!workspace) {
      const { rows: memberships } = await client.query(
        'SELECT 1 FROM workspace_members WHERE account_id = $1 LIMIT 1',
        [accountId]
      );
      if (memberships.length > 0) return null;

      const workspaceId = crypto.randomUUID();
      const createdAt = new Date().toISOString();
      workspace = {
        id: workspaceId,
        name_encrypted: 'Personal',
        owner_id: accountId,
        org_id: null,
        emoji: DEFAULT_WORKSPACE_EMOJI,
        color: DEFAULT_WORKSPACE_COLOR,
        created_at: createdAt,
      };
      await client.query(
        `INSERT INTO workspaces
          (id, name_encrypted, owner_id, org_id, emoji, color, created_at)
         VALUES ($1, $2, $3, NULL, $4, $5, $6)`,
        [workspaceId, workspace.name_encrypted, accountId, workspace.emoji, workspace.color, createdAt]
      );
    }

    await client.query(
      `INSERT INTO workspace_members (workspace_id, account_id, role, created_at)
       VALUES ($1, $2, 'owner', $3)
       ON CONFLICT (workspace_id, account_id) DO UPDATE SET role = 'owner'`,
      [workspace.id, accountId, workspace.created_at]
    );
    await client.query(
      `INSERT INTO sync_workspace_state (workspace_id, status, generation, updated_at)
       VALUES ($1, 'empty', 0, $2)
       ON CONFLICT (workspace_id) DO NOTHING`,
      [workspace.id, workspace.created_at]
    );

    return {
      id: workspace.id,
      nameEncrypted: workspace.name_encrypted,
      ownerId: workspace.owner_id,
      orgId: workspace.org_id,
      emoji: workspace.emoji,
      color: workspace.color,
      createdAt: new Date(workspace.created_at),
    };
  });
}

async function createSignupAccount({
  accountId = crypto.randomUUID(),
  emailHash,
  emailSealed,
  passwordHash = null,
  kdfSalt,
  username = null,
  kemPublicKey,
  deviceId,
  plan = 'free',
  organizationSlug = null,
  credential = null,
  workspaceId: requestedWorkspaceId = null,
}) {
  if (!validatePublicKey(kemPublicKey)) {
    throw new TypeError('A valid KEM public key is required to initialize the account workspace.');
  }
  if (typeof deviceId !== 'string' || !deviceId.trim()) {
    throw new TypeError('A device ID is required to initialize the account workspace.');
  }
  // A client may adopt its existing local workspace on signup (C-32). It must
  // be a plain opaque id; anything else is rejected before any DB write.
  if (requestedWorkspaceId != null) {
    if (typeof requestedWorkspaceId !== 'string' || !/^[a-zA-Z0-9_-]{1,256}$/.test(requestedWorkspaceId)) {
      throw new TypeError('Invalid workspaceId.');
    }
  }

  const createdAt = new Date().toISOString();
  const orgId = plan === 'free' ? null : crypto.randomUUID();
  const workspaceId = requestedWorkspaceId || crypto.randomUUID();
  const workspaceNameEncrypted = orgId ? '' : 'Personal';
  const workspaceKeyHex = crypto.randomBytes(32).toString('hex');
  const wrappedKey = JSON.stringify(
    toClientEnvelope(await wrapForRecipient(kemPublicKey, workspaceKeyHex))
  );
  const deviceKeys = [{ deviceId, publicKey: kemPublicKey, createdAt }];
  const storageQuotaBytes = getQuotaBytes(plan);
  const slug = organizationSlug || `org-${accountId.slice(0, 8)}`;

  await transaction(async (client) => {
    await lockAccountLifecycle(client, accountId);
    await client.query(
      `INSERT INTO accounts
        (id, username, email_hmac, email_sealed, kem_public_key, device_keys, password_hash, kdf_salt, created_at)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9)`,
      [accountId, username, emailHash, emailSealed, kemPublicKey, JSON.stringify(deviceKeys), passwordHash, kdfSalt, createdAt]
    );
    await client.query(
      `INSERT INTO subscriptions
        (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at)
       VALUES ($1, $2, $3, 'active', $4, 0, $5)`,
      [crypto.randomUUID(), accountId, plan, storageQuotaBytes, createdAt]
    );

    if (orgId) {
      await client.query(
        'INSERT INTO organizations (id, name_encrypted, slug, created_at) VALUES ($1, $2, $3, $4)',
        [orgId, '', slug, createdAt]
      );
      await client.query(
        "INSERT INTO org_members (org_id, account_id, role, created_at) VALUES ($1, $2, 'owner', $3)",
        [orgId, accountId, createdAt]
      );
      await client.query(
        `INSERT INTO org_subscriptions
          (id, org_id, plan, status, seats, storage_quota_bytes, storage_used_bytes, created_at)
         VALUES ($1, $2, $3, 'active', 1, $4, 0, $5)`,
        [crypto.randomUUID(), orgId, plan, storageQuotaBytes, createdAt]
      );
    }

    await client.query(
      `INSERT INTO workspaces
        (id, name_encrypted, owner_id, org_id, emoji, color, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [workspaceId, workspaceNameEncrypted, accountId, orgId, DEFAULT_WORKSPACE_EMOJI, DEFAULT_WORKSPACE_COLOR, createdAt]
    );
    await client.query(
      "INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1, $2, 'owner', $3)",
      [workspaceId, accountId, createdAt]
    );
    await client.query(
      "INSERT INTO sync_workspace_state (workspace_id, status, generation, updated_at) VALUES ($1, 'empty', 0, $2)",
      [workspaceId, createdAt]
    );
    await client.query(
      `INSERT INTO workspace_keys (workspace_id, user_id, device_id, wrapped_key, created_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [workspaceId, accountId, deviceId, wrappedKey, createdAt]
    );

    if (credential) {
      await client.query(
        `INSERT INTO credentials
          (id, account_id, credential_id, public_key, sign_count, device_label, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [crypto.randomUUID(), accountId, credential.credentialId, credential.publicKey, credential.signCount, credential.deviceLabel, createdAt]
      );
    }
  });

  return {
    account: {
      id: accountId,
      username,
      emailHmac: emailHash,
      emailSealed,
      passwordHash,
      kdfSalt,
      kemPublicKey,
      deviceKeys,
      createdAt: new Date(createdAt),
    },
    organization: orgId ? { id: orgId, nameEncrypted: '', slug, role: 'owner' } : null,
    workspace: {
      id: workspaceId,
      nameEncrypted: workspaceNameEncrypted,
      role: 'owner',
      emoji: DEFAULT_WORKSPACE_EMOJI,
      color: DEFAULT_WORKSPACE_COLOR,
      createdAt: new Date(createdAt),
    },
  };
}

module.exports = {
  DEFAULT_WORKSPACE_EMOJI,
  DEFAULT_WORKSPACE_COLOR,
  lockAccountLifecycle,
  ensurePersonalWorkspace,
  createSignupAccount,
};

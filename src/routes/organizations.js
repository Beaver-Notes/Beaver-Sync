'use strict';

const crypto = require('crypto');
const { Organization, OrgMember, OrgSubscription, Workspace, WorkspaceMember, OrgKey, OrgInvite, Session, Account } = require('../models');
const { validateEmoji, validateColor } = require('../lib/decoration');
const { createEmptyState } = require('../repositories/syncWorkspaceState');
const { requireOrgMember, requireOrgAdmin, requireOrgOwner } = require('../middleware/org');
const { orderEnvelopes, selectScalarEnvelope } = require('../repositories/workspaceKeys');
const { VALID_PLANS } = require('../lib/plans');
const { isEnterpriseMode } = require('../lib/license');

// An org membership makes the org's plan the caller's effective plan for every quota
// and feature gate (lib/plan-resolution.js isOrgParticipant + lib/plans.js org-first
// resolution). Admitting a free account therefore hands it the paid org quota, so
// both org entry points gate the target's own plan the way workspaces.js:409 does
// for workspace members.
async function requirePaidOrgParticipant(reply, accountId) {
  if (isEnterpriseMode()) return true;
  const { Subscription } = require('../models');
  const sub = await Subscription.findOne({ accountId }).lean();
  if ((sub?.plan || 'free') === 'free') {
    reply.status(403).send({
      error: 'plan_upgrade_required',
      message: 'Free accounts can only be note collaborators, not organization members.',
    });
    return false;
  }
  return true;
}
const { transaction, query } = require('../db/postgres');

// Off-boarding an account from an organization must revoke every org-scoped
// grant in one shot. Workspace routes authorize on `WorkspaceMember`, so
// dropping only the org rows left a "removed" member with full workspace
// read/write (S1). Remove their membership and every per-device key envelope
// from each workspace in the org, matching `DELETE /workspaces/:id/members/:uid`.
//
// Decision: this applies to every org-workspace membership regardless of how it
// was granted (org invite or a direct workspace invite). The join path is not
// recorded, and any surviving row is exactly the access leak this closes. A
// workspace the member owned is left ownerless for the org owner to re-assign.
// All deletes run in one transaction so a partial failure cannot leave access
// granted after the endpoint reports success.
async function revokeOrgAccess(orgId, accountId) {
  await transaction(async (client) => {
    await client.query(
      'DELETE FROM workspace_members WHERE account_id = $1 AND workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)',
      [accountId, orgId]
    );
    await client.query(
      'DELETE FROM workspace_keys WHERE user_id = $1 AND workspace_id IN (SELECT id FROM workspaces WHERE org_id = $2)',
      [accountId, orgId]
    );
    await client.query('DELETE FROM org_members WHERE org_id = $1 AND account_id = $2', [orgId, accountId]);
    await client.query('DELETE FROM org_keys WHERE org_id = $1 AND user_id = $2', [orgId, accountId]);
  });
}

async function organizationRoutes(app) {
  await app.register(require('../middleware/auth'));

  const protect = {
    preHandler: [app.authenticate],
  };

  app.get('/', protect, async (req, reply) => {
    const memberships = await OrgMember.find({ accountId: req.userId }).lean();
    const orgIds = memberships.map(m => m.orgId);

    if (orgIds.length === 0) return reply.send([]);

    const orgs = await Organization.find({ _id: { $in: orgIds } }).lean();
    const envelopeRows = await OrgKey.find({ userId: req.userId }).lean();
    const envelopeMap = {};
    for (const e of envelopeRows) envelopeMap[e.orgId] = e.wrappedKey;

    const result = orgs.map(org => {
      const membership = memberships.find(m => m.orgId === org.id);
      return {
        id: org.id,
        nameEncrypted: org.nameEncrypted,
        slug: org.slug,
        emoji: org.emoji || null,
        color: org.color || null,
        role: membership.role,
        wrappedKey: envelopeMap[org.id] || null,
        createdAt: org.createdAt,
      };
    });

    return reply.send(result);
  });

  app.post('/', protect, async (req, reply) => {
    const { nameEncrypted, recipients, slug: clientSlug, emoji, color } = req.body || {};
    if (!nameEncrypted || typeof nameEncrypted !== 'string' || !nameEncrypted.trim()) {
      return reply.status(400).send({ error: 'name_required' });
    }
    let validatedEmoji = null;
    let validatedColor = null;
    if (emoji !== undefined && emoji !== null) {
      validatedEmoji = validateEmoji(emoji);
      if (!validatedEmoji) {
        return reply.status(400).send({ error: 'validation_error', message: 'Invalid emoji.' });
      }
    }
    if (color !== undefined && color !== null) {
      validatedColor = validateColor(color);
      if (!validatedColor) {
        return reply.status(400).send({ error: 'validation_error', message: 'Invalid color. Must be a 3-, 6-, or 8-digit hex color.' });
      }
    }
    if (!Array.isArray(recipients) || !recipients.some((r) => r.userId === req.userId)) {
      return reply.status(400).send({ error: 'validation_error', message: 'recipients must include the owner.' });
    }
    for (const r of recipients) {
      if (!r || typeof r.userId !== 'string' || typeof r.wrappedKey !== 'string' || !r.wrappedKey) {
        return reply.status(400).send({ error: 'validation_error', message: 'Each recipient needs userId and wrappedKey.' });
      }
    }

    const orgId = crypto.randomUUID();
    const slug = (typeof clientSlug === 'string' && clientSlug.trim() && /^[a-z0-9-]{1,63}$/.test(clientSlug))
      ? clientSlug.trim()
      : `org-${orgId}`;

    try {
      await Organization.create({ id: orgId, nameEncrypted: nameEncrypted.trim(), slug, emoji: validatedEmoji, color: validatedColor, createdAt: new Date() });
    } catch (err) {
      if (String(err?.message ?? err).toLowerCase().includes('unique')) {
        return reply.status(409).send({ error: 'slug_taken', message: 'That slug is already in use.' });
      }
      throw err;
    }
    await OrgMember.create({ orgId, accountId: req.userId, role: 'owner', createdAt: new Date() });
    await OrgSubscription.create({ id: crypto.randomUUID(), orgId, plan: 'free', status: 'active', seats: 1, createdAt: new Date() });

    // Org key envelopes
    for (const r of recipients) {
      await OrgKey.findOneAndUpdate(
        { orgId, userId: r.userId },
        { $set: { wrappedKey: r.wrappedKey } },
        { upsert: true }
      );
    }

    // Create default workspace. `name_encrypted` is NOT NULL, so store '' (client renders "Workspace").
    const wsRecipients = recipients.filter((r) => r.userId === req.userId);
    const workspace = await Workspace.create({ nameEncrypted: '', ownerId: req.userId, orgId, createdAt: new Date() });
    await WorkspaceMember.create({ workspaceId: workspace.id, accountId: req.userId, role: 'owner', createdAt: new Date() });
    const { WorkspaceKey } = require('../models');
    for (const r of wsRecipients) {
      await WorkspaceKey.findOneAndUpdate(
        { workspaceId: workspace.id, userId: r.userId },
        { $set: { wrappedKey: r.wrappedKey } },
        { upsert: true }
      );
    }

    await createEmptyState(workspace.id);

    return reply.status(201).send({
      id: orgId,
      nameEncrypted,
      slug,
      emoji: validatedEmoji,
      color: validatedColor,
      role: 'owner',
      workspace: { id: workspace.id, nameEncrypted: '' },
    });
  });

  app.get('/:id', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    const org = await Organization.findById(req.orgId).lean();
    if (!org) return reply.status(404).send({ error: 'not_found' });

    const envelope = await OrgKey.findOne({ orgId: req.orgId, userId: req.userId }).lean();
    const subscription = await OrgSubscription.findOne({ orgId: req.orgId }).lean();
    const workspaces = await Workspace.find({ orgId: req.orgId }).lean();

    const { WorkspaceKey } = require('../models');
    const wsEnvelopeRows = await WorkspaceKey.find({ userId: req.userId }).lean();
    const wsEnvelopesByWs = new Map();
    for (const e of wsEnvelopeRows) {
      const list = wsEnvelopesByWs.get(e.workspaceId) || [];
      list.push({ deviceId: e.deviceId ?? null, wrappedKey: e.wrappedKey });
      wsEnvelopesByWs.set(e.workspaceId, list);
    }

    return reply.send({
      id: org.id,
      nameEncrypted: org.nameEncrypted,
      wrappedKey: envelope?.wrappedKey || null,
      slug: org.slug,
      emoji: org.emoji || null,
      color: org.color || null,
      role: req.orgRole,
      subscription: subscription ? {
        plan: subscription.plan,
        status: subscription.status,
        seats: subscription.seats,
      } : null,
      workspaces: workspaces.map(ws => {
        const envelopes = orderEnvelopes(wsEnvelopesByWs.get(ws.id) || [], req.sessionDeviceId);
        return {
          id: ws.id,
          nameEncrypted: ws.nameEncrypted,
          wrappedKey: selectScalarEnvelope(envelopes, req.sessionDeviceId),
          wrappedKeys: envelopes,
          emoji: ws.emoji,
          color: ws.color,
        };
      }),
    });
  });

  app.patch('/:id', { preHandler: [app.authenticate, requireOrgAdmin] }, async (req, reply) => {
    const { nameEncrypted, emoji, color } = req.body || {};
    const update = {};
    if (nameEncrypted !== undefined) {
      if (typeof nameEncrypted !== 'string' || !nameEncrypted.trim()) {
        return reply.status(400).send({ error: 'name_required' });
      }
      update.name_encrypted = nameEncrypted.trim();
    }
    if (emoji !== undefined) {
      const validated = validateEmoji(emoji);
      if (!validated) {
        return reply.status(400).send({ error: 'validation_error', message: 'Invalid emoji.' });
      }
      update.emoji = validated;
    }
    if (color !== undefined) {
      const validated = validateColor(color);
      if (!validated) {
        return reply.status(400).send({ error: 'validation_error', message: 'Invalid color. Must be a 3-, 6-, or 8-digit hex color.' });
      }
      update.color = validated;
    }
    if (Object.keys(update).length > 0) {
      await Organization.updateOne({ _id: req.orgId }, { $set: update });
    }
    return reply.send({ updated: true });
  });

  app.delete('/:id', { preHandler: [app.authenticate, requireOrgOwner] }, async (req, reply) => {
    const workspaces = await Workspace.find({ orgId: req.orgId }).lean();
    if (workspaces.length > 0) {
      return reply.status(400).send({
        error: 'org_has_workspaces',
        message: 'Transfer or delete all workspaces before deleting the organization.',
      });
    }

    await OrgMember.deleteMany({ orgId: req.orgId });
    await OrgSubscription.deleteOne({ orgId: req.orgId });
    await Organization.deleteOne({ _id: req.orgId });

    return reply.send({ deleted: true });
  });

  app.get('/:id/members', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    const members = await OrgMember.find({ orgId: req.orgId }).lean();
    const ids = members.map((m) => m.accountId);
    const accounts = ids.length > 0
      ? await Account.find({ _id: { $in: ids } }, { id: 1, username: 1 }).lean()
      : [];
    const nameById = new Map(accounts.map((a) => [a.id || a._id, a.username || null]));
    return reply.send(members.map(m => ({
      accountId: m.accountId,
      username: nameById.get(m.accountId) || null,
      role: m.role,
      createdAt: m.createdAt,
    })));
  });

  // Who can read the organisation key a naming envelope is addressed to. The
  // envelope itself is never returned; this is public-key material only, the
  // same exposure as `GET /workspaces/:id/public-keys`. Any member may read it
  // so a key holder can wrap the org key for a member who lacks one.
  app.get('/:id/public-keys', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    const members = await OrgMember.find({ orgId: req.orgId }).lean();
    const ids = members.map((m) => m.accountId);
    const accounts = ids.length > 0
      ? await Account.find({ _id: { $in: ids } }, { id: 1, username: 1, kemPublicKey: 1 }).lean()
      : [];
    const envelopes = await OrgKey.find({ orgId: req.orgId }).lean();
    const held = new Set(envelopes.map((e) => e.userId));
    const byId = new Map(accounts.map((a) => [a.id || a._id, a]));
    return reply.send({
      orgId: req.orgId,
      members: members.map((m) => {
        const a = byId.get(m.accountId);
        return {
          userId: m.accountId,
          username: a?.username || null,
          role: m.role,
          kemPublicKey: a?.kemPublicKey || null,
          hasEnvelope: held.has(m.accountId),
        };
      }),
    });
  });

  // Add-only org-key envelopes: a key holder (owner/admin) wraps the org key
  // for members who do not have one yet. Existing envelopes are never
  // overwritten, so nobody can rotate (split) the key this way.
  app.post('/:id/keys', { preHandler: [app.authenticate, requireOrgAdmin] }, async (req, reply) => {
    const { recipients } = req.body || {};
    if (!Array.isArray(recipients) || recipients.length === 0) {
      return reply.status(400).send({ error: 'validation_error', message: 'recipients must be a non-empty array.' });
    }
    const members = await OrgMember.find({ orgId: req.orgId }).lean();
    const memberIds = new Set(members.map((m) => m.accountId));
    for (const r of recipients) {
      if (!r || typeof r.userId !== 'string' || !memberIds.has(r.userId)) {
        return reply.status(404).send({ error: 'not_found', message: 'Target is not an organization member.' });
      }
      if (typeof r.wrappedKey !== 'string' || !r.wrappedKey.trim()) {
        return reply.status(400).send({ error: 'validation_error', message: 'Each recipient needs userId and wrappedKey.' });
      }
    }
    const existing = await OrgKey.find({ orgId: req.orgId }).lean();
    const has = new Set(existing.map((e) => e.userId));
    let stored = 0;
    for (const r of recipients) {
      if (has.has(r.userId)) continue;
      await OrgKey.create({ orgId: req.orgId, userId: r.userId, wrappedKey: r.wrappedKey });
      has.add(r.userId);
      stored++;
    }
    return reply.status(201).send({ provisioned: true, stored, existing: stored < recipients.length });
  });

  app.post('/:id/members', { preHandler: [app.authenticate, requireOrgAdmin] }, async (req, reply) => {
    const { accountId, role = 'member', wrappedKey } = req.body || {};
    if (!accountId) {
      return reply.status(400).send({ error: 'account_id_required' });
    }
    if (!['admin', 'member'].includes(role)) {
      return reply.status(400).send({ error: 'invalid_role', message: 'role must be member or admin.' });
    }

    const existing = await OrgMember.findOne({ orgId: req.orgId, accountId }).lean();
    if (existing) {
      return reply.status(409).send({ error: 'already_member' });
    }

    const { Account } = require('../models');
    const target = await Account.findById(accountId, { kemPublicKey: 1 }).lean();
    if (!target || !target.kemPublicKey) {
      return reply.status(403).send({ error: 'keypair_required', message: 'The new member has not set up end-to-end encryption yet.' });
    }
    if (!wrappedKey || typeof wrappedKey !== 'string') {
      return reply.status(400).send({ error: 'validation_error', message: 'wrappedKey is required to add a member.' });
    }
    if (!await requirePaidOrgParticipant(reply, accountId)) return;
    if (await seatCapReached(reply, req.orgId)) return;

    await OrgMember.create({ orgId: req.orgId, accountId, role, createdAt: new Date() });
    await OrgKey.findOneAndUpdate(
      { orgId: req.orgId, userId: accountId },
      { $set: { wrappedKey } },
      { upsert: true }
    );
    return reply.status(201).send({ added: true });
  });

  app.patch('/:id/members/:uid', { preHandler: [app.authenticate, requireOrgOwner] }, async (req, reply) => {
    const { role } = req.body || {};
    if (!['owner', 'admin', 'member'].includes(role)) {
      return reply.status(400).send({ error: 'invalid_role' });
    }

    const targetUserId = req.params.uid;
    const target = await OrgMember.findOne({ orgId: req.orgId, accountId: targetUserId }).lean();
    if (!target) {
      return reply.status(404).send({ error: 'not_found', message: 'Member not found.' });
    }

    // An org must always have an owner. The caller is the owner (requireOrgOwner)
    // and the only way they could empty that role is by demoting themselves, so
    // refuse rather than leave the org ownerless (S4).
    if (targetUserId === req.userId) {
      return reply.status(400).send({ error: 'cannot_demote_self', message: 'Transfer ownership to another member instead of changing your own role.' });
    }

    // Ownership transfer mirrors the workspace promote-then-demote-with-rollback:
    // promote the target first, then step the current owner down. If the owner
    // update misses, roll the promotion back so the org never has zero owners.
    if (role === 'owner') {
      const promoted = await OrgMember.updateOne(
        { orgId: req.orgId, accountId: targetUserId },
        { $set: { role: 'owner' } }
      );
      if (promoted.modifiedCount === 0) {
        return reply.status(404).send({ error: 'not_found', message: 'Member not found.' });
      }
      const demoted = await OrgMember.updateOne(
        { orgId: req.orgId, accountId: req.userId, role: 'owner' },
        { $set: { role: 'admin' } }
      );
      if (demoted.modifiedCount === 0) {
        await OrgMember.updateOne(
          { orgId: req.orgId, accountId: targetUserId, role: 'owner' },
          { $set: { role: target.role } }
        );
        return reply.status(409).send({ error: 'ownership_transfer_conflict', message: 'Ownership transfer could not be completed. Try again.' });
      }
      return reply.send({ updated: true });
    }

    await OrgMember.updateOne(
      { orgId: req.orgId, accountId: targetUserId },
      { $set: { role } }
    );
    return reply.send({ updated: true });
  });

  app.delete('/:id/members/:uid', { preHandler: [app.authenticate, requireOrgAdmin] }, async (req, reply) => {
    if (req.params.uid === req.userId) {
      return reply.status(400).send({ error: 'cannot_remove_self' });
    }

    // The owner cannot be removed here: this route has no transfer step, and
    // removing the (sole) owner would leave the org ownerless. Ownership moves
    // through PATCH, which promotes the replacement first (S4).
    const target = await OrgMember.findOne({ orgId: req.orgId, accountId: req.params.uid }).lean();
    if (target?.role === 'owner') {
      return reply.status(400).send({
        error: 'owner_cannot_be_removed',
        message: 'Transfer organization ownership to another member before removing the owner.',
      });
    }

    await revokeOrgAccess(req.orgId, req.params.uid);

    // Organization removal is a real revocation: the account no longer belongs,
    // so log it out everywhere. Sessions are account-scoped and cannot be
    // filtered per-org, so this revokes all of them.
    try {
      await Session.updateMany({ accountId: req.params.uid }, { revoked: true });
    } catch (err) {
      app.log.warn({ err: err?.message, targetUserId: req.params.uid, orgId: req.orgId }, 'Failed to revoke sessions on org member removal');
    }

    return reply.send({ removed: true });
  });

  app.post('/:id/leave', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    if (req.orgRole === 'owner') {
      return reply.status(400).send({ error: 'owner_cannot_leave' });
    }

    // Leaving is the member's own off-boarding path, so it must drop the same
    // org-scoped workspace grants as an admin removal (S1) — otherwise a member
    // facing removal could `/leave` first and keep workspace access.
    await revokeOrgAccess(req.orgId, req.userId);
    return reply.send({ left: true });
  });

  app.post('/:id/invite', { preHandler: [app.authenticate, requireOrgAdmin] }, async (req, reply) => {
    const { role = 'member', requireApproval = false, maxUses = 0, expiresIn } = req.body ?? {};
    if (!['member', 'admin'].includes(role)) return reply.status(400).send({ error: 'invalid_role' });
    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    let expiresAt = null;
    if (expiresIn) { const ms = parseInt(expiresIn, 10); if (Number.isFinite(ms) && ms > 0) expiresAt = new Date(Date.now() + ms).toISOString(); }
    const invite = await OrgInvite.create({
      orgId: req.orgId, createdBy: req.userId, tokenHash, role,
      requireApproval: requireApproval ? 1 : 0, maxUses, usedCount: 0, expiresAt,
    });
    return reply.status(201).send({ id: invite.id, token: rawToken, role, requireApproval, maxUses, expiresAt });
  });

  app.get('/:id/invite', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    const invites = await OrgInvite.find({ orgId: req.orgId, revoked: 0 }).sort({ createdAt: -1 }).lean();
    return reply.send({ invites });
  });

  app.delete('/:id/invite/:token', { preHandler: [app.authenticate, requireOrgAdmin] }, async (req, reply) => {
    const tokenHash = crypto.createHash('sha256').update(req.params.token).digest('hex');
    await OrgInvite.updateOne({ orgId: req.orgId, tokenHash }, { $set: { revoked: 1 } });
    return reply.send({ revoked: true });
  });

  app.post('/join/:token', { preHandler: [app.authenticate] }, async (req, reply) => {
    const tokenHash = crypto.createHash('sha256').update(req.params.token).digest('hex');
    const invite = await OrgInvite.findOne({ tokenHash, revoked: 0 }).lean();
    if (!invite) return reply.status(404).send({ error: 'invite_not_found' });
    if (invite.expiresAt && new Date(invite.expiresAt) < new Date()) return reply.status(410).send({ error: 'invite_expired' });
    if (invite.maxUses > 0 && invite.usedCount >= invite.maxUses) return reply.status(410).send({ error: 'invite_max_uses' });
    const existing = await OrgMember.findOne({ orgId: invite.orgId, accountId: req.userId }).lean();
    if (existing) return reply.status(409).send({ error: 'already_member' });
    const { Account } = require('../models');
    const joiner = await Account.findById(req.userId, { kemPublicKey: 1 }).lean();
    if (!joiner || !joiner.kemPublicKey) {
      return reply.status(403).send({ error: 'keypair_required', message: 'Set up end-to-end encryption before joining.' });
    }
    if (!await requirePaidOrgParticipant(reply, req.userId)) return;
    if (await seatCapReached(reply, invite.orgId)) return;
    if (invite.requireApproval) {
      // Approval is tracked per requesting account, so one admin approval never
      // turns the link into an unlimited self-join. A request survives until
      // this specific account is approved.
      const now = new Date().toISOString();
      await query(
        `INSERT INTO org_join_requests (id, org_id, invite_id, account_id, status, created_at)
         VALUES ($1,$2,$3,$4,'pending',$5) ON CONFLICT (invite_id, account_id) DO NOTHING`,
        [crypto.randomUUID(), invite.orgId, invite.id, req.userId, now]
      );
      const { rows } = await query(
        'SELECT status FROM org_join_requests WHERE invite_id = $1 AND account_id = $2',
        [invite.id, req.userId]
      );
      if (rows[0]?.status !== 'approved') {
        return reply.status(202).send({ pending: true, message: 'Join request requires approval.' });
      }
    }
    const upd = await OrgInvite.updateOne({ tokenHash, revoked: 0, $or: [{ maxUses: 0 }, { usedCount: { $lt: invite.maxUses } }] }, { $inc: { usedCount: 1 } });
    if (upd.modifiedCount === 0 && invite.maxUses > 0) return reply.status(410).send({ error: 'invite_max_uses' });
    try {
      await OrgMember.create({ orgId: invite.orgId, accountId: req.userId, role: invite.role, createdAt: new Date() });
    } catch (e) {
      if (String(e.message).toLowerCase().includes('unique') || String(e.message).includes('duplicate')) return reply.status(409).send({ error: 'already_member' });
      throw e;
    }
    // Consume the per-user approval so a later re-join (after leaving) needs a
    // fresh approval rather than reusing the old one.
    if (invite.requireApproval) {
      await query('DELETE FROM org_join_requests WHERE invite_id = $1 AND account_id = $2', [invite.id, req.userId]);
    }
    return reply.status(201).send({ orgId: invite.orgId, role: invite.role });
  });

  app.post('/:id/invite/:token/approve', { preHandler: [app.authenticate, requireOrgAdmin] }, async (req, reply) => {
    const tokenHash = crypto.createHash('sha256').update(req.params.token).digest('hex');
    const invite = await OrgInvite.findOne({ orgId: req.orgId, tokenHash, revoked: 0 }).lean();
    if (!invite) return reply.status(404).send({ error: 'invite_not_found' });
    // Approve the currently-pending request(s) for this invite. A requester who
    // arrives after this approval is not covered and stays pending.
    await query(
      `UPDATE org_join_requests SET status = 'approved', approved_by = $1, approved_at = $2
       WHERE invite_id = $3 AND status = 'pending'`,
      [req.userId, new Date().toISOString(), invite.id]
    );
    return reply.send({ approved: true });
  });

  app.get('/:id/subscription', { preHandler: [app.authenticate, requireOrgMember] }, async (req, reply) => {
    const sub = await OrgSubscription.findOne({ orgId: req.orgId }).lean();
    if (!sub) return reply.status(404).send({ error: 'not_found' });
    return reply.send({
      plan: sub.plan,
      status: sub.status,
      seats: sub.seats,
      storageQuotaBytes: sub.storageQuotaBytes,
      storageUsedBytes: sub.storageUsedBytes,
    });
  });

  app.patch('/:id/subscription', { preHandler: [app.authenticate, requireOrgOwner] }, async (req, reply) => {
    const { plan, seats } = req.body || {};
    const update = {};

    // SC-3-01: seats drive the team quota (100GB + 25GB × seats), so they must
    // only ever be written by billing. A client-supplied seats value is
    // rejected outright rather than clamped: silently accepting a smaller
    // number would still let an owner probe for the paid allowance.
    if (seats !== undefined) {
      return reply.status(400).send({
        error: 'seats_not_client_settable',
        message: 'Seats are managed by billing and cannot be changed here.',
      });
    }

    if (plan !== undefined) {
      if (!VALID_PLANS.has(plan)) {
        return reply.status(400).send({ error: 'validation_error', message: 'Invalid plan.' });
      }
      // Paid plans (starter/pro/team/enterprise) are sourced from the Stripe /
      // Apple / Google billing webhook (upsertSubscription), never set directly
      // by a workspace owner — otherwise an owner could self-grant enterprise
      // and bypass every billing gate. Only a downgrade to 'free' is allowed here.
      if (plan !== 'free') {
        return reply.status(402).send({
          error: 'plan_change_requires_payment',
          message: 'Plan upgrades must be completed through billing.',
        });
      }
      update.plan = plan;
    }

    await OrgSubscription.updateOne({ orgId: req.orgId }, { $set: update });
    return reply.send({ updated: true });
  });

  // SC-3-01: seat licensing is not sold through self-serve checkout yet, so
  // orgs created so far sit on the default seats=1 while carrying real member
  // counts. The cap only arms once billing has provisioned seats > 1; until a
  // per-seat checkout exists it stays inert so those orgs keep working.
  async function seatCapReached(reply, orgId) {
    const sub = await OrgSubscription.findOne({ orgId }).lean();
    if (!sub || !Number.isInteger(sub.seats) || sub.seats <= 1) return false;
    const memberCount = await OrgMember.countDocuments({ orgId });
    if (memberCount >= sub.seats) {
      reply.status(403).send({
        error: 'seat_limit_reached',
        message: 'All seats included with this organization plan are in use.',
      });
      return true;
    }
    return false;
  }
}

module.exports = organizationRoutes;

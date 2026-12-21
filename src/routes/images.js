'use strict';

const { Workspace, WorkspaceMember, OrgMember } = require('../models');
const { query } = require('../db/postgres');
const { requireOrgMember, requireOrgPermission } = require('../middleware/org');
const { toIso } = require('../lib/values');

const MAX_IMAGE_BYTES = parseInt(process.env.IMAGE_MAX_BYTES ?? String(512 * 1024), 10);
const IMAGE_BODY_LIMIT = parseInt(process.env.IMAGE_BODY_LIMIT_BYTES ?? String(600 * 1024), 10);

const imageRouteOptions = {
  bodyLimit: IMAGE_BODY_LIMIT,
  config: {
    security: { public: false },
    rateLimit: {
      max: parseInt(process.env.IMAGE_RATE_LIMIT_PER_MINUTE ?? '60', 10),
      timeWindow: '1 minute',
    },
  },
};

function normalizedContentType(req) {
  return String(req.headers['content-type'] ?? '').split(';', 1)[0].trim().toLowerCase();
}

function validateJpeg(req, reply) {
  if (normalizedContentType(req) !== 'image/jpeg') {
    reply.status(415).send({ error: 'unsupported_media_type', message: 'Content-Type must be image/jpeg.' });
    return null;
  }
  const buffer = req.body;
  if (!Buffer.isBuffer(buffer) || buffer.length < 3
      || buffer[0] !== 0xff || buffer[1] !== 0xd8 || buffer[2] !== 0xff) {
    reply.status(400).send({ error: 'invalid_image', message: 'Body must be a JPEG image (magic bytes FF D8 FF).' });
    return null;
  }
  if (buffer.length > MAX_IMAGE_BYTES) {
    reply.status(413).send({ error: 'payload_too_large', message: `Image must be at most ${Math.round(MAX_IMAGE_BYTES / 1024)} KiB.` });
    return null;
  }
  return buffer;
}

async function sendStoredImage(reply, row) {
  if (!row || !row.image_jpeg || row.image_jpeg.length === 0) {
    return reply.status(404).send({ error: 'not_found', message: 'Image not found.' });
  }
  return reply
    .header('Content-Type', 'image/jpeg')
    .header('X-Content-Type-Options', 'nosniff')
    .header('Cache-Control', 'private, no-store')
    .send(row.image_jpeg);
}

async function loadWorkspaceAccess(req, workspaceId) {
  const workspace = await Workspace.findById(workspaceId, { id: 1, orgId: 1, ownerId: 1 }).lean();
  if (!workspace) return null;
  const member = await WorkspaceMember.findOne({ workspaceId, accountId: req.userId }).lean();
  const orgMember = workspace.orgId
    ? await OrgMember.findOne({ orgId: workspace.orgId, accountId: req.userId }).lean()
    : null;
  return { workspace, member, orgMember };
}

async function imageRoutes(app) {
  await app.register(require('../middleware/auth'));

  const protect = { preHandler: [app.authenticate] };

  // ---- Account (profile) image ----
  app.put('/account/image', {
    ...imageRouteOptions,
    ...protect,
  }, async (req, reply) => {
    const jpeg = validateJpeg(req, reply);
    if (!jpeg) return;
    const result = await query(
      'UPDATE accounts SET image_jpeg = $1, image_updated_at = NOW() WHERE id = $2 RETURNING image_updated_at',
      [jpeg, req.userId]
    );
    if (result.rowCount === 0) return reply.status(404).send({ error: 'not_found', message: 'Account not found.' });
    return reply.send({ hasImage: true, updatedAt: toIso(result.rows[0].image_updated_at) });
  });

  app.delete('/account/image', {
    ...protect,
  }, async (req, reply) => {
    const result = await query(
      'UPDATE accounts SET image_jpeg = NULL, image_updated_at = NOW() WHERE id = $1 RETURNING image_updated_at',
      [req.userId]
    );
    if (result.rowCount === 0) return reply.status(404).send({ error: 'not_found', message: 'Account not found.' });
    return reply.send({ hasImage: false, updatedAt: toIso(result.rows[0].image_updated_at) });
  });

  // Profile avatars are visible only to the account itself and to accounts
  // that share an organization or a workspace with it, so collaborators can
  // render each other's avatars without making every account id fetchable.
  // Only the JPEG column is selected; keys, email, and other account fields
  // never leave this route. Unauthenticated callers still get 401, and a
  // non-shared target is indistinguishable from a missing image (404).
  app.get('/accounts/:id/image', {
    ...protect,
  }, async (req, reply) => {
    const result = await query(
      `SELECT a.image_jpeg
         FROM accounts a
        WHERE a.id = $1
          AND (
            a.id = $2
            OR EXISTS (
              SELECT 1 FROM org_members mine
                JOIN org_members theirs ON theirs.org_id = mine.org_id
               WHERE mine.account_id = $2 AND theirs.account_id = $1
            )
            OR EXISTS (
              SELECT 1 FROM workspace_members mine
                JOIN workspace_members theirs ON theirs.workspace_id = mine.workspace_id
               WHERE mine.account_id = $2 AND theirs.account_id = $1
            )
          )`,
      [req.params.id, req.userId]
    );
    return sendStoredImage(reply, result.rows[0]);
  });

  // ---- Workspace image ----
  app.put('/workspaces/:id/image', {
    ...imageRouteOptions,
    ...protect,
  }, async (req, reply) => {
    const access = await loadWorkspaceAccess(req, req.params.id);
    if (!access) return reply.status(404).send({ error: 'not_found', message: 'Workspace not found.' });
    const isWorkspaceAdmin = access.member && ['owner', 'admin'].includes(access.member.role);
    const isOrgAdmin = access.orgMember && ['owner', 'admin'].includes(access.orgMember.role);
    if (!isWorkspaceAdmin && !isOrgAdmin) {
      return reply.status(403).send({ error: 'forbidden', message: 'Workspace owner or admin access required.' });
    }
    const jpeg = validateJpeg(req, reply);
    if (!jpeg) return;
    const result = await query(
      'UPDATE workspaces SET image_jpeg = $1, image_updated_at = NOW() WHERE id = $2 RETURNING image_updated_at',
      [jpeg, access.workspace.id]
    );
    return reply.send({ hasImage: true, updatedAt: toIso(result.rows[0].image_updated_at) });
  });

  app.delete('/workspaces/:id/image', {
    ...protect,
  }, async (req, reply) => {
    const access = await loadWorkspaceAccess(req, req.params.id);
    if (!access) return reply.status(404).send({ error: 'not_found', message: 'Workspace not found.' });
    const isWorkspaceAdmin = access.member && ['owner', 'admin'].includes(access.member.role);
    const isOrgAdmin = access.orgMember && ['owner', 'admin'].includes(access.orgMember.role);
    if (!isWorkspaceAdmin && !isOrgAdmin) {
      return reply.status(403).send({ error: 'forbidden', message: 'Workspace owner or admin access required.' });
    }
    const result = await query(
      'UPDATE workspaces SET image_jpeg = NULL, image_updated_at = NOW() WHERE id = $1 RETURNING image_updated_at',
      [access.workspace.id]
    );
    return reply.send({ hasImage: false, updatedAt: toIso(result.rows[0].image_updated_at) });
  });

  app.get('/workspaces/:id/image', {
    ...protect,
  }, async (req, reply) => {
    const access = await loadWorkspaceAccess(req, req.params.id);
    if (!access) return reply.status(404).send({ error: 'not_found', message: 'Workspace not found.' });
    if (!access.member && !access.orgMember && access.workspace.ownerId !== req.userId) {
      return reply.status(403).send({ error: 'forbidden', message: 'Workspace or organization membership required.' });
    }
    const result = await query('SELECT image_jpeg FROM workspaces WHERE id = $1', [access.workspace.id]);
    return sendStoredImage(reply, result.rows[0]);
  });

  // ---- Organization image ----
  app.put('/organizations/:id/image', {
    ...imageRouteOptions,
    preHandler: [app.authenticate, requireOrgPermission('settings.manage')],
  }, async (req, reply) => {
    const jpeg = validateJpeg(req, reply);
    if (!jpeg) return;
    const result = await query(
      'UPDATE organizations SET image_jpeg = $1, image_updated_at = NOW() WHERE id = $2 RETURNING image_updated_at',
      [jpeg, req.orgId]
    );
    if (result.rowCount === 0) return reply.status(404).send({ error: 'not_found', message: 'Organization not found.' });
    return reply.send({ hasImage: true, updatedAt: toIso(result.rows[0].image_updated_at) });
  });

  app.delete('/organizations/:id/image', {
    preHandler: [app.authenticate, requireOrgPermission('settings.manage')],
  }, async (req, reply) => {
    const result = await query(
      'UPDATE organizations SET image_jpeg = NULL, image_updated_at = NOW() WHERE id = $1 RETURNING image_updated_at',
      [req.orgId]
    );
    if (result.rowCount === 0) return reply.status(404).send({ error: 'not_found', message: 'Organization not found.' });
    return reply.send({ hasImage: false, updatedAt: toIso(result.rows[0].image_updated_at) });
  });

  app.get('/organizations/:id/image', {
    preHandler: [app.authenticate, requireOrgMember],
  }, async (req, reply) => {
    const result = await query('SELECT image_jpeg FROM organizations WHERE id = $1', [req.orgId]);
    return sendStoredImage(reply, result.rows[0]);
  });
}

module.exports = imageRoutes;

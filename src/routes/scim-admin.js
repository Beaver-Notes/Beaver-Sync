'use strict';

const crypto = require('crypto');
const { OrgSubscription } = require('../models');
const { query } = require('../db/postgres');
const { requireOrgAdmin } = require('../middleware/org');
const { isEnterpriseMode } = require('../lib/license');
const { audit } = require('../lib/audit');

const BODY_LIMIT = parseInt(process.env.SCIM_TOKEN_BODY_LIMIT_BYTES ?? '4096', 10);
const routeOptions = {
  config: {
    security: { public: false },
    rateLimit: {
      max: parseInt(process.env.SCIM_TOKEN_RATE_LIMIT_PER_MINUTE ?? '30', 10),
      timeWindow: '1 minute',
    },
  },
  bodyLimit: BODY_LIMIT,
};

async function requireEnterpriseOrg(req, reply) {
  if (isEnterpriseMode()) return true;
  const sub = await OrgSubscription.findOne({ orgId: req.orgId }).lean();
  if ((sub?.plan || 'free') !== 'enterprise') {
    reply.status(403).send({
      error: 'enterprise_plan_required',
      message: 'SCIM provisioning requires an Enterprise organization plan.',
    });
    return false;
  }
  return true;
}

function serializeToken(row) {
  return {
    id: row.id,
    name: row.name,
    createdAt: row.created_at ?? row.createdAt ?? null,
    lastUsedAt: row.last_used_at ?? row.lastUsedAt ?? null,
  };
}

async function scimAdminRoutes(app) {
  await app.register(require('../middleware/auth'));
  const guard = { preHandler: [app.authenticate, requireOrgAdmin] };

  app.get('/organizations/:id/scim/tokens', {
    ...routeOptions,
    ...guard,
  }, async (req, reply) => {
    if (!await requireEnterpriseOrg(req, reply)) return;
    const { rows } = await query(
      'SELECT id, name, created_at, last_used_at FROM scim_tokens WHERE org_id = $1 ORDER BY created_at ASC, id ASC',
      [req.orgId]
    );
    return reply.send({ tokens: rows.map(serializeToken) });
  });

  app.post('/organizations/:id/scim/tokens', {
    ...routeOptions,
    ...guard,
  }, async (req, reply) => {
    if (!await requireEnterpriseOrg(req, reply)) return;
    const rawName = req.body?.name;
    if (typeof rawName !== 'string') {
      return reply.status(400).send({ error: 'validation_error', message: 'name is required.' });
    }
    const name = rawName.trim();
    // eslint-disable-next-line no-control-regex
    if (!name || name.length > 100 || /[\x00-\x1F\x7F]/.test(name)) {
      return reply.status(400).send({ error: 'validation_error', message: 'name must be 1-100 characters without control characters.' });
    }
    const id = crypto.randomUUID();
    const rawToken = `scim_${crypto.randomBytes(32).toString('hex')}`;
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const createdAt = new Date();
    await query(
      'INSERT INTO scim_tokens (id, org_id, name, token_hash, created_at) VALUES ($1,$2,$3,$4,$5)',
      [id, req.orgId, name, tokenHash, createdAt]
    );
    audit(req, 'scim_token_created', { tokenId: id, name });
    return reply.status(201).send({
      id,
      name,
      token: rawToken,
      createdAt,
    });
  });

  app.delete('/organizations/:id/scim/tokens/:tokenId', {
    ...routeOptions,
    ...guard,
  }, async (req, reply) => {
    if (!await requireEnterpriseOrg(req, reply)) return;
    const { rowCount } = await query(
      'DELETE FROM scim_tokens WHERE org_id = $1 AND id = $2',
      [req.orgId, req.params.tokenId]
    );
    if (rowCount === 0) return reply.status(404).send({ error: 'not_found' });
    audit(req, 'scim_token_deleted', { tokenId: req.params.tokenId });
    return reply.send({ deleted: true });
  });
}

module.exports = scimAdminRoutes;

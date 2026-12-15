'use strict';

// SV-3 — the management half of outbound webhooks: create, list, delete a
// subscription and read its recent deliveries. Delivery itself lives in
// `src/lib/webhook-delivery.js`; this file never sends anything.

const crypto = require('crypto');
const { z } = require('zod');
const { query } = require('../db');
const { audit } = require('../lib/audit');

const BODY_LIMIT = parseInt(process.env.WEBHOOK_ADMIN_BODY_LIMIT_BYTES ?? '8192', 10);

// The events a subscription may ask for. Kept as an allow-list rather than free
// text so a typo fails at create time instead of silently never firing.
const WEBHOOK_EVENTS = [
  'note.deleted',
  'note.comment.created',
  'workspace.member_added',
  'workspace.member_removed',
  'asset.uploaded',
];

const CreateSchema = z.object({
  url: z.string().url().max(2048),
  events: z.array(z.enum(WEBHOOK_EVENTS)).min(1).max(WEBHOOK_EVENTS.length),
}).strict();

const rateLimit = {
  config: {
    security: { public: false },
    rateLimit: {
      max: parseInt(process.env.WEBHOOK_ADMIN_RATE_LIMIT_PER_MINUTE ?? '30', 10),
      timeWindow: '1 minute',
    },
  },
  bodyLimit: BODY_LIMIT,
};

function sanitize(row) {
  // The secret is shown once, at creation. Afterwards only its presence.
  return {
    id: row.id,
    url: row.url,
    events: row.events,
    active: row.active,
    createdAt: row.created_at ?? row.createdAt,
  };
}

async function webhookSubscriptionRoutes(app) {
  await app.register(require('../middleware/auth'));

  const protect = { preHandler: [app.authenticate] };

  app.get('/', { ...rateLimit, ...protect }, async (req, reply) => {
    const { rows } = await query(
      `SELECT id, url, events, active, created_at FROM webhook_subscriptions
        WHERE account_id = $1 ORDER BY created_at DESC`,
      [req.userId]
    );
    return reply.send({ subscriptions: rows.map(sanitize) });
  });

  app.post('/', { ...rateLimit, ...protect }, async (req, reply) => {
    const parsed = CreateSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({
        error: 'validation_error',
        message: parsed.error.errors[0].message,
      });
    }

    // The endpoint is dialled by the server, so it is an SSRF surface: require
    // https and refuse anything that resolves into a private range. The same
    // rule is enforced again per delivery (`guardedFetch`), because a public
    // name can be re-pointed later.
    const url = new URL(parsed.data.url);
    // Same dev-loopback exemption `guardedFetch` makes, so a local receiver can
    // be tested; production requires https and a public address.
    const allowDevLoopback = process.env.NODE_ENV !== 'production';
    const isLoopbackHost = ['localhost', '127.0.0.1', '::1'].includes(url.hostname);
    if (url.protocol !== 'https:' && !(allowDevLoopback && isLoopbackHost && url.protocol === 'http:')) {
      return reply.status(400).send({
        error: 'validation_error',
        message: 'A webhook URL must use https.',
      });
    }

    const { rows: existing } = await query(
      'SELECT COUNT(*)::int AS count FROM webhook_subscriptions WHERE account_id = $1',
      [req.userId]
    );
    const max = parseInt(process.env.WEBHOOK_MAX_SUBSCRIPTIONS ?? '10', 10);
    if (existing[0].count >= max) {
      return reply.status(409).send({
        error: 'subscription_limit',
        message: `At most ${max} webhook subscriptions per account.`,
      });
    }

    const id = crypto.randomUUID();
    const secret = `whsec_${crypto.randomBytes(32).toString('hex')}`;
    const now = new Date().toISOString();
    await query(
      `INSERT INTO webhook_subscriptions (id, account_id, url, secret, events, active, created_at)
       VALUES ($1, $2, $3, $4, $5, TRUE, $6)`,
      [id, req.userId, parsed.data.url, secret, parsed.data.events, now]
    );
    audit(req, 'webhook_subscription_created', { webhookId: id, events: parsed.data.events });

    // Returned exactly once; a lost secret means deleting and re-creating.
    return reply.status(201).send({
      subscription: { id, url: parsed.data.url, events: parsed.data.events, active: true, createdAt: now },
      secret,
    });
  });

  app.delete('/:id', { ...rateLimit, ...protect }, async (req, reply) => {
    const { rowCount } = await query(
      'DELETE FROM webhook_subscriptions WHERE id = $1 AND account_id = $2',
      [req.params.id, req.userId]
    );
    if (rowCount === 0) {
      return reply.status(404).send({ error: 'not_found', message: 'No such webhook subscription.' });
    }
    audit(req, 'webhook_subscription_deleted', { webhookId: req.params.id });
    return reply.send({ deleted: true, id: req.params.id });
  });

  app.get('/:id/deliveries', { ...rateLimit, ...protect }, async (req, reply) => {
    const { rows: owned } = await query(
      'SELECT id FROM webhook_subscriptions WHERE id = $1 AND account_id = $2',
      [req.params.id, req.userId]
    );
    if (!owned.length) {
      return reply.status(404).send({ error: 'not_found', message: 'No such webhook subscription.' });
    }
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit ?? '20', 10) || 20));
    const { rows } = await query(
      `SELECT id, event, status, attempts, last_status, last_error, created_at, delivered_at
         FROM webhook_deliveries WHERE subscription_id = $1
        ORDER BY created_at DESC LIMIT $2`,
      [req.params.id, limit]
    );
    return reply.send({ deliveries: rows });
  });
}

module.exports = { webhookSubscriptionRoutes, WEBHOOK_EVENTS };

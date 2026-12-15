'use strict';

// SV-3 — outbound webhooks.
//
// A subscriber names the events it wants and gets a secret it alone shares with
// us; every delivery carries `x-beaver-signature: sha256=<HMAC(secret,
// "<timestamp>.<body>")>` so the receiver can prove the call came from here and
// is not a replay. Deliveries are rows, not in-memory promises: a 5xx (or an
// unreachable endpoint) is retried on a schedule that survives a restart, while
// a 4xx is not retried — the receiver rejected the payload itself, and sending
// it again cannot change that.

const crypto = require('crypto');
const { query } = require('../db');
const { guardedFetch } = require('./ssrf');

// 0, 30 s, 2 min, 10 min, 1 h. An endpoint that is down for a minute still
// gets its event; one that is gone does not hold a row pending forever.
const DEFAULT_RETRY_DELAYS_MS = [0, 30_000, 120_000, 600_000, 3_600_000];

// A claimed delivery is invisible to other sweeps for this long. It only has to
// outlive one attempt (`WEBHOOK_TIMEOUT_MS`), not the retry chain.
const CLAIM_LEASE_MS = 60_000;

function retryDelays() {
  const raw = process.env.WEBHOOK_RETRY_DELAYS_MS;
  if (!raw) return DEFAULT_RETRY_DELAYS_MS;
  const parsed = raw.split(',').map((part) => Number(part.trim()));
  if (!parsed.length || parsed.some((ms) => !Number.isInteger(ms) || ms < 0)) {
    return DEFAULT_RETRY_DELAYS_MS;
  }
  return parsed;
}

function maxAttempts() {
  return Math.max(1, parseInt(process.env.WEBHOOK_MAX_ATTEMPTS ?? '5', 10));
}

function timeoutMs() {
  return Math.max(1000, parseInt(process.env.WEBHOOK_TIMEOUT_MS ?? '10000', 10));
}

function sign(secret, timestamp, body) {
  return `sha256=${crypto.createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`;
}

// A 408/429 and a 5xx are the receiver saying "not now"; anything else in 4xx
// is the receiver saying "not this", which a retry cannot fix.
function isRetryableStatus(status) {
  return status === 0 || status === 408 || status === 429 || status >= 500;
}

async function enqueue(event, data = {}) {
  const accountId = data.accountId;
  if (!accountId) return [];
  const { rows } = await query(
    `SELECT id, url, secret FROM webhook_subscriptions
      WHERE account_id = $1 AND active AND ($2 = ANY(events) OR '*' = ANY(events))`,
    [accountId, event]
  );
  if (!rows.length) return [];

  const createdAt = new Date().toISOString();
  const ids = [];
  for (const subscription of rows) {
    const id = crypto.randomUUID();
    const payload = JSON.stringify({
      id,
      event,
      createdAt,
      data: { ...data, accountId: undefined },
    });
    await query(
      `INSERT INTO webhook_deliveries (id, subscription_id, event, payload, status, attempts, next_attempt_at, created_at)
       VALUES ($1, $2, $3, $4, 'pending', 0, $5, $5)`,
      [id, subscription.id, event, payload, createdAt]
    );
    ids.push(id);
  }

  // First attempt off the request's critical path: the caller's request is
  // already answered from its point of view, and a slow endpoint must not slow
  // it down.
  setImmediate(() => { deliverDue().catch(() => {}); });
  return ids;
}

async function attempt(delivery) {
  const body = delivery.payload;
  const timestamp = String(Date.now());
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs());
  try {
    const res = await guardedFetch(delivery.url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': 'Beaver-Sync-Webhook/1',
        'x-beaver-event': delivery.event,
        'x-beaver-delivery': delivery.id,
        'x-beaver-timestamp': timestamp,
        'x-beaver-signature': sign(delivery.secret, timestamp, body),
      },
      body,
      signal: controller.signal,
    });
    return { status: res.status, ok: res.status >= 200 && res.status < 300 };
  } catch (err) {
    return { status: 0, ok: false, error: err?.message ?? String(err) };
  } finally {
    clearTimeout(timer);
  }
}

async function settle(delivery, attempts, result, delays) {
  const now = new Date();
  if (result.ok) {
    await query(
      `UPDATE webhook_deliveries SET status = 'delivered', delivered_at = $2, last_status = $3, last_error = NULL WHERE id = $1`,
      [delivery.id, now.toISOString(), result.status]
    );
    return 'delivered';
  }

  const error = String(result.error ?? `HTTP ${result.status}`).slice(0, 500);
  const retryable = isRetryableStatus(result.status);
  // `delays.length` is the real ceiling: a schedule of five entries means four
  // retries after the first attempt, whatever `WEBHOOK_MAX_ATTEMPTS` says.
  const exhausted = !retryable || attempts >= Math.min(maxAttempts(), delays.length);
  if (exhausted) {
    await query(
      `UPDATE webhook_deliveries SET status = 'failed', last_status = $2, last_error = $3 WHERE id = $1`,
      [delivery.id, result.status || null, error]
    );
    return 'failed';
  }

  const delay = delays[Math.min(attempts, delays.length - 1)];
  await query(
    `UPDATE webhook_deliveries
        SET next_attempt_at = $2, last_status = $3, last_error = $4
      WHERE id = $1`,
    [delivery.id, new Date(now.getTime() + delay).toISOString(), result.status || null, error]
  );
  return 'retry';
}

async function deliverDue(limit = 20) {
  const now = new Date().toISOString();
  const { rows } = await query(
    `SELECT d.id, d.event, d.payload, d.attempts, s.url, s.secret
       FROM webhook_deliveries d
       JOIN webhook_subscriptions s ON s.id = d.subscription_id
      WHERE d.status = 'pending' AND d.next_attempt_at <= $1 AND s.active
      ORDER BY d.next_attempt_at ASC
      LIMIT $2`,
    [now, limit]
  );
  if (!rows.length) return { attempted: 0, delivered: 0, failed: 0, retried: 0 };

  const delays = retryDelays();
  const counts = { attempted: 0, delivered: 0, failed: 0, retried: 0 };
  for (const delivery of rows) {
    // Claim, so two API instances sweeping at once cannot deliver an event twice.
    const claim = await query(
      `UPDATE webhook_deliveries SET attempts = attempts + 1, next_attempt_at = $2
        WHERE id = $1 AND status = 'pending' AND next_attempt_at <= $3
        RETURNING attempts`,
      [delivery.id, new Date(Date.now() + CLAIM_LEASE_MS).toISOString(), now]
    );
    if (claim.rowCount === 0) continue;

    const attempts = claim.rows[0].attempts;
    const result = await attempt(delivery);
    const outcome = await settle(delivery, attempts, result, delays);
    counts.attempted += 1;
    counts[outcome === 'delivered' ? 'delivered' : outcome === 'failed' ? 'failed' : 'retried'] += 1;
  }
  return counts;
}

module.exports = {
  enqueue,
  deliverDue,
  sign,
  isRetryableStatus,
  retryDelays,
};

'use strict';

// SV-3 — outbound webhooks: subscribe, deliver once, retry on 5xx, sign.
//
// The receiver here is a real HTTP server on loopback, so the cases exercise the
// signed request the way a subscriber sees it: a 500 must come back as a retry, a
// 404 must not, and the signature must verify over the exact bytes received.

process.env.NODE_ENV = 'test';
// These fixtures sign in with password credentials, which are opt-in (S-15).
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long-hooks';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-chars-long-hooks';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-chars-long-hooks';
// Retries run with no backoff so the sweep is deterministic, and the API's own
// interval stays out of the way.
process.env.WEBHOOK_RETRY_DELAYS_MS = '0,0,0';
process.env.WEBHOOK_DELIVERY_INTERVAL_MS = '0';

const crypto = require('crypto');
const http = require('node:http');
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');

const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { query } = require('../src/db');
const { enqueue, deliverDue, sign, isRetryableStatus } = require('../src/lib/webhook-delivery');

let server;
let baseUrl;
let received = [];
let nextStatuses = [];

function receiver(req, res) {
  let body = '';
  req.on('data', (chunk) => { body += chunk; });
  req.on('end', () => {
    received.push({
      headers: req.headers,
      body,
      signature: req.headers['x-beaver-signature'],
      timestamp: req.headers['x-beaver-timestamp'],
      event: req.headers['x-beaver-event'],
    });
    const status = nextStatuses.length > 0 ? nextStatuses.shift() : 200;
    res.statusCode = status;
    res.end('{}');
  });
}

async function createSubscription(accountId, url, events = ['note.deleted']) {
  const id = crypto.randomUUID();
  await query(
    `INSERT INTO webhook_subscriptions (id, account_id, url, secret, events, active, created_at)
     VALUES ($1, $2, $3, $4, $5, TRUE, $6)`,
    [id, accountId, url, 'whsec_test_secret', events, new Date().toISOString()]
  );
  return id;
}

async function settle(subscriptionId) {
  for (let i = 0; i < 20; i += 1) {
    await deliverDue();
    const { rows } = await query(
      'SELECT status FROM webhook_deliveries WHERE subscription_id = $1',
      [subscriptionId]
    );
    if (rows.length > 0 && rows.every((row) => row.status !== 'pending')) return rows;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error('deliveries never settled');
}

before(async () => {
  await setupTestDb();
  await cleanTestDb();
  server = http.createServer(receiver);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}/hook`;
});

after(async () => {
  await cleanTestDb();
  await new Promise((resolve) => server.close(resolve));
});

test('a 5xx is retried, the retry is delivered, and the signature verifies', async () => {
  received = [];
  nextStatuses = [500, 200];
  const accountId = `hooks-${crypto.randomBytes(4).toString('hex')}`;
  await query(
    'INSERT INTO accounts (id, email_hmac, created_at) VALUES ($1, $2, $3)',
    [accountId, `hooks-${accountId}`, new Date().toISOString()]
  );
  const subscriptionId = await createSubscription(accountId, baseUrl);

  const ids = await enqueue('note.deleted', { accountId, workspaceId: 'ws-1', noteId: 'note-1' });
  assert.equal(ids.length, 1, 'one matching subscription gets one delivery');

  const rows = await settle(subscriptionId);
  assert.equal(rows.length, 1, 'a retry is the same delivery row, not a second one');
  assert.equal(rows[0].status, 'delivered');

  const { rows: detail } = await query(
    'SELECT attempts, last_status FROM webhook_deliveries WHERE subscription_id = $1',
    [subscriptionId]
  );
  assert.equal(detail[0].attempts, 2, 'a 500 then a 200 is exactly two attempts');
  assert.equal(detail[0].last_status, 200);
  assert.equal(received.length, 2, 'the receiver saw the failed attempt and the retry');

  const second = received[1];
  assert.equal(second.event, 'note.deleted');
  const expected = sign('whsec_test_secret', second.timestamp, second.body);
  assert.equal(second.signature, expected, 'the retry carries a valid signature over its own bytes');
  assert.equal(JSON.parse(second.body).event, 'note.deleted');
  assert.equal(JSON.parse(second.body).data.noteId, 'note-1');
  assert.equal(JSON.parse(second.body).data.accountId, undefined,
    'the payload does not echo the account it belongs to');

  // A second sweep must not deliver the same row again.
  await deliverDue();
  assert.equal(received.length, 2, 'a delivered row is never sent again');
});

test('a 4xx is not retried', async () => {
  received = [];
  nextStatuses = [404];
  const accountId = `hooks-${crypto.randomBytes(4).toString('hex')}`;
  await query(
    'INSERT INTO accounts (id, email_hmac, created_at) VALUES ($1, $2, $3)',
    [accountId, `hooks-${accountId}`, new Date().toISOString()]
  );
  const subscriptionId = await createSubscription(accountId, baseUrl, ['asset.uploaded']);

  await enqueue('asset.uploaded', { accountId, workspaceId: null, assetKey: 'assets/x', sizeBytes: 16 });
  const rows = await settle(subscriptionId);
  assert.equal(rows[0].status, 'failed');
  assert.equal(received.length, 1, 'a receiver that rejects the payload is not sent it again');

  const { rows: detail } = await query(
    'SELECT attempts, last_status FROM webhook_deliveries WHERE subscription_id = $1',
    [subscriptionId]
  );
  assert.equal(detail[0].attempts, 1);
  assert.equal(detail[0].last_status, 404);
});

test('a subscription only hears the events it asked for', async () => {
  received = [];
  nextStatuses = [];
  const accountId = `hooks-${crypto.randomBytes(4).toString('hex')}`;
  await query(
    'INSERT INTO accounts (id, email_hmac, created_at) VALUES ($1, $2, $3)',
    [accountId, `hooks-${accountId}`, new Date().toISOString()]
  );
  const subscriptionId = await createSubscription(accountId, baseUrl, ['workspace.member_added']);

  const ids = await enqueue('note.deleted', { accountId, noteId: 'n' });
  assert.deepEqual(ids, [], 'an event it did not subscribe to queues nothing');

  const { rows } = await query(
    'SELECT COUNT(*)::int AS count FROM webhook_deliveries WHERE subscription_id = $1',
    [subscriptionId]
  );
  assert.equal(rows[0].count, 0);
});

test('the signing and retry rules are the ones the code documents', () => {
  const body = '{"event":"note.deleted"}';
  const signature = sign('s3cret', '1700000000000', body);
  assert.match(signature, /^sha256=[0-9a-f]{64}$/);
  assert.equal(
    signature,
    `sha256=${crypto.createHmac('sha256', 's3cret').update(`1700000000000.${body}`).digest('hex')}`
  );

  // 4xx is the receiver rejecting the payload; 408/429/5xx and a network error
  // (0) are the receiver or the path being unavailable.
  assert.equal(isRetryableStatus(0), true);
  assert.equal(isRetryableStatus(408), true);
  assert.equal(isRetryableStatus(429), true);
  assert.equal(isRetryableStatus(500), true);
  assert.equal(isRetryableStatus(404), false);
  assert.equal(isRetryableStatus(400), false);
});

'use strict';

// SC-3-09: the relay must cap frame size (ws maxPayload) and cut connections
// that exceed a per-minute byte budget — an authenticated room member can
// otherwise flood every peer and every Redis subscriber with unbounded bytes.
// Dedicated file so the tiny limits do not disturb relay-e2e's real traffic.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('node:crypto');
const { WebSocket } = require('ws');

const repoRoot = path.resolve(__dirname, '..');

process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';
process.env.WS_RELAY_PORT = '18083';
// Deliberately tiny so a test can trip both limits without real traffic volumes.
process.env.WS_RELAY_MAX_PAYLOAD_BYTES = '256';
process.env.WS_RELAY_MAX_BYTES_PER_MINUTE = '2048';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const { createSession } = require('../src/middleware/auth');

const WS_PORT = 18083;

let app;
let stopWsRelay = null;

// The suite shares one database and neighboring files clean it between files;
// seed idempotently before every test so an interleaved clean cannot strand a
// later test without its account/workspace.
async function ensureSeed() {
  const now = new Date().toISOString();
  await query(
    `INSERT INTO accounts (id, username, email_hmac, created_at, kem_public_key, email_verified)
     VALUES ($1, $2, $3, $4, $5, true) ON CONFLICT (id) DO NOTHING`,
    ['lim-owner', 'lim-owner', 'lim-owner-email', now, 'pub-1']
  );
  await query(
    `INSERT INTO workspaces (id, name_encrypted, owner_id, created_at)
     VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING`,
    ['ws-lim', 'e', 'lim-owner', now]
  );
  await query(
    `INSERT INTO workspace_members (workspace_id, account_id, role, created_at)
     VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
    ['ws-lim', 'lim-owner', 'owner', now]
  );
  await query(
    `INSERT INTO sync_document_state (workspace_id, note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, updated_at)
     VALUES ($1,$2,0,'',0,0,NOW()) ON CONFLICT DO NOTHING`,
    ['ws-lim', 'note-1']
  );
}

async function post(url, payload, headers = {}) {
  return app.inject({
    method: 'POST',
    url,
    headers: { 'content-type': 'application/json', 'x-internal-secret': process.env.INTERNAL_API_SECRET, ...headers },
    payload,
  });
}

function wsUrl(room, ticket) {
  return `ws://localhost:${WS_PORT}/${room}?ticket=${ticket}`;
}

function connectWs(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const timer = setTimeout(() => reject(new Error(`WS connect timeout ${url}`)), 5000);
    ws.on('open', () => { clearTimeout(timer); resolve(ws); });
    ws.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

function waitForClose(ws, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const done = (code) => { cleanup(); resolve(code); };
    const timer = setTimeout(() => { cleanup(); resolve(null); }, timeoutMs);
    const cleanup = () => clearTimeout(timer);
    ws.on('close', (code) => done(code));
    ws.on('error', () => {}); // errors surface as close
  });
}

// encrypted-websocket frame shape: MAGIC(2) || IV(12) || ciphertext
function encryptedFrame(n) {
  const buf = Buffer.alloc(n);
  buf[0] = 0xe7;
  buf[1] = 0x11;
  for (let i = 2; i < n; i++) buf[i] = i % 256;
  return buf;
}

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
  await ensureSeed();

  app = await buildApp();
  await app.listen({ port: 0, host: '127.0.0.1' });
  process.env.AUTH_BACKEND_URL = `http://127.0.0.1:${app.server.address().port}`;

  const relayMod = require('../src/ws-relay');
  await relayMod.startWsRelay();
  stopWsRelay = relayMod.stopWsRelay;
  await new Promise((r) => setTimeout(r, 400));
});

test.after(async () => {
  try { if (stopWsRelay) await stopWsRelay(); } catch {}
  if (app) await app.close();
  await close();
});

async function connectToRoom() {
  await ensureSeed();
  const session = await createSession('lim-owner', { headers: { 'x-device-id': 'dev-lim' } });
  const t = await post('/auth/ws-ticket', { workspaceId: 'ws-lim', noteId: 'note-1' }, { authorization: `Bearer ${session}` });
  assert.equal(t.statusCode, 200, t.body);
  const ws = await connectWs(wsUrl('workspace:ws-lim:note:note-1', t.json().ticket));
  return ws;
}

test('relay terminates a connection whose frame exceeds maxPayload', async () => {
  const ws = await connectToRoom();
  const closed = waitForClose(ws);
  // 2 KiB frame against a 256-byte cap: ws answers 1009 and drops the socket.
  ws.send(encryptedFrame(2048));
  const code = await closed;
  assert.ok(code !== null, 'connection must close');
  assert.equal(code, 1009, `expected policy-violation close code 1009, got ${code}`);
});

test('relay terminates a connection that blows the per-minute byte budget', async () => {
  const ws = await connectToRoom();
  const closed = waitForClose(ws);
  // 40 frames x 128 bytes = 5120 bytes against a 2048-byte budget, sent back
  // to back so they all land inside one window.
  for (let i = 0; i < 40; i++) {
    if (ws.readyState === WebSocket.OPEN) ws.send(encryptedFrame(128));
  }
  const code = await closed;
  assert.ok(code !== null, 'connection must close');
  assert.equal(code, 1006, 'the relay terminates the socket (abnormal close)');
});

test('relay still forwards normal-sized frames after the limits are configured', async () => {
  const ws = await connectToRoom();
  // A single 128-byte frame is well within both limits.
  ws.send(encryptedFrame(128));
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(ws.readyState, WebSocket.OPEN, 'legitimate traffic must not be cut');
  ws.close();
});

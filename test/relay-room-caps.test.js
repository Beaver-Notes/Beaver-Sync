'use strict';

// SV-7 — the relay's room and per-room client caps.
//
// Rooms live in the relay process's memory, so an unbounded room count is
// unbounded memory, and an unbounded room is one note holding a socket for every
// client that opens it. Both limits answer 503 with a machine-readable code
// before the upgrade, and closing a socket frees its slot again.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { WebSocket } = require('ws');

const repoRoot = path.resolve(__dirname, '..');

process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long-caps';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long-caps';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long-caps';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';
process.env.WS_RELAY_PORT = '18084';
// Two clients in a room and two rooms are enough to show both refusals.
process.env.WS_RELAY_MAX_CLIENTS_PER_ROOM = '2';
process.env.WS_RELAY_MAX_ROOMS = '2';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const { createSession } = require('../src/middleware/auth');

const WS_PORT = 18084;

async function post(app, url, payload, headers = {}) {
  return app.inject({
    method: 'POST',
    url,
    headers: { 'content-type': 'application/json', 'x-internal-secret': process.env.INTERNAL_API_SECRET, ...headers },
    payload,
  });
}

function connect(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const timer = setTimeout(() => reject(new Error(`connect timeout ${url}`)), 5000);
    ws.on('open', () => { clearTimeout(timer); resolve(ws); });
    ws.on('error', (err) => { clearTimeout(timer); reject(err); });
    ws.on('unexpected-response', (_req, res) => {
      clearTimeout(timer);
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => {
        res.destroy();
        resolve({ refused: res.statusCode, body });
      });
    });
  });
}

async function waitForClose(ws) {
  if (ws.readyState === WebSocket.CLOSED) return;
  await new Promise((resolve) => {
    ws.on('close', resolve);
    setTimeout(resolve, 2000);
  });
}

let app;
let stopWsRelay;
let ownerSession;
let editorSession;

async function ticketFor(session, noteId) {
  const res = await post(app, '/auth/ws-ticket', { workspaceId: 'ws-caps', noteId }, { authorization: `Bearer ${session}` });
  assert.equal(res.statusCode, 200, `ws-ticket ${res.statusCode}: ${res.body}`);
  return res.json().ticket;
}

async function openRoom(noteId, session) {
  const ticket = await ticketFor(session, noteId);
  return connect(`ws://localhost:${WS_PORT}/workspace:ws-caps:note:${noteId}?ticket=${ticket}`);
}

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
  const now = new Date().toISOString();
  const members = [['caps-owner', 'owner'], ['caps-editor', 'editor']];
  // Accounts first, then the workspace (it references its owner), then the
  // membership rows (they reference both).
  for (const [id] of members) {
    await query(
      'INSERT INTO accounts (id, username, email_hmac, created_at, email_verified) VALUES ($1,$2,$3,$4,$5)',
      [id, id, `${id}-hmac`, now, true]
    );
    await query(
      'INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)',
      [`${id}-sub`, id, 'pro', 'active', 1000000, 0, now]
    );
  }
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1,$2,$3,$4)',
    ['ws-caps', 'caps', 'caps-owner', now]
  );
  for (const [id, role] of members) {
    await query(
      'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
      ['ws-caps', id, role, now]
    );
  }
  for (const noteId of ['note-a', 'note-b', 'note-c']) {
    await query(
      `INSERT INTO sync_document_state (workspace_id, note_id, snapshot_generation, snapshot_key, checkpoint_ts, checkpoint_sequence, updated_at)
       VALUES ($1,$2,0,'',0,0,NOW())`,
      ['ws-caps', noteId]
    );
  }

  app = await buildApp();
  await app.listen({ port: 0, host: '127.0.0.1' });
  process.env.AUTH_BACKEND_URL = `http://127.0.0.1:${app.server.address().port}`;

  const relayMod = require('../src/ws-relay');
  await relayMod.startWsRelay();
  stopWsRelay = relayMod.stopWsRelay;
  await new Promise((resolve) => setTimeout(resolve, 600));

  ownerSession = await createSession('caps-owner', { headers: { 'x-device-id': 'dev-caps-owner' } });
  editorSession = await createSession('caps-editor', { headers: { 'x-device-id': 'dev-caps-editor' } });
});

test.after(async () => {
  try { if (stopWsRelay) await stopWsRelay(); } catch {}
  if (app) await app.close();
  await close();
});

test('a third client in a full room is refused with 503 room_full', async () => {
  const first = await openRoom('note-a', ownerSession);
  if (first.refused) throw new Error(`first refused: ${first.refused} ${first.body}`);
  const second = await openRoom('note-a', editorSession);
  if (second.refused) throw new Error(`second refused: ${second.refused} ${second.body}`);
  try {
    const third = await connect(`ws://localhost:${WS_PORT}/workspace:ws-caps:note:note-a?ticket=${await ticketFor(ownerSession, 'note-a')}`);
    assert.equal(third.refused, 503, `expected a 503, got ${third.refused ?? 'an open socket'}`);
    assert.match(third.body, /room_full/);
    assert.match(third.body, /already has 2 connections/);
  } finally {
    first.close();
    second.close();
    await waitForClose(first);
    await waitForClose(second);
  }
});

test('closing a socket frees its slot in the room', async () => {
  const first = await openRoom('note-a', ownerSession);
  const second = await openRoom('note-a', editorSession);
  first.close();
  await waitForClose(first);

  const replacement = await openRoom('note-a', ownerSession);
  assert.equal(replacement.refused, undefined, `a freed slot must be reusable, got ${replacement.refused}`);
  replacement.close();
  second.close();
  await waitForClose(replacement);
  await waitForClose(second);
});

test('a room beyond the relay cap is refused with 503 relay_full', async () => {
  // The relay drops a room from its map when its last socket closes, which can
  // land just after the close event the previous cases wait for, so this counts
  // what it can open rather than assuming the map starts empty: whatever the
  // leftovers, no room beyond the cap may open.
  await new Promise((resolve) => setTimeout(resolve, 300));

  const outcomes = [];
  for (const noteId of ['note-b', 'note-c', 'note-d']) {
    const ticket = await ticketFor(ownerSession, noteId);
    const result = await connect(`ws://localhost:${WS_PORT}/workspace:ws-caps:note:${noteId}?ticket=${ticket}`);
    outcomes.push({
      noteId,
      socket: result.refused === undefined ? result : null,
      refused: result.refused,
      body: result.body,
    });
  }

  const opened = outcomes.filter((outcome) => outcome.socket !== null);
  const refused = outcomes.filter((outcome) => outcome.socket === null);
  assert.ok(refused.length > 0, `no room was refused: ${JSON.stringify(outcomes.map((o) => [o.noteId, o.refused]))}`);
  assert.ok(opened.length <= 2, `more than the two allowed rooms opened: ${opened.length}`);
  for (const outcome of refused) {
    assert.equal(outcome.refused, 503);
    assert.match(outcome.body, /relay_full/);
  }
  for (const outcome of opened) outcome.socket.close();
  await new Promise((resolve) => setTimeout(resolve, 100));
});

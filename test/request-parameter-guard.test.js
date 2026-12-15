'use strict';
process.env.NODE_ENV = 'test';
// These fixtures sign in with password credentials, which are opt-in (S-15).
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-chars-long';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');

const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');

before(setupTestDb);
after(cleanTestDb);

// A NUL byte in a text parameter is a Postgres encoding error
// (`invalid byte sequence for encoding "UTF8": 0x00`), and the driver raises it
// as an error: a request that carried one in an id answered 500. The middlewares
// that query first (`requireActiveSync`, `requireWorkspaceMember`) run before
// the route's own validation, so the guard sits above both.
async function expectNulRefused(url, options) {
  const app = await buildApp();
  try {
    const res = await app.inject({ ...options, url });
    assert.equal(res.statusCode, 400, `${url} answered ${res.statusCode}`);
    assert.deepEqual(res.json(), {
      error: 'invalid_parameter',
      message: 'A request parameter contains a NUL byte.',
    });
  } finally {
    await app.close();
  }
}

test('a NUL byte in a body field is refused before any middleware queries', async () => {
  await expectNulRefused('/yjs/push-batch', {
    method: 'POST',
    headers: { authorization: 'Bearer not-a-session', 'content-type': 'application/json' },
    payload: { workspaceId: 'workspace\u0000', notes: [] },
  });
});

test('a NUL byte in a path parameter is refused', async () => {
  await expectNulRefused('/workspaces/workspace%00', {
    method: 'PATCH',
    headers: { authorization: 'Bearer not-a-session', 'content-type': 'application/json' },
    payload: { nameEncrypted: 'x' },
  });
});

test('a NUL byte in a query string is refused', async () => {
  await expectNulRefused('/commits/history?workspaceId=w&noteId=note%00', {
    method: 'GET',
    headers: { authorization: 'Bearer not-a-session' },
  });
});

test('a legitimate request still reaches its route', async () => {
  const app = await buildApp();
  try {
    // `\u0001` is a control character but not a NUL: it is legal in a Postgres
    // text parameter, so the guard must not start refusing ordinary values.
    const res = await app.inject({
      method: 'POST',
      url: '/yjs/push-batch',
      headers: { authorization: 'Bearer not-a-session', 'content-type': 'application/json' },
      payload: { workspaceId: 'workspace\u0001', notes: [] },
    });
    assert.notEqual(res.statusCode, 400);
    assert.notEqual(res.json()?.error, 'invalid_parameter');
  } finally {
    await app.close();
  }
});

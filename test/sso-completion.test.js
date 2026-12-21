'use strict';

process.env.NODE_ENV = 'test';
process.env.JWT_PRIVATE_KEY_PATH = 'keys/private.pem';
process.env.JWT_PUBLIC_KEY_PATH = 'keys/public.pem';
process.env.COOKIE_SECRET = 'test-cookie-secret-for-sso-completion';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-for-sso-completion-0123456789abcdef';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-for-sso-completion-0123456789abcdef';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.ENTERPRISE_MODE = 'false';
process.env.APP_URL = 'http://localhost:3000';
process.env.ALLOWED_ORIGINS = 'http://localhost:3000';

const test = require('node:test');
const assert = require('node:assert/strict');
const { close } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');

let app;

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
  app = await buildApp();
});

test.after(async () => {
  if (app) await app.close();
  await close();
});

test('GET /auth/sso/:slug/complete hands the one-time code to the desktop app', async () => {
  const code = 'A'.repeat(43);
  const res = await app.inject({
    method: 'GET',
    url: `/auth/sso/acme/complete?code=${code}`,
  });
  assert.equal(res.statusCode, 200);
  assert.match(res.headers['content-type'], /^text\/html/);
  assert.ok(res.body.includes(`beaver-notes://sso-complete?code=${code}`));
  assert.ok(res.body.includes('Open Beaver Notes'));
  assert.ok(res.body.includes('http-equiv="refresh"'));
});

test('GET /auth/sso/:slug/complete rejects missing or malformed codes', async () => {
  for (const url of [
    '/auth/sso/acme/complete',
    '/auth/sso/acme/complete?code=short',
    '/auth/sso/acme/complete?code=%3Cscript%3E',
  ]) {
    const res = await app.inject({ method: 'GET', url });
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error, 'invalid_code');
  }
});

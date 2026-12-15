'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-characters-long';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-characters-long';
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.AUTH_RATE_LIMIT_PER_MINUTE = '100';
process.env.PASSWORD_RESET_REQUEST_RATE_LIMIT_PER_MINUTE = '50';
process.env.PASSWORD_RESET_COMPLETE_RATE_LIMIT_PER_MINUTE = '50';
process.env.PASSWORD_CHANGE_RATE_LIMIT_PER_MINUTE = '50';

const { close, query } = require('../src/db');
const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const { createSession } = require('../src/middleware/auth');
const { hashPasswordResetToken } = require('../src/lib/crypto');
const TEST_KEM_PUBLIC_KEY = 'ab'.repeat(1184);

let app;

test.before(async () => {
  await setupTestDb();
  await cleanTestDb();
  app = await buildApp();
  await app.ready();
});
test.after(async () => { await app.close(); await close(); });

async function register(email) {
  const res = await app.inject({ method: 'POST', url: '/auth/register', headers: { 'content-type': 'application/json', 'x-device-id': 'test-device' }, payload: { email, password: 'supersecret123', kemPublicKey: TEST_KEM_PUBLIC_KEY } });
  assert.equal(res.statusCode, 201, res.body);
  const body = res.json();
  return { id: body.user.id, token: body.token, email };
}

function auth(token) { return { authorization: `Bearer ${token}`, 'content-type': 'application/json' }; }

test('POST /auth/password/reset-request always 200 decoy even unknown email', async () => {
  const res = await app.inject({ method: 'POST', url: '/auth/password/reset-request', headers: { 'content-type': 'application/json' }, payload: { email: `unknown-${crypto.randomUUID()}@test.example` } });
  assert.equal(res.statusCode, 200);
  assert.ok(res.json().message.includes('If an account exists'));
  // known also 200 same shape
  const acc = await register(`reset-decoy-${crypto.randomUUID()}@test.example`);
  const res2 = await app.inject({ method: 'POST', url: '/auth/password/reset-request', headers: { 'content-type': 'application/json' }, payload: { email: acc.email } });
  assert.equal(res2.statusCode, 200);
  assert.equal(res.json().message, res2.json().message, 'decoy message identical');
  // token stored hashed
  const row = await query('SELECT password_reset_token_hash, password_reset_expires_at FROM accounts WHERE id=$1', [acc.id]);
  assert.ok(row.rows[0].password_reset_token_hash);
  assert.equal(row.rows[0].password_reset_token_hash.length, 64);
  const exp = new Date(row.rows[0].password_reset_expires_at);
  const ttl = exp - Date.now();
  assert.ok(ttl > 50 * 60 * 1000 && ttl <= 62 * 60 * 1000, `TTL ~1h got ${ttl}`);
});

test('reset-complete validates, revokes all sessions, clears lockout', async () => {
  const acc = await register(`reset-complete-${crypto.randomUUID()}@test.example`);
  // create second session
  const sess2 = await createSession(acc.id, { headers: {} });
  // trigger reset request to get token
  await app.inject({ method: 'POST', url: '/auth/password/reset-request', headers: { 'content-type': 'application/json' }, payload: { email: acc.email } });
  let row = await query('SELECT password_reset_token_hash FROM accounts WHERE id=$1', [acc.id]);
  const hash = row.rows[0].password_reset_token_hash;
  // we need raw token: inject our own
  const raw = crypto.randomBytes(32).toString('hex');
  const rawHash = hashPasswordResetToken(raw);
  const exp = new Date(Date.now() + 60 * 60 * 1000);
  await query('UPDATE accounts SET password_reset_token_hash=$1, password_reset_expires_at=$2, failed_login_attempts=5, locked_until=$3 WHERE id=$4', [rawHash, exp.toISOString(), new Date(Date.now() + 10 * 60 * 1000).toISOString(), acc.id]);
  // lockout should be cleared on reset
  const res = await app.inject({ method: 'POST', url: '/auth/password/reset-complete', headers: { 'content-type': 'application/json' }, payload: { token: raw, newPassword: 'newpassword123' } });
  assert.equal(res.statusCode, 200, res.body);
  const row2 = await query('SELECT password_hash, password_reset_token_hash, failed_login_attempts, locked_until FROM accounts WHERE id=$1', [acc.id]);
  assert.equal(row2.rows[0].password_reset_token_hash, null);
  assert.equal(row2.rows[0].failed_login_attempts, 0);
  assert.equal(row2.rows[0].locked_until, null);
  // sessions revoked
  const sessRows = await query('SELECT revoked FROM sessions WHERE account_id=$1', [acc.id]);
  assert.ok(sessRows.rows.length >= 2);
  assert.ok(sessRows.rows.every(r => r.revoked === 1 || r.revoked === true || r.revoked === '1'));
  // old password no longer works, new does
  const loginOld = await app.inject({ method: 'POST', url: '/auth/token', headers: { 'content-type': 'application/json' }, payload: { email: acc.email, password: 'supersecret123' } });
  assert.equal(loginOld.statusCode, 401);
  const loginNew = await app.inject({ method: 'POST', url: '/auth/token', headers: { 'content-type': 'application/json' }, payload: { email: acc.email, password: 'newpassword123' } });
  assert.equal(loginNew.statusCode, 200);
  // reuse token fails
  const reuse = await app.inject({ method: 'POST', url: '/auth/password/reset-complete', headers: { 'content-type': 'application/json' }, payload: { token: raw, newPassword: 'anotherpass123' } });
  assert.equal(reuse.statusCode, 400);
});

test('reset-complete expired token returns 410 and clears', async () => {
  const acc = await register(`reset-exp-${crypto.randomUUID()}@test.example`);
  const raw = crypto.randomBytes(32).toString('hex');
  const h = hashPasswordResetToken(raw);
  const expired = new Date(Date.now() - 1000);
  await query('UPDATE accounts SET password_reset_token_hash=$1, password_reset_expires_at=$2 WHERE id=$3', [h, expired.toISOString(), acc.id]);
  const res = await app.inject({ method: 'POST', url: '/auth/password/reset-complete', headers: { 'content-type': 'application/json' }, payload: { token: raw, newPassword: 'newpassword123' } });
  assert.equal(res.statusCode, 410);
  const row = await query('SELECT password_reset_token_hash FROM accounts WHERE id=$1', [acc.id]);
  assert.equal(row.rows[0].password_reset_token_hash, null);
});

test('PATCH /account/password verifies current, rotates, revokes others, 401 on wrong current', async () => {
  const acc = await register(`change-pw-${crypto.randomUUID()}@test.example`);
  const sessOther = await createSession(acc.id, { headers: {} });
  // wrong current
  const bad = await app.inject({ method: 'PATCH', url: '/account/password', headers: auth(acc.token), payload: { currentPassword: 'wrongpass12345', newPassword: 'newpassword123' } });
  assert.equal(bad.statusCode, 401);
  // correct
  const ok = await app.inject({ method: 'PATCH', url: '/account/password', headers: auth(acc.token), payload: { currentPassword: 'supersecret123', newPassword: 'newpassword123' } });
  assert.equal(ok.statusCode, 200, ok.body);
  // other session revoked, current still valid
  const otherCheck = await app.inject({ method: 'GET', url: '/account', headers: auth(sessOther) });
  assert.equal(otherCheck.statusCode, 401);
  const still = await app.inject({ method: 'GET', url: '/account', headers: auth(acc.token) });
  assert.equal(still.statusCode, 200);
  // login with new pw works
  const login = await app.inject({ method: 'POST', url: '/auth/token', headers: { 'content-type': 'application/json' }, payload: { email: acc.email, password: 'newpassword123' } });
  assert.equal(login.statusCode, 200);
});

test('410 gating when LEGACY_AUTH_ENABLED false', async () => {
  const acc = await register(`gating-${crypto.randomUUID()}@test.example`);
  const prev = process.env.LEGACY_AUTH_ENABLED;
  process.env.LEGACY_AUTH_ENABLED = 'false';
  const r1 = await app.inject({ method: 'POST', url: '/auth/password/reset-request', headers: { 'content-type': 'application/json' }, payload: { email: 'a@test.example' } });
  assert.equal(r1.statusCode, 410);
  const r2 = await app.inject({ method: 'POST', url: '/auth/password/reset-complete', headers: { 'content-type': 'application/json' }, payload: { token: 'a'.repeat(64), newPassword: 'newpassword123' } });
  assert.equal(r2.statusCode, 410);
  const r3 = await app.inject({ method: 'PATCH', url: '/account/password', headers: auth(acc.token), payload: { currentPassword: 'supersecret123', newPassword: 'newpassword12345' } });
  assert.equal(r3.statusCode, 410);
  process.env.LEGACY_AUTH_ENABLED = prev;
});

// SC-3-02: a stolen refresh token must not survive a password reset, and the
// reset must revoke legacy JWTs issued before it. Round-1: a squatter's
// passkey credential must die with the reset too, while the account stays
// usable by the new password.
test('reset-complete strands refresh tokens and legacy JWTs', async () => {
  const reg = await app.inject({ method: 'POST', url: '/auth/register', headers: { 'content-type': 'application/json', 'x-device-id': 'test-device' }, payload: { email: `strand2-${crypto.randomUUID()}@test.example`, password: 'supersecret123', kemPublicKey: TEST_KEM_PUBLIC_KEY } });
  assert.equal(reg.statusCode, 201);
  const refreshToken = reg.json().refreshToken;
  const accountId = reg.json().user.id;

  // A passkey credential left behind by a squatter (or the user's own device).
  await query(
    'INSERT INTO credentials (id, account_id, credential_id, public_key, device_label, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    ['cred-squat-1', accountId, 'cred-squat-id-1', 'pk-bytes', 'Squatter Device', new Date().toISOString()]
  );

  const raw = crypto.randomBytes(32).toString('hex');
  await query('UPDATE accounts SET password_reset_token_hash=$1, password_reset_expires_at=$2 WHERE id=$3',
    [hashPasswordResetToken(raw), new Date(Date.now() + 3600_000).toISOString(), accountId]);

  const done = await app.inject({ method: 'POST', url: '/auth/password/reset-complete', headers: { 'content-type': 'application/json' }, payload: { token: raw, newPassword: 'newpassword123' } });
  assert.equal(done.statusCode, 200);

  const jwtRow = await query('SELECT jwt_revoked_at FROM accounts WHERE id=$1', [accountId]);
  assert.ok(jwtRow.rows[0].jwt_revoked_at, 'legacy JWTs are revoked');

  const refresh = await app.inject({ method: 'POST', url: '/auth/refresh', headers: { 'content-type': 'application/json' }, payload: { refreshToken } });
  assert.equal(refresh.statusCode, 401, 'a stolen refresh token must not mint a session after reset');

  const credRows = await query('SELECT id FROM credentials WHERE account_id=$1', [accountId]);
  assert.equal(credRows.rows.length, 0, 'passkey credentials must not survive the reset');

  // The recovering user keeps a working factor: password sign-in on a real
  // account still works after its credentials are wiped (reset-complete sets a
  // fresh passwordHash; passkey-only accounts got emailSealed at signup, which
  // is what made this reset possible at all).
  const acc = await register(`reset-creds-${crypto.randomUUID()}@test.example`);
  await query(
    'INSERT INTO credentials (id, account_id, credential_id, public_key, device_label, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
    ['cred-legit-1', acc.id, 'cred-legit-id-1', 'pk-bytes', 'User Device', new Date().toISOString()]
  );
  const raw2 = crypto.randomBytes(32).toString('hex');
  await query('UPDATE accounts SET password_reset_token_hash=$1, password_reset_expires_at=$2 WHERE id=$3',
    [hashPasswordResetToken(raw2), new Date(Date.now() + 3600_000).toISOString(), acc.id]);
  const done2 = await app.inject({ method: 'POST', url: '/auth/password/reset-complete', headers: { 'content-type': 'application/json' }, payload: { token: raw2, newPassword: 'anotherpass123' } });
  assert.equal(done2.statusCode, 200);
  const login2 = await app.inject({ method: 'POST', url: '/auth/token', headers: { 'content-type': 'application/json' }, payload: { email: acc.email, password: 'anotherpass123' } });
  assert.equal(login2.statusCode, 200, 'the account remains usable by password after its credentials are wiped');
});

// SC-3-02: password change keeps the CURRENT session's refresh family but
// kills every other one, and revokes legacy JWTs account-wide.
test('password change spares the current refresh family and strands the rest', async () => {
  const reg = await app.inject({ method: 'POST', url: '/auth/register', headers: { 'content-type': 'application/json', 'x-device-id': 'test-device' }, payload: { email: `pwchange-${crypto.randomUUID()}@test.example`, password: 'supersecret123', kemPublicKey: TEST_KEM_PUBLIC_KEY } });
  assert.equal(reg.statusCode, 201);
  const { token, refreshToken, user } = reg.json();

  // A second device: session + its own refresh family.
  const { createSession, createRefreshToken } = require('../src/middleware/auth');
  const sess2 = await createSession(user.id, { headers: {} });
  const refresh2 = await createRefreshToken(user.id, sess2, { headers: {} });

  const changed = await app.inject({ method: 'PATCH', url: '/account/password', headers: auth(token), payload: { currentPassword: 'supersecret123', newPassword: 'newpassword123' } });
  assert.equal(changed.statusCode, 200);

  const still = await app.inject({ method: 'POST', url: '/auth/refresh', headers: { 'content-type': 'application/json' }, payload: { refreshToken } });
  assert.equal(still.statusCode, 200, 'the current device keeps its silent re-login');

  const gone = await app.inject({ method: 'POST', url: '/auth/refresh', headers: { 'content-type': 'application/json' }, payload: { refreshToken: refresh2 } });
  assert.equal(gone.statusCode, 401, 'other devices lose their refresh tokens');

  const jwtRow = await query('SELECT jwt_revoked_at FROM accounts WHERE id=$1', [user.id]);
  assert.ok(jwtRow.rows[0].jwt_revoked_at, 'legacy JWTs are revoked account-wide');
});

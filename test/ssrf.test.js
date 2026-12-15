'use strict';

// These fixtures sign in with password credentials, which are opt-in (S-15).
process.env.LEGACY_AUTH_ENABLED = 'true';

// SC-3-05: the OIDC fetch guard must judge RESOLVED addresses, not hostname
// literals — a public DNS name that rebinds to 169.254.169.254 otherwise slips
// past a literal blocklist.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

const { isBlockedIp, resolvePublicAddresses, guardedFetch } = require('../src/lib/ssrf');

test('isBlockedIp refuses loopback, private, link-local, CGNAT and reserved ranges', () => {
  for (const ip of [
    '127.0.0.1', '127.8.8.8', '10.1.2.3', '172.16.0.1', '172.31.255.255',
    '192.168.1.1', '169.254.169.254', '0.0.0.0', '100.64.0.1', '224.0.0.1',
    '::1', '::', '::ffff:10.0.0.1', '::ffff:169.254.169.254', 'fe80::1', 'fc00::1', 'fd12::1',
  ]) {
    assert.equal(isBlockedIp(ip), true, `${ip} must be blocked`);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700::1111', '172.32.0.1', '172.15.0.1', '100.128.0.1', '198.20.0.1']) {
    assert.equal(isBlockedIp(ip), false, `${ip} must be allowed`);
  }
  // Unparseable input must fail closed.
  assert.equal(isBlockedIp('not-an-ip'), true);
});

test('resolvePublicAddresses rejects any hostname with a blocked record', async () => {
  // localhost resolves to loopback on every machine, offline included.
  await assert.rejects(() => resolvePublicAddresses('localhost'), /forbidden address/);
});

test('guardedFetch allows a dev-loopback http target and returns its body', async (t) => {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, issuer: 'https://loopback.test' }));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => server.close(r)));
  const port = server.address().port;

  const res = await guardedFetch(`http://127.0.0.1:${port}/.well-known/openid-configuration`);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
});

test('guardedFetch refuses non-https targets outside the dev-loopback exemption', async () => {
  await assert.rejects(
    () => guardedFetch('http://example.invalid/.well-known/openid-configuration'),
    /non-HTTPS/,
  );
  if (process.env.NODE_ENV === 'production') {
    await assert.rejects(
      () => guardedFetch('http://127.0.0.1:3000/.well-known/openid-configuration'),
      /non-HTTPS/,
    );
  }
});

test('guardedFetch refuses redirects instead of following them unvalidated', async (t) => {
  const server = http.createServer((req, res) => {
    res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
    res.end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => server.close(r)));
  const port = server.address().port;

  await assert.rejects(
    () => guardedFetch(`http://127.0.0.1:${port}/discovery`),
    /redirect/,
  );
});

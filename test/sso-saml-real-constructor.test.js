'use strict';

// The SAML routes construct a real @node-saml/node-saml instance, but
// test/sso-suite.test.js replaces the library with a stub whose constructor
// accepts any options object. A wrong option name therefore still "passes" there:
// buildSamlInstance passed the IdP certificate as `cert`, node-saml 5 reads
// `idpCert`, and its constructor asserts it — so GET /auth/sso/:slug/login and
// POST /auth/sso/:slug/acs answered 500 for every real SAML configuration.
// These cases run the installed library, not a stub.

const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..');
process.env.NODE_ENV = 'test';
// These fixtures sign in with password credentials, which are opt-in (S-15).
process.env.LEGACY_AUTH_ENABLED = 'true';
process.env.JWT_PRIVATE_KEY_PATH = path.join(repoRoot, 'keys/private.pem');
process.env.JWT_PUBLIC_KEY_PATH = path.join(repoRoot, 'keys/public.pem');
process.env.COOKIE_SECRET = 'test-cookie-secret-at-least-32-chars-long-saml';
process.env.SESSION_HMAC_KEY = 'test-session-hmac-key-at-least-32-chars-long-saml';
process.env.EMAIL_HMAC_KEY = 'test-email-hmac-key-at-least-32-chars-long-saml';
process.env.NOTE_HMAC_KEY = 'test-note-hmac-key-at-least-32-chars-long-saml';
process.env.ENTERPRISE_MODE = 'false';
process.env.APP_URL = 'http://localhost:3000';
process.env.ALLOWED_ORIGINS = 'http://localhost:3000';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { setupTestDb, cleanTestDb } = require('./helpers/db');
const { buildApp } = require('../src/server');
const { query } = require('../src/db');
const models = require('../src/models');
const mlkem = require('../src/lib/mlkem');

// Self-signed test certificate for idp.layer-a.test (public half only).
const IDP_CERT = 'MIIC9jCCAd6gAwIBAgIURPg7HaBmCT0oat1HPvq6rMARjwIwDQYJKoZIhvcNAQELBQAwGzEZMBcGA1UEAwwQaWRwLmxheWVyLWEudGVzdDAeFw0yNjEyMDgwOTQ1MTBaFw0zNjEyMDUwOTQ1MTBaMBsxGTAXBgNVBAMMEGlkcC5sYXllci1hLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCj0ShSn/ppH/oYDll89wOdXO1AyNy1j5Ah17X/p9fhUKXaQTgRrKSEoAyG6ZCnlRcoN2tdKvPbuWI3PglAcyr4ts6j7F8RuHiaWZcN69UksNPoJvQWmBff02v/oGZ9UICS5nVh7FO0si9tcS2XysnmvbszPDxAmOjAVPQ0Cp4huoO0LP0JkNMrRNFhQxUh7WHvt2p3zwwxpEAlp5c/9LFRSPmKPWBP4MZmRwKUJTJkKbQ+w5M97Oq+Z00mjS89pCyBbP+8ljP/XhllThU3ZVh+gz/4ICMeswTAzjxjkcQWUKE/ChntNARfnTZEbbsdxDBwr9an4o2N5U5NQ26/ur9VAgMBAAGjMjAwMB0GA1UdDgQWBBR3KgWXFF8U2s15s/4RHvnwIRCb/TAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQCjui6hOKSeM6ZkvdmYZRwlXPGUiDL7xcwRp0u25SWe00j5iw0OJOJAdmADhPcAWriZIEjMBpjHgv8xtTgsQnIjOP4EUYAwPgFqncg3kRdDaSb0V/d/JWmuBU/hmRPjWjNXbFgKIify1tBaDIwDcLxW2vlILb0qX769+1e83TDaObueNML8hBaZ6Rxv2ZMDaFJTWT6EZLoNPO1Z3RF3IUE/oq1YYPsxRPm4eiYGvReN/dXSouSSdxW++TcpCv5puSsEfY4AK8c/ZSTpgbwpIDjnqHtweVVkzTCylE1HD4kpUPqWeJNfF9DMOPo075JziGspnGIWLTjGOcliOSygODh+';
const IDP_SSO_URL = 'https://idp.layer-a.test/sso';

async function createSamlWorkspace() {
  const ownerId = `owner-saml-real-${crypto.randomBytes(4).toString('hex')}`;
  const workspaceId = `ws-saml-real-${crypto.randomBytes(4).toString('hex')}`;
  const now = new Date().toISOString();
  await query(
    'INSERT INTO accounts (id, email_hmac, created_at) VALUES ($1,$2,$3)',
    [ownerId, `saml-real-${ownerId}`, now],
  );
  await query(
    'INSERT INTO workspaces (id, name_encrypted, owner_id, created_at) VALUES ($1,$2,$3,$4)',
    [workspaceId, 'enc', ownerId, now],
  );
  await query(
    'INSERT INTO workspace_members (workspace_id, account_id, role, created_at) VALUES ($1,$2,$3,$4)',
    [workspaceId, ownerId, 'owner', now],
  );
  await query(
    'INSERT INTO subscriptions (id, account_id, plan, status, storage_quota_bytes, storage_used_bytes, created_at)'
      + ' VALUES ($1,$2,$3,$4,$5,$6,$7)',
    [`${ownerId}-sub-${workspaceId}`, ownerId, 'enterprise', 'active', 9999999, 0, now],
  );

  const slug = `saml-real-${crypto.randomBytes(3).toString('hex')}`;
  await models.SsoConfig.create({
    workspaceId,
    protocol: 'saml',
    slug,
    idpEntityId: 'https://idp.layer-a.test/metadata',
    idpSsoUrl: IDP_SSO_URL,
    idpCertSealed: await mlkem.encryptMetadata(IDP_CERT),
    allowedEmailDomains: 'layer-a.test',
    createdAt: now,
  });
  return { slug, workspaceId, ownerId };
}

before(async () => {
  await setupTestDb();
  await cleanTestDb();
  await mlkem.init();
});

after(cleanTestDb);

test('saml login redirects to the IdP instead of failing to build the instance', async () => {
  const { slug } = await createSamlWorkspace();
  const app = await buildApp();
  try {
    const res = await app.inject({ method: 'GET', url: `/auth/sso/${slug}/login` });
    assert.equal(res.statusCode, 301, `expected a redirect, got ${res.statusCode}: ${res.body}`);
    const location = new URL(res.headers.location);
    assert.equal(`${location.origin}${location.pathname}`, IDP_SSO_URL);
    assert.ok(location.searchParams.get('SAMLRequest'), 'the redirect carries a SAMLRequest');
  } finally {
    await app.close();
  }
});

test('saml ACS rejects an unsigned assertion with 401, not a construction failure', async () => {
  const { slug } = await createSamlWorkspace();
  const app = await buildApp();
  try {
    const res = await app.inject({
      method: 'POST',
      url: `/auth/sso/${slug}/acs`,
      headers: { 'content-type': 'application/json' },
      payload: { SAMLResponse: 'not-a-real-assertion' },
    });
    assert.equal(res.statusCode, 401, `expected 401, got ${res.statusCode}: ${res.body}`);
  } finally {
    await app.close();
  }
});

// S-33: node-saml 5 drives its XML parser through `new DOMParser({ errorHandler })`,
// an option `@xmldom/xmldom` 0.9 removed, so every assertion failed with
// "errorHandler object is no longer supported" before it was looked at. The
// dependency is pinned to 0.8.x; this case proves the pair can actually parse a
// response and get as far as signature verification, which is the point where a
// real (signed) assertion would succeed.
test('the installed node-saml can parse a well-formed response past the XML layer', async () => {
  const { SAML } = require('@node-saml/node-saml');
  const pem = `-----BEGIN CERTIFICATE-----\n${(IDP_CERT.match(/.{1,64}/g) || []).join('\n')}\n-----END CERTIFICATE-----`;
  const saml = new SAML({
    callbackUrl: 'http://localhost:3000/auth/sso/x/acs',
    issuer: 'http://localhost:3000/auth/sso/x/metadata',
    entryPoint: IDP_SSO_URL,
    idpCert: pem,
    wantAssertionsSigned: true,
    wantAuthnResponseSigned: true,
  });
  const response = [
    '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"',
    ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0"',
    ' IssueInstant="2026-12-08T00:00:00Z"><saml:Issuer>https://idp.layer-a.test/metadata</saml:Issuer>',
    '<saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-12-08T00:00:00Z">',
    '<saml:Issuer>https://idp.layer-a.test/metadata</saml:Issuer>',
    '<saml:Subject><saml:NameID>user@layer-a.test</saml:NameID></saml:Subject>',
    '</saml:Assertion></samlp:Response>',
  ].join('');
  const error = await saml
    .validatePostResponseAsync({ SAMLResponse: Buffer.from(response).toString('base64') })
    .then(() => null, (err) => err);
  assert.ok(error, 'an unsigned response must not validate');
  assert.doesNotMatch(String(error.message), /errorHandler object is no longer supported/);
  assert.doesNotMatch(String(error.message), /Not a valid XML document/);
});

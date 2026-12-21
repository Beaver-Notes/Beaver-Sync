'use strict';

const crypto = require('crypto');
const { SAML, generateServiceProviderMetadata } = require('@node-saml/node-saml');
const {
  discovery, buildAuthorizationUrl, authorizationCodeGrant, fetchUserInfo,
  ClientSecretBasic, skipSubjectCheck, customFetch,
} = require('openid-client');
const { guardedFetch } = require('../lib/ssrf');
const { SsoConfig, SsoOidcState, Account, Workspace, OrgMember, WorkspaceMember, Session } = require('../models');
const mlkem = require('../lib/mlkem');
const { createEmailHash } = require('../lib/crypto');
const { createSession, createRefreshToken } = require('../middleware/auth');
const { isEnterpriseMode } = require('../lib/license');
const { ensurePersonalWorkspace } = require('../lib/account-workspace-lifecycle');
const { resolvePlanForAccount } = require('../lib/plans');
const { ensureOrgMembership, ensureWorkspaceMembership, ensureDefaultOrgWorkspaceMembership, seatCapReached, revokeExpiredTemporaryMemberships, isScimDeprovisioned } = require('../lib/org-membership');
const { isAccountPendingDeletion, pendingDeletionError, pendingDeletionReply } = require('../lib/account-lifecycle');

const APP_URL = process.env.APP_URL ?? 'http://localhost:3000';
const SSO_STATE_TTL_MS = 10 * 60 * 1000;

// One-time exchange codes reuse the ws_tickets table (hash PK + TTL); the
// completion page swaps ?code= for a session via POST /sso/exchange so tokens
// never appear in URLs or referrer/history.
async function issueExchangeCode(accountId, workspaceId = null) {
  const { hashSessionId } = require('../lib/crypto');
  const { getDb } = require('../db');
  const code = crypto.randomBytes(32).toString('base64url');
  await getDb().query('DELETE FROM ws_tickets WHERE expires_at < NOW()');
  await getDb().query(
    'INSERT INTO ws_tickets (id_hash, account_id, device_id, role, workspace_id, expires_at) VALUES ($1,$2,NULL,NULL,$3, NOW() + make_interval(secs => $4))',
    [
      hashSessionId(`sso-exchange:${code}`),
      accountId,
      workspaceId ?? null,
      parseInt(process.env.SSO_EXCHANGE_TTL_SECONDS ?? '60', 10),
    ]
  );
  return code;
}

// SC-3-05: OIDC discovery and every subsequent provider request run through a
// fetch that resolves the target host itself and refuses private/link-local/
// loopback addresses (src/lib/ssrf.js). A literal-hostname blocklist is not
// enough: a public DNS name that rebinds to 169.254.169.254 passes it.
const oidcConfigCache = new Map();
const OIDC_ISSUER_CACHE_TTL_MS = 60 * 60 * 1000;

async function getOidcConfiguration(issuerUrl, clientId, clientSecret) {
  const secretDigest = crypto.createHash('sha256').update(String(clientSecret ?? '')).digest('hex');
  const cacheKey = `${issuerUrl}|${clientId}|${secretDigest}`;
  const cached = oidcConfigCache.get(cacheKey);
  if (cached && Date.now() - cached.at < OIDC_ISSUER_CACHE_TTL_MS) return cached.config;

  let parsed;
  try { parsed = new URL(issuerUrl); } catch { throw Object.assign(new Error('Invalid OIDC issuer URL'), { statusCode: 400 }); }
  const isLoopback = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '::1';
  const allowHttpLoopback = process.env.NODE_ENV !== 'production' && isLoopback;
  if (parsed.protocol !== 'https:' && !(allowHttpLoopback && parsed.protocol === 'http:')) throw Object.assign(new Error('OIDC issuer must use https'), { statusCode: 400 });
  if (isLoopback && !allowHttpLoopback) throw Object.assign(new Error('OIDC issuer host not allowed'), { statusCode: 400 });
  // Resolved-IP validation happens inside guardedFetch on every request, so a
  // name that rebinds after this call still fails closed.

  const options = {
    timeout: 10,
    [customFetch]: guardedFetch,
  };
  const execute = [];
  if (allowHttpLoopback) {
    const { allowInsecureRequests } = require('openid-client');
    execute.push(allowInsecureRequests);
  }
  if (execute.length > 0) options.execute = execute;

  const config = await discovery(parsed, clientId, String(clientSecret ?? ''), ClientSecretBasic(String(clientSecret ?? '')), options);
  oidcConfigCache.set(cacheKey, { config, at: Date.now() });
  return config;
}

function safeRedirectTarget(value, fallback) {
  if (!value || typeof value !== 'string') return fallback;
  if (value.length > 1024) return fallback;
  // Reject control characters (including CR/LF/TAB), surrounding whitespace and
  // backslashes: browsers normalize `\` to `/`, turning `/\evil` or `\\evil`
  // into an off-site protocol-relative redirect.
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1F\x7F]/.test(value)) return fallback;
  if (value.includes('\\')) return fallback;
  if (value.trim() !== value) return fallback;
  if (/^[a-z][a-z0-9+.-]*:/i.test(value) || value.startsWith('//')) {
    // Only absolute http(s) URLs on an allowed origin. Protocol-relative URLs
    // are intentionally rejected rather than guessed against a base.
    if (!/^https?:\/\//i.test(value)) return fallback;
    try {
      const allowed = (process.env.ALLOWED_ORIGINS || APP_URL).split(',').map((s) => s.trim()).filter(Boolean);
      if (!allowed.length) return fallback;
      const target = new URL(value);
      if (target.username || target.password) return fallback;
      return allowed.some((origin) => {
        const o = new URL(origin);
        return target.protocol === o.protocol && target.host === o.host && (target.pathname === o.pathname || o.pathname === '/' || target.pathname.startsWith(o.pathname));
      }) ? value : fallback;
    } catch {
      return fallback;
    }
  }
  if (!value.startsWith('/') || value.startsWith('//')) return fallback;
  return value;
}

async function existingAccountAllowedWithoutDomains(account, config, ws, orgId) {
  if (orgId) {
    const member = await OrgMember.findOne({ orgId, accountId: account.id }).lean();
    if (member) return true;
  }
  if (config?.workspaceId) {
    if (ws && ws.ownerId === account.id) return true;
    const member = await WorkspaceMember.findOne({ workspaceId: config.workspaceId, accountId: account.id }).lean();
    if (member) return true;
  }
  // No per-config provisioning table exists; a prior SSO session targeting the
  // config's workspace is the durable record that this account was provisioned
  // by it (sessions are retained as revoked rows after logout).
  const sessionWorkspaceId = config?.workspaceId ?? ws?.id ?? null;
  if (sessionWorkspaceId) {
    const priorSso = await Session.findOne({
      accountId: account.id,
      authMethod: 'sso',
      workspaceId: sessionWorkspaceId,
    }).lean();
    if (priorSso) return true;
  }
  return false;
}

async function getConfig(slug) {
  const raw = await SsoConfig.findOne({ slug }).lean();
  if (!raw) return null;
  return raw;
}

async function decryptConfig(raw) {
  const config = { ...raw };
  if (config.idpCertSealed) {
    const pem = await mlkem.decryptMetadata(config.idpCertSealed);
    config.idpCert = pem;
  }
  if (config.spPrivateKeySealed) {
    const key = await mlkem.decryptMetadata(config.spPrivateKeySealed);
    config.spPrivateKey = key;
  }
  if (config.oidcClientSecretSealed) {
    config.oidcClientSecret = await mlkem.decryptMetadata(config.oidcClientSecretSealed);
  }
  return config;
}

function buildSamlInstance(config) {
  return new SAML({
    callbackUrl: `${APP_URL}/auth/sso/${config.slug}/acs`,
    entryPoint: config.idpSsoUrl,
    issuer: `${APP_URL}/auth/sso/${config.slug}/metadata`,
    // node-saml 5 renamed the IdP certificate option from `cert` to `idpCert`
    // and rejects anything else at construction ("idpCert is required"), which
    // made every real SAML login and ACS answer 500. test/sso-suite.test.js
    // mocks the library, so only the real constructor catches this.
    idpCert: config.idpCert,
    privateKey: config.spPrivateKey,
    wantAssertionsSigned: true,
    wantAuthnResponseSigned: true,
    acceptedClockSkewMs: 5 * 60 * 1000,
    disableRequestedAuthnContext: true,
  });
}

async function resolveSsoWorkspace(config) {
  if (config?.workspaceId) {
    return Workspace.findById(config.workspaceId, { id: 1, orgId: 1, ownerId: 1 }).lean();
  }
  if (config?.orgId) {
    // Org-scoped SSO configs have no workspaceId: resolve the default/first
    // org workspace (same ordering as ensureDefaultOrgWorkspaceMembership).
    const defaults = await Workspace
      .find({ orgId: config.orgId, isDefault: true }, { id: 1, orgId: 1, ownerId: 1 })
      .sort({ createdAt: 1, id: 1 })
      .lean();
    if (defaults[0]) return defaults[0];
    const rows = await Workspace
      .find({ orgId: config.orgId }, { id: 1, orgId: 1, ownerId: 1 })
      .sort({ createdAt: 1, id: 1 })
      .limit(1)
      .lean();
    return rows[0] || null;
  }
  return null;
}

// SSO is a Team/Enterprise entitlement. Run this on login AND before JIT
// provisioning so hitting ACS/oidc callback directly cannot mint accounts or
// members on a lapsed subscription. Org-owned workspaces resolve the org plan
// first (org-first), matching the rest of the plan gates.
async function ssoEntitlementError(config) {
  if (isEnterpriseMode()) return null;
  const { Subscription, OrgSubscription } = require('../models');
  if (config?.orgId) {
    const orgSub = await OrgSubscription.findOne({ orgId: config.orgId }).lean();
    const plan = orgSub?.plan || 'free';
    if (plan !== 'team' && plan !== 'enterprise') {
      return { status: 403, error: 'forbidden', message: 'SSO requires a Team or Enterprise plan.' };
    }
    if (orgSub && orgSub.status && orgSub.status !== 'active') {
      return { status: 403, error: 'forbidden', message: 'SSO requires an active Team or Enterprise plan.' };
    }
    return null;
  }
  const ws = await resolveSsoWorkspace(config);
  if (!ws) return null;
  const sub = await Subscription.findOne({ accountId: ws.ownerId }).lean();
  const orgSub = ws.orgId ? await OrgSubscription.findOne({ orgId: ws.orgId }).lean() : null;
  const plan = resolvePlanForAccount({ orgSub, sub });
  if (plan !== 'team' && plan !== 'enterprise') {
    return { status: 403, error: 'forbidden', message: 'SSO requires a Team or Enterprise plan.' };
  }
  const source = orgSub?.plan ? orgSub : sub;
  if (source && source.status && source.status !== 'active') {
    return { status: 403, error: 'forbidden', message: 'SSO requires an active Team or Enterprise plan.' };
  }
  return null;
}

// An SSO config belongs to one workspace. When that workspace is org-owned,
// the verified identity joins both the organisation (member) and that
// workspace (editor); existing roles are preserved. Org-less configs keep the
// personal-workspace lifecycle. Key envelopes are deliberately not invented
// here: the account has no client keypair yet, and the server never sees the
// org/workspace key plaintext. A key-holding client wraps them through the
// normal public-keys / keys flow once this device publishes its KEM key.
function scimDeprovisionedError() {
  return Object.assign(
    new Error('Your organization access has been deprovisioned. Contact your organization owner to restore access.'),
    { statusCode: 403, code: 'account_deprovisioned' }
  );
}

async function ensureSsoMemberships(accountId, ws, config) {
  const orgId = config?.orgId || ws?.orgId;
  if (!orgId) return false;
  if (await isScimDeprovisioned(accountId, orgId)) throw scimDeprovisionedError();
  await ensureOrgMembership(accountId, orgId, 'member');
  if (config?.orgId) {
    await ensureDefaultOrgWorkspaceMembership(accountId, orgId, 'editor');
  } else if (ws?.id) {
    await ensureWorkspaceMembership(accountId, ws.id, 'editor');
  }
  return true;
}

// The session/refresh workspace is the configured workspace, or for an
// org-scoped config the default/first org workspace. Existing workspace
// configs keep their own workspaceId unchanged.
async function resolveSsoSessionWorkspaceId(config) {
  if (config?.workspaceId) return config.workspaceId;
  const ws = await resolveSsoWorkspace(config);
  return ws?.id ?? null;
}

async function jitProvision(email, config, opts = {}) {
  const { emailVerified = true } = opts;
  // OIDC must present email_verified=true; SAML assertions are already trusted
  if (emailVerified !== true) return null;

  const normalized = String(email).trim().toLowerCase();
  const domain = normalized.split('@')[1] ?? '';

  const allowedHosts = String(config?.allowedEmailDomains ?? '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const domainAllowed = allowedHosts.length > 0
    && allowedHosts.some((allowed) => domain === allowed || normalized.endsWith('.' + allowed));
  if (allowedHosts.length > 0 && !domainAllowed) {
    return null;
  }

  const entitlement = await ssoEntitlementError(config);
  if (entitlement) {
    throw Object.assign(new Error(entitlement.message), { statusCode: entitlement.status, code: entitlement.error });
  }

  const ws = await resolveSsoWorkspace(config);
  const orgId = config?.orgId || ws?.orgId || null;
  const emailHash = createEmailHash(normalized);
  let account = await Account.findOne({ emailHmac: emailHash }).lean();
  if (account && await isAccountPendingDeletion(account.id)) {
    throw pendingDeletionError();
  }
  if (account && orgId && await isScimDeprovisioned(account.id, orgId)) {
    throw scimDeprovisionedError();
  }
  if (orgId) {
    await revokeExpiredTemporaryMemberships(orgId);
    const { OrgMember } = require('../models');
    const alreadyMember = account
      ? await OrgMember.findOne({ orgId, accountId: account.id }).lean()
      : null;
    // Check before creating an account so a full org leaves no orphan row.
    // Existing members may still sign in after the cap is reached.
    if (!alreadyMember && await seatCapReached(orgId)) {
      throw Object.assign(
        new Error('All seats included with this organization plan are in use.'),
        { statusCode: 403, code: 'seat_limit_reached' }
      );
    }
  }
  if (!account) {
    // New accounts can never be provisioned with an empty domain allowlist.
    if (allowedHosts.length === 0) return null;
    account = await Account.create({
      emailHmac: emailHash,
      emailSealed: await mlkem.encryptMetadata(normalized),
      emailVerified: true,
      createdAt: new Date(),
    });
    const { Subscription } = require('../models');
    await Subscription.create({ accountId: account.id, plan: 'free', status: 'active', storageQuotaBytes: 0, createdAt: new Date() });
    // S-13: an SSO account must complete the same account-workspace lifecycle
    // as password/passkey signup (workspace, owner membership, empty sync
    // state), not just the account row — without it the user owns no workspace
    // and cannot sync until manual repair. Org-owned SSO configs instead join
    // the org workspace above and leave a member-only account without a
    // duplicate personal workspace. The per-device key envelope follows the
    // normal post-login path (POST /auth/keypair, then GET /workspaces mints
    // it), so no client-chosen key or workspace id is accepted here.
    if (!await ensureSsoMemberships(account.id, ws, config)) {
      await ensurePersonalWorkspace(account.id);
    }
    return account;
  }
  // Existing account: domain allow-list grants linking. With no allow-list,
  // default-deny unless the account already belongs to the target org/workspace
  // or was previously provisioned by SSO for this config's workspace.
  if (allowedHosts.length === 0) {
    if (!await existingAccountAllowedWithoutDomains(account, config, ws, orgId)) return null;
  }
  if (account.emailVerified !== true) {
    await Account.updateOne({ _id: account.id }, { $set: { emailVerified: true } });
  }
  // Idempotent: repairs accounts provisioned before the lifecycle existed and
  // leaves member-only accounts (no personal workspace) untouched.
  if (!await ensureSsoMemberships(account.id, ws, config)) {
    await ensurePersonalWorkspace(account.id);
  }
  return account;
}

async function ssoRoutes(app) {
  app.get('/sso/:slug/metadata', async (req, reply) => {
    const raw = await getConfig(req.params.slug);
    if (!raw || raw.protocol !== 'saml') return reply.status(404).send({ error: 'not_found' });

    const config = await decryptConfig(raw);
    const metadata = generateServiceProviderMetadata({
      issuer: `${APP_URL}/auth/sso/${config.slug}/metadata`,
      callbackUrl: `${APP_URL}/auth/sso/${config.slug}/acs`,
      wantAuthnResponseSigned: true,
      wantAssertionsSigned: true,
    });

    reply.header('Content-Type', 'application/xml');
    return reply.send(metadata);
  });

  app.get('/sso/:slug/login', async (req, reply) => {
    const raw = await getConfig(req.params.slug);
    if (!raw) return reply.status(404).send({ error: 'not_found' });

    if (!isEnterpriseMode()) {
      const denial = await ssoEntitlementError(raw);
      if (denial) return reply.status(denial.status).send({ error: denial.error, message: denial.message });
    }

    const config = await decryptConfig(raw);

    if (config.protocol === 'oidc') {
      const oidcConfig = await getOidcConfiguration(config.oidcIssuer, config.oidcClientId, config.oidcClientSecret);

      const codeVerifier = crypto.randomBytes(32).toString('base64url');
      const state = crypto.randomBytes(16).toString('hex');

      await SsoOidcState.create({
        state,
        codeVerifier,
        slug: config.slug,
        createdAt: new Date(),
      });

      const redirectUri = `${APP_URL}/auth/sso/${config.slug}/oidc/callback`;
      const url = buildAuthorizationUrl(oidcConfig, {
        redirect_uri: redirectUri,
        scope: 'openid email profile',
        state,
        code_challenge_method: 'S256',
        code_challenge: crypto.createHash('sha256').update(codeVerifier).digest('base64url'),
      });

      return reply.code(301).redirect(url.href);
    }

    const saml = buildSamlInstance(config);
    const host = req.headers['host'] ?? 'localhost';
    const url = await saml.getAuthorizeUrlAsync('', host, {});
    return reply.code(301).redirect(url);
  });

  app.post('/sso/:slug/acs', async (req, reply) => {
    const raw = await getConfig(req.params.slug);
    if (!raw || raw.protocol !== 'saml') return reply.status(404).send({ error: 'not_found' });

    const config = await decryptConfig(raw);
    const saml = buildSamlInstance(config);

    let profile;
    try {
      profile = await saml.validatePostResponseAsync(req.body);
    } catch (err) {
      app.log.warn({ err, slug: config.slug }, 'SAML ACS validation failed');
      return reply.status(401).send({ error: 'saml_validation_failed', message: 'SAML response validation failed.' });
    }

    const email = profile?.email ?? profile?.nameID;
    if (!email) {
      return reply.status(400).send({ error: 'email_required', message: 'SAML assertion did not include an email address.' });
    }

    let account;
    try {
      account = await jitProvision(email, config);
    } catch (err) {
      if (err?.statusCode && err?.code) {
        return reply.status(err.statusCode).send({ error: err.code, message: err.message });
      }
      throw err;
    }
    if (!account) {
      return reply.status(403).send({ error: 'forbidden', message: 'Email domain is not permitted by this SSO configuration.' });
    }
    const sessionWorkspaceId = await resolveSsoSessionWorkspaceId(config);
    const token = await createSession(account.id, req, sessionWorkspaceId, { authMethod: 'sso' });

    const fallback = `${APP_URL}/auth/sso/${config.slug}/complete`;
    // Standard SAML POST binding carries RelayState in the form body; tests and
    // some SPs pass it as a query parameter, so accept either.
    const redirectTo = safeRedirectTarget(req.query?.RelayState ?? req.body?.RelayState, fallback);
    if (typeof app.setSessionCookie === 'function') app.setSessionCookie(reply, token);
    reply.header('Referrer-Policy', 'no-referrer');
    const code = await issueExchangeCode(account.id, sessionWorkspaceId);
    return reply.code(302).redirect(`${redirectTo}?code=${encodeURIComponent(code)}`);
  });

  app.get('/sso/:slug/oidc/callback', async (req, reply) => {
    const raw = await getConfig(req.params.slug);
    if (!raw || raw.protocol !== 'oidc') return reply.status(404).send({ error: 'not_found' });

    const config = await decryptConfig(raw);
    const state = req.query.state;

    if (!state) return reply.status(400).send({ error: 'missing_state' });

    const stateRow = await SsoOidcState.findOneAndDelete({ state });
    if (!stateRow) return reply.status(400).send({ error: 'invalid_state' });

    if (Date.now() - new Date(stateRow.createdAt).getTime() > SSO_STATE_TTL_MS) {
      return reply.status(400).send({ error: 'state_expired' });
    }

    const oidcConfig = await getOidcConfiguration(config.oidcIssuer, config.oidcClientId, config.oidcClientSecret);

    const callbackUrl = new URL(`${APP_URL}/auth/sso/${config.slug}/oidc/callback`);
    for (const key of ['code', 'state', 'iss']) {
      if (req.query[key] != null) callbackUrl.searchParams.set(key, String(req.query[key]));
    }

    let tokenSet;
    try {
      // expectedState + pkceCodeVerifier are verified by the library; the state
      // row was already consumed atomically above.
      tokenSet = await authorizationCodeGrant(oidcConfig, callbackUrl, {
        expectedState: state,
        pkceCodeVerifier: stateRow.codeVerifier,
      });
    } catch (err) {
      app.log.warn({ err, slug: config.slug }, 'OIDC callback failed');
      return reply.status(401).send({ error: 'oidc_callback_failed', message: 'OIDC token exchange failed.' });
    }

    const userinfo = await fetchUserInfo(oidcConfig, tokenSet.access_token, skipSubjectCheck);
    const email = userinfo.email;
    if (!email) {
      return reply.status(400).send({ error: 'email_required', message: 'OIDC provider did not return an email address.' });
    }
    if (userinfo.email_verified !== true) {
      return reply.status(403).send({ error: 'email_not_verified', message: 'OIDC email must be verified.' });
    }

    let account;
    try {
      account = await jitProvision(email, config, { emailVerified: userinfo.email_verified });
    } catch (err) {
      if (err?.statusCode && err?.code) {
        return reply.status(err.statusCode).send({ error: err.code, message: err.message });
      }
      throw err;
    }
    if (!account) {
      return reply.status(403).send({ error: 'forbidden', message: 'Email domain is not permitted by this SSO configuration.' });
    }
    const sessionWorkspaceId = await resolveSsoSessionWorkspaceId(config);
    const token = await createSession(account.id, req, sessionWorkspaceId, { authMethod: 'sso' });

    const redirectTo = `${APP_URL}/auth/sso/${config.slug}/complete`;
    if (typeof app.setSessionCookie === 'function') app.setSessionCookie(reply, token);
    reply.header('Referrer-Policy', 'no-referrer');
    const code = await issueExchangeCode(account.id, sessionWorkspaceId);
    return reply.code(302).redirect(`${redirectTo}?code=${encodeURIComponent(code)}`);
  });

  app.get('/sso/:slug/complete', {
    config: {
      security: { public: true },
      rateLimit: { max: 60, timeWindow: '1 minute' },
    },
  }, async (req, reply) => {
    const code = req.query?.code;
    if (typeof code !== 'string' || !/^[A-Za-z0-9_-]{16,512}$/.test(code)) {
      return reply.status(400).send({ error: 'invalid_code' });
    }
    const target = `beaver-notes://sso-complete?code=${encodeURIComponent(code)}`;
    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="refresh" content="0;url=${target}">
  <title>Open Beaver Notes</title>
</head>
<body>
  <p>Opening Beaver Notes…</p>
  <p><a href="${target}">Open Beaver Notes</a></p>
</body>
</html>`;
    return reply.type('text/html; charset=utf-8').send(html);
  });

  app.post('/sso/exchange', {
    config: {
      security: { public: true },
      rateLimit: { max: 30, timeWindow: '1 minute' },
    },
  }, async (req, reply) => {
    const code = req.body?.code;
    if (typeof code !== 'string' || code.length < 16) {
      return reply.status(400).send({ error: 'invalid_code' });
    }
    const { hashSessionId } = require('../lib/crypto');
    const { getDb } = require('../db');
    const redeemed = await getDb().query(
      'DELETE FROM ws_tickets WHERE id_hash = $1 AND expires_at > NOW() AND role IS NULL RETURNING account_id, workspace_id',
      [hashSessionId(`sso-exchange:${code}`)]
    );
    if (redeemed.rowCount === 0) {
      return reply.status(401).send({ error: 'invalid_code', message: 'Exchange code is invalid or expired.' });
    }
    const accountId = redeemed.rows[0].account_id;
    const workspaceId = redeemed.rows[0].workspace_id ?? null;
    if (await isAccountPendingDeletion(accountId)) return pendingDeletionReply(reply);
    const token = await createSession(accountId, req, workspaceId, { authMethod: 'sso' });
    const refreshToken = await createRefreshToken(accountId, token, req, null, {
      authMethod: 'sso',
      workspaceId,
    });
    return reply.send({ token, sessionToken: token, refreshToken });
  });
}

module.exports = ssoRoutes;

'use strict';

const { SsoConfig, Workspace, WorkspaceMember } = require('../models');
const { requireOrgPermission } = require('../middleware/org');
const mlkem = require('../lib/mlkem');
const { isEnterpriseMode } = require('../lib/license');
const { resolvePlanForAccount } = require('../lib/plans');
const { resolvePublicAddresses } = require('../lib/ssrf');
const { isPlainObject } = require('../lib/values');

// SC-3-05: the literal check is a cheap first pass; the configured issuer must
// also resolve to public addresses, so a hostname that rebinds to a
// private/link-local IP is refused at creation time (the fetch-time guard in
// sso.js re-checks every request, so a later rebind still fails closed).
async function validateOidcIssuer(value) {
  if (value == null || value === '') return null;
  if (typeof value !== 'string') return 'oidcIssuer must be a URL string.';
  if (value.length > 2048) return 'oidcIssuer too long.';
  let u;
  try { u = new URL(value); } catch { return 'oidcIssuer must be an absolute URL.'; }
  const isLoopback = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '::1';
  const allowHttpLoopback = process.env.NODE_ENV !== 'production' && isLoopback;
  if (u.protocol !== 'https:' && !(allowHttpLoopback && u.protocol === 'http:')) return 'oidcIssuer must use https.';
  if (!u.hostname) return 'oidcIssuer must include a hostname.';
  if (isLoopback) {
    if (!allowHttpLoopback) return 'oidcIssuer host is not allowed.';
    return null;
  }
  try {
    await resolvePublicAddresses(u.hostname);
  } catch (err) {
    return `oidcIssuer host is not allowed: ${err.message}`;
  }
  return null;
}

const BODY_LIMIT = parseInt(process.env.ADMIN_BODY_LIMIT_BYTES ?? '4096', 10);

const rateLimit = {
  config: {
    security: { public: false },
    rateLimit: {
      max: parseInt(process.env.ADMIN_RATE_LIMIT_PER_MINUTE ?? '30', 10),
      timeWindow: '1 minute',
    },
  },
  bodyLimit: BODY_LIMIT,
};

async function requirePlanAndOwner(app, req, reply, workspaceId) {
  const ws = await Workspace.findById(workspaceId, { nameEncrypted: 1, orgId: 1 }).lean();
  if (!ws) {
    return reply.status(404).send({ error: 'not_found', message: 'Workspace not found.' });
  }

  if (!isEnterpriseMode()) {
    const { Subscription, OrgSubscription } = require('../models');
    const sub = await Subscription.findOne({ accountId: req.userId }).lean();
    const orgSub = ws.orgId ? await OrgSubscription.findOne({ orgId: ws.orgId }).lean() : null;
    const effectivePlan = resolvePlanForAccount({ orgSub, sub });
    if (!effectivePlan || (effectivePlan !== 'team' && effectivePlan !== 'enterprise')) {
      return reply.status(403).send({ error: 'forbidden', message: 'SSO requires a Team or Enterprise plan.' });
    }
  }

  const membership = await WorkspaceMember.findOne({ workspaceId, accountId: req.userId }).lean();
  if (!membership || membership.role !== 'owner') {
    return reply.status(403).send({ error: 'forbidden', message: 'Workspace owner access required.' });
  }

  return { ws };
}

async function requireOrgSsoPlan(req, reply, orgId) {
  if (isEnterpriseMode()) return true;
  const { OrgSubscription } = require('../models');
  const orgSub = await OrgSubscription.findOne({ orgId }).lean();
  const plan = orgSub?.plan || 'free';
  if (plan !== 'team' && plan !== 'enterprise') {
    reply.status(403).send({ error: 'forbidden', message: 'SSO requires a Team or Enterprise plan.' });
    return false;
  }
  return true;
}

async function encryptConfigFields(data) {
  const out = { ...data };
  if (out.idpCert && typeof out.idpCert === 'string') {
    out.idpCertSealed = await mlkem.encryptMetadata(out.idpCert);
    delete out.idpCert;
  }
  if (out.spPrivateKey && typeof out.spPrivateKey === 'string') {
    out.spPrivateKeySealed = await mlkem.encryptMetadata(out.spPrivateKey);
    delete out.spPrivateKey;
  }
  if (out.oidcClientSecret && typeof out.oidcClientSecret === 'string') {
    out.oidcClientSecretSealed = await mlkem.encryptMetadata(out.oidcClientSecret);
    delete out.oidcClientSecret;
  }
  return out;
}

function sanitizeConfig(raw) {
  // Explicit allowlist: spreading a model Doc would expose _origData and the
  // sealed credential columns. Secrets never leave this route.
  return {
    id: raw.id,
    workspaceId: raw.workspaceId ?? null,
    orgId: raw.orgId ?? null,
    protocol: raw.protocol,
    slug: raw.slug,
    idpEntityId: raw.idpEntityId ?? null,
    idpSsoUrl: raw.idpSsoUrl ?? null,
    oidcIssuer: raw.oidcIssuer ?? null,
    oidcClientId: raw.oidcClientId ?? null,
    spCert: raw.spCert ?? null,
    allowedEmailDomains: raw.allowedEmailDomains ?? null,
    createdAt: raw.createdAt ?? null,
    hasIdpCert: Boolean(raw.idpCertSealed ?? raw.idpCert),
    hasSpPrivateKey: Boolean(raw.spPrivateKeySealed ?? raw.spPrivateKey),
    hasOidcClientSecret: Boolean(raw.oidcClientSecretSealed ?? raw.oidcClientSecret),
  };
}

function isUniqueViolation(err) {
  return err?.code === '23505' || /unique|duplicate/i.test(String(err?.message ?? err ?? ''));
}

const PROTOCOLS = new Set(['saml', 'oidc']);
const MAX_SECRET_LENGTH = 32768;
const MAX_TEXT_LENGTH = 2048;
const MAX_DOMAINS = 50;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\x00-\x1F\x7F]/;

function normalizeNullableString(value, name, max = MAX_TEXT_LENGTH) {
  if (value === null) return { value: null };
  if (typeof value !== 'string') return { error: `${name} must be a string or null.` };
  const trimmed = value.trim();
  if (!trimmed) return { value: null };
  if (trimmed.length > max) return { error: `${name} is too long.` };
  if (CONTROL_CHARS.test(trimmed)) return { error: `${name} must not contain control characters.` };
  return { value: trimmed };
}

function normalizeSecret(value, name) {
  if (value === null) return { value: null };
  if (typeof value !== 'string') return { error: `${name} must be a string or null.` };
  if (!value.trim()) return { value: null };
  if (value.length > MAX_SECRET_LENGTH) return { error: `${name} is too long.` };
  return { value };
}

function normalizeUrlString(value, name) {
  const norm = normalizeNullableString(value, name);
  if (norm.error || norm.value === null) return norm;
  let parsed;
  try { parsed = new URL(norm.value); } catch { return { error: `${name} must be an absolute URL.` }; }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { error: `${name} must use http or https.` };
  }
  return norm;
}

function normalizeAllowedEmailDomains(value) {
  if (value === null) return { value: null };
  if (typeof value !== 'string') return { error: 'allowedEmailDomains must be a string or null.' };
  if (value.length > MAX_TEXT_LENGTH) return { error: 'allowedEmailDomains is too long.' };
  if (CONTROL_CHARS.test(value)) return { error: 'allowedEmailDomains must not contain control characters.' };
  const rawTokens = value.split(',').map((s) => s.trim().toLowerCase());
  const tokens = rawTokens.filter(Boolean);
  if (tokens.length === 0) return { value: null };
  if (rawTokens.some((token) => token === '')) {
    return { error: 'allowedEmailDomains must be a comma-separated list of domains.' };
  }
  if (tokens.length > MAX_DOMAINS) return { error: `allowedEmailDomains may contain at most ${MAX_DOMAINS} domains.` };
  const unique = [];
  for (const token of tokens) {
    if (!DOMAIN_RE.test(token)) return { error: `Invalid allowed email domain: ${token.slice(0, 64)}` };
    if (!unique.includes(token)) unique.push(token);
  }
  return { value: unique.join(',') };
}

function validateSlug(value) {
  if (typeof value !== 'string' || !/^[a-z0-9-]{1,64}$/.test(value)) {
    return 'slug must contain only lowercase letters, numbers, and hyphens (1-64 chars).';
  }
  return null;
}

async function normalizeConfigInput(body) {
  if (!isPlainObject(body)) return { error: 'Request body must be an object.' };
  const values = {};
  if (body.idpEntityId !== undefined) {
    const norm = normalizeNullableString(body.idpEntityId, 'idpEntityId');
    if (norm.error) return { error: norm.error };
    values.idpEntityId = norm.value;
  }
  if (body.spCert !== undefined) {
    const norm = normalizeSecret(body.spCert, 'spCert');
    if (norm.error) return { error: norm.error };
    values.spCert = norm.value;
  }
  if (body.idpSsoUrl !== undefined) {
    const norm = normalizeUrlString(body.idpSsoUrl, 'idpSsoUrl');
    if (norm.error) return { error: norm.error };
    values.idpSsoUrl = norm.value;
  }
  if (body.oidcClientId !== undefined) {
    const norm = normalizeNullableString(body.oidcClientId, 'oidcClientId', 512);
    if (norm.error) return { error: norm.error };
    values.oidcClientId = norm.value;
  }
  if (body.oidcIssuer !== undefined) {
    if (body.oidcIssuer === null) {
      values.oidcIssuer = null;
    } else if (typeof body.oidcIssuer === 'string' && !body.oidcIssuer.trim()) {
      values.oidcIssuer = null;
    } else {
      const candidate = typeof body.oidcIssuer === 'string' ? body.oidcIssuer.trim() : body.oidcIssuer;
      const oidcErr = await validateOidcIssuer(candidate);
      if (oidcErr) return { error: oidcErr };
      values.oidcIssuer = candidate;
    }
  }
  if (body.allowedEmailDomains !== undefined) {
    const norm = normalizeAllowedEmailDomains(body.allowedEmailDomains);
    if (norm.error) return { error: norm.error };
    values.allowedEmailDomains = norm.value;
  }
  for (const secret of ['idpCert', 'spPrivateKey', 'oidcClientSecret']) {
    if (body[secret] === undefined) continue;
    const norm = normalizeSecret(body[secret], secret);
    if (norm.error) return { error: norm.error };
    values[secret] = norm.value;
  }
  return { values };
}

function requiredFieldFor(protocol, state) {
  if (protocol === 'saml') {
    if (!state.idpSsoUrl) return 'idpSsoUrl';
    if (!state.idpCert) return 'idpCert';
    return null;
  }
  if (protocol === 'oidc') {
    if (!state.oidcIssuer) return 'oidcIssuer';
    if (!state.oidcClientId) return 'oidcClientId';
    if (!state.oidcClientSecret) return 'oidcClientSecret';
    return null;
  }
  return 'protocol';
}

async function validateCreateBody(body) {
  if (!isPlainObject(body)) return { error: 'Request body must be an object.' };
  const { protocol, slug } = body;
  if (!protocol || !slug) return { error: 'protocol and slug are required.' };
  if (typeof protocol !== 'string' || !PROTOCOLS.has(protocol)) {
    return { error: 'protocol must be "saml" or "oidc".' };
  }
  const slugErr = validateSlug(slug);
  if (slugErr) return { error: slugErr };
  const normalized = await normalizeConfigInput(body);
  if (normalized.error) return { error: normalized.error };
  const values = normalized.values;
  const missing = requiredFieldFor(protocol, {
    idpSsoUrl: values.idpSsoUrl ?? null,
    idpCert: values.idpCert ?? null,
    oidcIssuer: values.oidcIssuer ?? null,
    oidcClientId: values.oidcClientId ?? null,
    oidcClientSecret: values.oidcClientSecret ?? null,
  });
  if (missing) return { error: `${missing} is required for ${protocol.toUpperCase()}.` };
  return {
    fields: {
      protocol,
      slug,
      idpEntityId: values.idpEntityId,
      idpSsoUrl: values.idpSsoUrl,
      idpCert: values.idpCert,
      oidcIssuer: values.oidcIssuer,
      oidcClientId: values.oidcClientId,
      oidcClientSecret: values.oidcClientSecret,
      spCert: values.spCert,
      spPrivateKey: values.spPrivateKey,
      allowedEmailDomains: values.allowedEmailDomains,
    },
  };
}

async function buildUpdateFields(config, body) {
  if (!isPlainObject(body)) {
    return { status: 400, error: 'bad_request', message: 'Request body must be an object.' };
  }
  const normalized = await normalizeConfigInput(body);
  if (normalized.error) {
    return { status: 400, error: 'bad_request', message: normalized.error };
  }
  const values = normalized.values;
  const update = {};

  if (body.protocol !== undefined) {
    if (typeof body.protocol !== 'string' || !PROTOCOLS.has(body.protocol)) {
      return { status: 400, error: 'bad_request', message: 'protocol must be "saml" or "oidc".' };
    }
    update.protocol = body.protocol;
  }
  if (body.slug !== undefined) {
    const slugErr = validateSlug(body.slug);
    if (slugErr) return { status: 400, error: 'bad_request', message: slugErr };
    if (body.slug !== config.slug) {
      const dup = await SsoConfig.findOne({ slug: body.slug }).lean();
      if (dup) return { status: 409, error: 'conflict', message: 'A SSO config with this slug already exists.' };
      update.slug = body.slug;
    }
  }

  for (const field of ['idpEntityId', 'idpSsoUrl', 'oidcIssuer', 'oidcClientId', 'spCert', 'allowedEmailDomains']) {
    if (Object.prototype.hasOwnProperty.call(values, field)) update[field] = values[field];
  }
  const secretColumns = {
    idpCert: 'idpCertSealed',
    spPrivateKey: 'spPrivateKeySealed',
    oidcClientSecret: 'oidcClientSecretSealed',
  };
  for (const [field, column] of Object.entries(secretColumns)) {
    if (!Object.prototype.hasOwnProperty.call(values, field)) continue;
    const value = values[field];
    update[column] = value === null ? null : await mlkem.encryptMetadata(value);
  }

  const nextProtocol = update.protocol ?? config.protocol;
  const missing = requiredFieldFor(nextProtocol, {
    idpSsoUrl: Object.prototype.hasOwnProperty.call(values, 'idpSsoUrl') ? values.idpSsoUrl : config.idpSsoUrl,
    idpCert: Object.prototype.hasOwnProperty.call(values, 'idpCert') ? Boolean(values.idpCert) : Boolean(config.idpCertSealed ?? config.idpCert),
    oidcIssuer: Object.prototype.hasOwnProperty.call(values, 'oidcIssuer') ? values.oidcIssuer : config.oidcIssuer,
    oidcClientId: Object.prototype.hasOwnProperty.call(values, 'oidcClientId') ? values.oidcClientId : config.oidcClientId,
    oidcClientSecret: Object.prototype.hasOwnProperty.call(values, 'oidcClientSecret') ? Boolean(values.oidcClientSecret) : Boolean(config.oidcClientSecretSealed ?? config.oidcClientSecret),
  });
  if (missing) {
    return { status: 400, error: 'bad_request', message: `${missing} is required for ${String(nextProtocol).toUpperCase()}.` };
  }
  return { update };
}

async function ssoAdminRoutes(app) {
  await app.register(require('../middleware/auth'));

  const protect = { preHandler: [app.authenticate] };
  const orgAdmin = { preHandler: [app.authenticate, requireOrgPermission('sso.manage')] };

  app.get('/workspaces/:id/sso', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const ownerCheck = await requirePlanAndOwner(app, req, reply, req.params.id);
    if (!ownerCheck) return;

    const configs = await SsoConfig.find({ workspaceId: req.params.id }).lean();
    return { configs: configs.map(sanitizeConfig) };
  });

  app.post('/workspaces/:id/sso', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const ownerCheck = await requirePlanAndOwner(app, req, reply, req.params.id);
    if (!ownerCheck) return;

    const checked = await validateCreateBody(req.body);
    if (checked.error) return reply.status(400).send({ error: 'bad_request', message: checked.error });
    const { protocol, slug, idpEntityId, idpSsoUrl, idpCert, oidcIssuer, oidcClientId, oidcClientSecret, spCert, spPrivateKey, allowedEmailDomains } = checked.fields;

    const existing = await SsoConfig.findOne({ slug }).lean();
    if (existing) {
      return reply.status(409).send({ error: 'conflict', message: 'A SSO config with this slug already exists.' });
    }

    const encrypted = await encryptConfigFields({ idpCert, spPrivateKey, oidcClientSecret });

    let config;
    try {
      config = await SsoConfig.create({
        workspaceId: req.params.id,
        protocol,
        slug,
        idpEntityId: idpEntityId || null,
        idpSsoUrl: idpSsoUrl || null,
        idpCertSealed: encrypted.idpCertSealed || null,
        oidcIssuer: oidcIssuer || null,
        oidcClientId: oidcClientId || null,
        oidcClientSecretSealed: encrypted.oidcClientSecretSealed || null,
        spCert: spCert || null,
        spPrivateKeySealed: encrypted.spPrivateKeySealed || null,
        allowedEmailDomains: allowedEmailDomains || null,
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        return reply.status(409).send({ error: 'conflict', message: 'A SSO config with this slug already exists.' });
      }
      throw err;
    }

    return reply.status(201).send({ config: sanitizeConfig(config) });
  });

  app.get('/workspaces/:id/sso/:configId', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const ownerCheck = await requirePlanAndOwner(app, req, reply, req.params.id);
    if (!ownerCheck) return;

    const config = await SsoConfig.findOne({ id: req.params.configId, workspaceId: req.params.id }).lean();
    if (!config) {
      return reply.status(404).send({ error: 'not_found', message: 'SSO config not found.' });
    }

    return { config: sanitizeConfig(config) };
  });

  app.patch('/workspaces/:id/sso/:configId', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const ownerCheck = await requirePlanAndOwner(app, req, reply, req.params.id);
    if (!ownerCheck) return;

    const config = await SsoConfig.findOne({ id: req.params.configId, workspaceId: req.params.id }).lean();
    if (!config) {
      return reply.status(404).send({ error: 'not_found', message: 'SSO config not found.' });
    }

    const built = await buildUpdateFields(config, req.body);
    if (built.error) return reply.status(built.status).send({ error: built.error, message: built.message });

    let updated;
    try {
      updated = await SsoConfig.findOneAndUpdate(
        { id: req.params.configId },
        { $set: built.update },
        { new: true },
      );
    } catch (err) {
      if (isUniqueViolation(err)) {
        return reply.status(409).send({ error: 'conflict', message: 'A SSO config with this slug already exists.' });
      }
      throw err;
    }
    if (!updated) return reply.status(404).send({ error: 'not_found', message: 'SSO config not found.' });

    return { config: sanitizeConfig(updated) };
  });

  app.delete('/workspaces/:id/sso/:configId', {
    ...rateLimit,
    ...protect,
  }, async (req, reply) => {
    const ownerCheck = await requirePlanAndOwner(app, req, reply, req.params.id);
    if (!ownerCheck) return;

    const config = await SsoConfig.findOne({ id: req.params.configId, workspaceId: req.params.id }).lean();
    if (!config) {
      return reply.status(404).send({ error: 'not_found', message: 'SSO config not found.' });
    }

    await SsoConfig.deleteOne({ id: req.params.configId });
    return { success: true };
  });

  // Organisation-scoped SSO configs: org owner OR admin, Team/Enterprise org
  // plan. workspaceId is null and orgId identifies the org; JIT joins the org
  // and its default/first workspace.
  app.get('/organizations/:id/sso', {
    ...rateLimit,
    ...orgAdmin,
  }, async (req, reply) => {
    if (!await requireOrgSsoPlan(req, reply, req.orgId)) return;

    const configs = await SsoConfig.find({ orgId: req.orgId }).lean();
    return { configs: configs.map(sanitizeConfig) };
  });

  app.post('/organizations/:id/sso', {
    ...rateLimit,
    ...orgAdmin,
  }, async (req, reply) => {
    if (!await requireOrgSsoPlan(req, reply, req.orgId)) return;

    const checked = await validateCreateBody(req.body);
    if (checked.error) return reply.status(400).send({ error: 'bad_request', message: checked.error });
    const { protocol, slug, idpEntityId, idpSsoUrl, idpCert, oidcIssuer, oidcClientId, oidcClientSecret, spCert, spPrivateKey, allowedEmailDomains } = checked.fields;

    const existing = await SsoConfig.findOne({ slug }).lean();
    if (existing) {
      return reply.status(409).send({ error: 'conflict', message: 'A SSO config with this slug already exists.' });
    }

    const encrypted = await encryptConfigFields({ idpCert, spPrivateKey, oidcClientSecret });

    let config;
    try {
      config = await SsoConfig.create({
        workspaceId: null,
        orgId: req.orgId,
        protocol,
        slug,
        idpEntityId: idpEntityId || null,
        idpSsoUrl: idpSsoUrl || null,
        idpCertSealed: encrypted.idpCertSealed || null,
        oidcIssuer: oidcIssuer || null,
        oidcClientId: oidcClientId || null,
        oidcClientSecretSealed: encrypted.oidcClientSecretSealed || null,
        spCert: spCert || null,
        spPrivateKeySealed: encrypted.spPrivateKeySealed || null,
        allowedEmailDomains: allowedEmailDomains || null,
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        return reply.status(409).send({ error: 'conflict', message: 'A SSO config with this slug already exists.' });
      }
      throw err;
    }

    return reply.status(201).send({ config: sanitizeConfig(config) });
  });

  app.get('/organizations/:id/sso/:configId', {
    ...rateLimit,
    ...orgAdmin,
  }, async (req, reply) => {
    if (!await requireOrgSsoPlan(req, reply, req.orgId)) return;

    const config = await SsoConfig.findOne({ id: req.params.configId, orgId: req.orgId }).lean();
    if (!config) {
      return reply.status(404).send({ error: 'not_found', message: 'SSO config not found.' });
    }
    return { config: sanitizeConfig(config) };
  });

  app.patch('/organizations/:id/sso/:configId', {
    ...rateLimit,
    ...orgAdmin,
  }, async (req, reply) => {
    if (!await requireOrgSsoPlan(req, reply, req.orgId)) return;

    const config = await SsoConfig.findOne({ id: req.params.configId, orgId: req.orgId }).lean();
    if (!config) {
      return reply.status(404).send({ error: 'not_found', message: 'SSO config not found.' });
    }

    const built = await buildUpdateFields(config, req.body);
    if (built.error) return reply.status(built.status).send({ error: built.error, message: built.message });

    let updated;
    try {
      updated = await SsoConfig.findOneAndUpdate(
        { id: req.params.configId, orgId: req.orgId },
        { $set: built.update },
        { new: true },
      );
    } catch (err) {
      if (isUniqueViolation(err)) {
        return reply.status(409).send({ error: 'conflict', message: 'A SSO config with this slug already exists.' });
      }
      throw err;
    }
    if (!updated) return reply.status(404).send({ error: 'not_found', message: 'SSO config not found.' });

    return { config: sanitizeConfig(updated) };
  });

  app.delete('/organizations/:id/sso/:configId', {
    ...rateLimit,
    ...orgAdmin,
  }, async (req, reply) => {
    if (!await requireOrgSsoPlan(req, reply, req.orgId)) return;

    const config = await SsoConfig.findOne({ id: req.params.configId, orgId: req.orgId }).lean();
    if (!config) {
      return reply.status(404).send({ error: 'not_found', message: 'SSO config not found.' });
    }

    await SsoConfig.deleteOne({ id: req.params.configId, orgId: req.orgId });
    return { success: true };
  });
}

module.exports = ssoAdminRoutes;

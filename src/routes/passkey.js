'use strict';

const { z } = require('zod');
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require('@simplewebauthn/server');

const { Account, Credential, Subscription, WebAuthnChallenge } = require('../models');
const mlkem = require('../lib/mlkem');
const { createSession, createRefreshToken, setSessionCookieIfAvailable, validateSession } = require('../middleware/auth');
const { createEmailHash } = require('../lib/crypto');
const { validatePublicKey } = require('../lib/recipient-wrap');
const { createSignupAccount } = require('../lib/account-workspace-lifecycle');
const { isEnterpriseMode } = require('../lib/license');
const { accountRequiresSso, ssoRequired } = require('../lib/policy');
const { isAccountPendingDeletion, pendingDeletionReply } = require('../lib/account-lifecycle');

async function isAuthenticatedAs(req, accountId) {
  let rawId = null;
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) rawId = authHeader.slice(7);
  if (!rawId && req.cookies?.bsession) rawId = req.cookies.bsession;
  if (!rawId) return false;
  const result = await validateSession(rawId);
  return result && result.userId === accountId;
}

const AUTH_BODY_LIMIT_BYTES = parseInt(process.env.AUTH_BODY_LIMIT_BYTES ?? '16384', 10);

const RP_ID = process.env.WEBAUTHN_RPID;
const RP_ORIGIN = process.env.WEBAUTHN_ORIGIN;
const RP_NAME = process.env.WEBAUTHN_RP_NAME ?? 'Beaver Sync';

if (process.env.NODE_ENV === 'production') {
  if (!RP_ID) {
    console.error('WEBAUTHN_RPID is required in production');
    process.exit(1);
  }
  if (!RP_ORIGIN) {
    console.error('WEBAUTHN_ORIGIN is required in production');
    process.exit(1);
  }
}

const BeginRegisterSchema = z.object({
  email: z.string().email('Invalid email address').max(254),
  deviceLabel: z.string().min(1).max(128),
});

const CompleteRegisterSchema = z.object({
  email: z.string().email('Invalid email address').max(254),
  deviceLabel: z.string().min(1).max(128).optional(),
  kemPublicKey: z.string().max(4096).optional(),
  workspaceId: z.string().regex(/^[a-zA-Z0-9_-]{1,256}$/).optional(),
  registrationResponse: z.object({}).passthrough(),
});

const BeginLoginSchema = z.object({
  email: z.string().email('Invalid email address').max(254),
});

const CompleteLoginSchema = z.object({
  email: z.string().email('Invalid email address').max(254),
  authenticationResponse: z.object({}).passthrough(),
});

function normalizeEmail(input) {
  return String(input || '').trim().toLowerCase();
}

async function passkeyRoutes(app) {
  const authRateLimit = {
    config: {
      security: {
        allowedContentTypes: ['application/json'],
        maxContentLength: AUTH_BODY_LIMIT_BYTES,
      },
      rateLimit: {
        max: parseInt(process.env.AUTH_RATE_LIMIT_PER_MINUTE ?? '5', 10),
        timeWindow: '1 minute',
      },
    },
    bodyLimit: AUTH_BODY_LIMIT_BYTES,
  };

  app.post('/passkey/register/begin', authRateLimit, async (req, reply) => {
    const parsed = BeginRegisterSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    }

    const email = normalizeEmail(parsed.data.email);
    const emailHash = createEmailHash(email);
    const deviceLabel = String(parsed.data.deviceLabel).slice(0, 128);

    // SC-3-04: begin must not bind an account to an email nobody has proven
    // they control — that is what let an anonymous caller permanently lock a
    // victim out of /auth/register (409 forever, and no password reset since
    // emailSealed stays null). The account row is created at complete, after
    // the WebAuthn ceremony verifies. For an existing account the caller does
    // not control, the response is the same options shape as the unknown-email
    // path (no enumeration); complete will refuse it.
    const account = await Account.findOne({ emailHmac: emailHash });
    if (account && !(await isAuthenticatedAs(req, account.id))) {
      app.recordSecurityEvent(req, 'passkey_register_rejected_existing_account', { emailHash });
      const decoy = await generateRegistrationOptions({
        rpName: RP_NAME,
        rpID: RP_ID ?? 'localhost',
        userID: Buffer.from(require('crypto').randomUUID(), 'utf8'),
        userName: email,
        userDisplayName: deviceLabel,
        attestationType: 'none',
        authenticatorSelection: {
          residentKey: 'preferred',
          userVerification: 'preferred',
        },
      });
      const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
      // Round-1 (review of SC-3-04): the decoy is stored under a namespaced
      // key, never the account's real emailHmac slot. complete consumes its
      // challenge with findOneAndDelete({ emailHmac }), so a decoy sharing the
      // slot could consume (or be consumed instead of) the victim's live
      // challenge and poison a legitimate ceremony. The namespaced value
      // cannot collide with a validated email (zod's email grammar has no
      // ':'), and complete only ever looks up the real key, so decoy rows are
      // unreachable from it.
      await WebAuthnChallenge.create({
        emailHmac: createEmailHash(`passkey-decoy:${email}`),
        challenge: decoy.challenge,
        expiresAt,
      });
      return reply.send(decoy);
    }

    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: RP_ID ?? 'localhost',
      userID: Buffer.from((account?.id ?? require('crypto').randomUUID()), 'utf8'),
      userName: email,
      userDisplayName: deviceLabel,
      attestationType: 'none',
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'preferred',
      },
    });

    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    await WebAuthnChallenge.create({ emailHmac: emailHash, challenge: options.challenge, expiresAt });

    return reply.send(options);
  });

  app.post('/passkey/register/complete', authRateLimit, async (req, reply) => {
    const parsed = CompleteRegisterSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    }

    const email = normalizeEmail(parsed.data.email);
    const emailHash = createEmailHash(email);
    const { registrationResponse } = parsed.data;

    const challengeDoc = await WebAuthnChallenge.findOneAndDelete({
      emailHmac: emailHash,
      expiresAt: { $gt: new Date() },
    });
    if (!challengeDoc) {
      app.recordSecurityEvent(req, 'passkey_expired_challenge', { emailHash });
      return reply.status(400).send({ error: 'challenge_expired', message: 'Challenge expired or not found.' });
    }

    const account = await Account.findOne({ emailHmac: emailHash });

    // SC-3-04: existing accounts always require an authenticated caller to add
    // a credential — takeover protection, unchanged. The old isBrandNew window
    // (no credentials + account younger than 60s) is gone: accounts are no
    // longer created at begin, so there is no legitimate unauthenticated
    // completion path left to support and the window was a squat race.
    if (account && !(await isAuthenticatedAs(req, account.id))) {
      app.recordSecurityEvent(req, 'passkey_register_rejected_existing_account_complete', { emailHash });
      return reply.status(403).send({
        error: 'forbidden',
        message: 'An account with this email already exists. Please sign in to add a passkey.',
      });
    }
    if (account && await accountRequiresSso(account.id)) {
      app.recordSecurityEvent(req, 'passkey_register_sso_required', { userId: account.id });
      return ssoRequired(reply);
    }

    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response: registrationResponse,
        expectedChallenge: challengeDoc.challenge,
        expectedOrigin: RP_ORIGIN ?? 'http://localhost:3000',
        expectedRPID: RP_ID ?? 'localhost',
      });
    } catch (err) {
      app.recordSecurityEvent(req, 'passkey_registration_failure', { emailHash, reason: err.message });
      return reply.status(400).send({ error: 'registration_failed', message: err.message });
    }

    if (!verification.verified || !verification.registrationInfo) {
      app.recordSecurityEvent(req, 'passkey_registration_failure', { emailHash });
      return reply.status(400).send({ error: 'registration_failed', message: 'Registration verification failed.' });
    }

    const { credential } = verification.registrationInfo;
    const deviceLabel = String(parsed.data.deviceLabel ?? 'Unknown Device').slice(0, 128);

    let accountId;
    let kdfSalt;
    let signup = null;
    if (!account) {
      const kemPublicKey = parsed.data.kemPublicKey;
      const deviceId = req.headers['x-device-id'];
      if (!validatePublicKey(kemPublicKey)) {
        return reply.status(400).send({ error: 'validation_error', message: 'A valid kemPublicKey is required for signup.' });
      }
      if (typeof deviceId !== 'string' || !deviceId.trim() || deviceId.length > 255) {
        return reply.status(400).send({ error: 'validation_error', message: 'X-Device-Id header is required for signup.' });
      }

      // The account row is only bound after WebAuthn verification. Account,
      // credential, subscription, workspace, membership, sync state, and the
      // signing device's envelope are committed as one lifecycle transaction.
      kdfSalt = require('crypto').randomBytes(32).toString('hex');
      const plan = isEnterpriseMode() ? 'enterprise' : 'free';
      try {
        signup = await createSignupAccount({
          accountId: require('crypto').randomUUID(),
          emailHash,
          emailSealed: await mlkem.encryptMetadata(email),
          passwordHash: null,
          kdfSalt,
          kemPublicKey,
          deviceId: deviceId.trim(),
          plan,
          workspaceId: parsed.data.workspaceId,
          credential: {
            credentialId: credential.id,
            publicKey: Buffer.from(credential.publicKey).toString('base64url'),
            signCount: credential.counter ?? 0,
            deviceLabel,
          },
        });
      } catch (err) {
        if (err.code === '23505') {
          return reply.status(409).send({ error: 'registration_failed', message: 'Unable to create Beaver Account with those details.' });
        }
        throw err;
      }
      accountId = signup.account.id;
      kdfSalt = signup.account.kdfSalt;
    } else {
      accountId = account.id;
      kdfSalt = account.kdfSalt ?? null;
      await Credential.create({
        accountId,
        credentialId: credential.id,
        publicKey: Buffer.from(credential.publicKey).toString('base64url'),
        signCount: credential.counter ?? 0,
        deviceLabel,
      });
    }

    if (await isAccountPendingDeletion(accountId)) return pendingDeletionReply(reply);
    const token = await createSession(accountId, req, null, { authMethod: 'passkey' });
    const refreshToken = await createRefreshToken(accountId, token, req, null, { authMethod: 'passkey' });
    setSessionCookieIfAvailable(app, reply, token);

    return reply.status(201).send({
      // `token` is what the desktop client reads (`performSignIn`); `sessionToken`
      // is kept for existing callers and tests.
      token,
      sessionToken: token,
      refreshToken,
      user: {
        id: accountId,
        emailHash,
        kdfSalt,
        ...(signup ? { kemPublicKey: signup.account.kemPublicKey } : {}),
      },
      ...(signup ? {
        organization: signup.organization,
        workspace: signup.workspace,
      } : {}),
    });
  });

  app.post('/passkey/login/begin', authRateLimit, async (req, reply) => {
    const parsed = BeginLoginSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    }

    const email = normalizeEmail(parsed.data.email);
    const emailHash = createEmailHash(email);
    const account = await Account.findOne({ emailHmac: emailHash });

    if (!account) {
      app.recordSecurityEvent(req, 'passkey_login_unknown_account', { emailHash });
      const decoy = await generateAuthenticationOptions({
        rpID: RP_ID ?? 'localhost',
        allowCredentials: [],
      });
      const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
      // Round-1: same namespacing as the register decoy — this row shares the
      // slot a victim's legitimate passkey SIGNUP would use for the same
      // unknown email, so it must never be consumable by login/complete
      // (whose miss keeps the identical 401 invalid-credentials shape).
      await WebAuthnChallenge.create({
        emailHmac: createEmailHash(`passkey-decoy:${email}`),
        challenge: decoy.challenge,
        expiresAt,
      });
      return reply.send(decoy);
    }

    const credentials = await Credential.find({ accountId: account.id }).lean();
    const allowCredentials = credentials.map((c) => ({
      id: c.credentialId,
      type: 'public-key',
    }));

    const options = await generateAuthenticationOptions({
      rpID: RP_ID ?? 'localhost',
      allowCredentials,
    });

    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    await WebAuthnChallenge.create({ emailHmac: emailHash, challenge: options.challenge, expiresAt });

    return reply.send(options);
  });

  app.post('/passkey/login/complete', authRateLimit, async (req, reply) => {
    const parsed = CompleteLoginSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({ error: 'validation_error', message: parsed.error.errors[0].message });
    }

    const email = normalizeEmail(parsed.data.email);
    const emailHash = createEmailHash(email);
    const { authenticationResponse } = parsed.data;

    const challengeDoc = await WebAuthnChallenge.findOneAndDelete({
      emailHmac: emailHash,
      expiresAt: { $gt: new Date() },
    });
    if (!challengeDoc) {
      app.recordSecurityEvent(req, 'passkey_expired_challenge', { emailHash });
      return reply.status(400).send({ error: 'challenge_expired', message: 'Challenge expired or not found.' });
    }

    const account = await Account.findOne({ emailHmac: emailHash });
    if (!account) {
      return reply.status(401).send({ error: 'invalid_credentials', message: 'Beaver Account not found.' });
    }

    const credentialDoc = await Credential.findOne({
      accountId: account.id,
      credentialId: authenticationResponse.id,
    });

    if (!credentialDoc) {
      app.recordSecurityEvent(req, 'passkey_login_unknown_credential', { emailHash });
      return reply.status(401).send({ error: 'invalid_credentials', message: 'Credential not found.' });
    }

    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response: authenticationResponse,
        expectedChallenge: challengeDoc.challenge,
        expectedOrigin: RP_ORIGIN ?? 'http://localhost:3000',
        expectedRPID: RP_ID ?? 'localhost',
        authenticator: {
          credentialID: credentialDoc.credentialId,
          credentialPublicKey: Buffer.from(credentialDoc.publicKey, 'base64url'),
          counter: credentialDoc.signCount,
        },
      });
    } catch (err) {
      app.recordSecurityEvent(req, 'passkey_login_failure', { emailHash, reason: err.message });
      return reply.status(401).send({ error: 'invalid_credentials', message: err.message });
    }

    if (!verification.verified) {
      app.recordSecurityEvent(req, 'passkey_login_failure', { emailHash });
      return reply.status(401).send({ error: 'invalid_credentials', message: 'Authentication verification failed.' });
    }

    const newCounter = verification.authenticationInfo.newCounter;
    if (newCounter <= credentialDoc.signCount) {
      app.recordSecurityEvent(req, 'passkey_replay_attack', { emailHash, credentialId: credentialDoc.credentialId });
      return reply.status(401).send({ error: 'replay_detected', message: 'Authentication response replay detected.' });
    }
    if (await accountRequiresSso(account.id)) {
      app.recordSecurityEvent(req, 'passkey_login_sso_required', { userId: account.id });
      return ssoRequired(reply);
    }

    credentialDoc.signCount = newCounter;
    await credentialDoc.save();

    if (await isAccountPendingDeletion(account.id)) return pendingDeletionReply(reply);
    const token = await createSession(account.id, req, null, { authMethod: 'passkey' });

    const subscription = await Subscription.findOne(
      { accountId: account.id },
      { plan: 1, status: 1, renewsAt: 1, storageUsedBytes: 1, storageQuotaBytes: 1 }
    ).lean();

    setSessionCookieIfAvailable(app, reply, token);
    const refreshToken = await createRefreshToken(account.id, token, req, null, { authMethod: 'passkey' });
    return reply.send({
      token,
      sessionToken: token,
      refreshToken,
      user: {
        id: account.id,
        emailHash: account.emailHmac,
        kdfSalt: account.kdfSalt,
      },
      subscription: subscription ?? null,
    });
  });
}

module.exports = passkeyRoutes;

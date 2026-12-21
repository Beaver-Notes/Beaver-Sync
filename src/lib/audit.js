'use strict';

const { AuditLog, Account } = require('../models');
const mlkem = require('./mlkem');
const { hashSessionId } = require('./crypto');

function getIpSubnet(req) {
  const ip = req.ip ?? '0.0.0.0';
  if (ip.includes(':')) return ip.includes('::1') ? '::1' : ip.split(':').slice(0, 4).join(':');
  const parts = ip.split('.');
  return parts.slice(0, 3).join('.');
}

function normalizeActorUsername(value) {
  if (typeof value !== 'string') return null;
  const username = value.trim();
  // eslint-disable-next-line no-control-regex
  if (!username || username.length > 50 || /[\x00-\x1F\x7F]/.test(username)) return null;
  return username;
}

function audit(req, action, meta = {}) {
  // Audit writes are off the critical path: defer so they never block the
  // request response (audit runs on every push/commit/login).
  const write = async () => {
    try {
      // Sealed with the existing payload: usernames identify a human in the
      // owner-only UI without exposing emails or adding a schema migration.
      const actorId = req.userId || req.scimActorId || null;
      const actor = actorId
        ? await Account.findById(actorId, { username: 1 }).lean()
        : null;
      const actorUsername = normalizeActorUsername(actor?.username);
      const sealedMeta = actorUsername ? { ...meta, actorUsername } : meta;
      const metadataSealed = Object.keys(sealedMeta).length > 0
        ? await mlkem.encryptMetadata(JSON.stringify(sealedMeta))
        : null;

      await AuditLog.create({
        accountIdHash: hashSessionId(actorId || 'scim'),
        workspaceId: meta.workspaceId ?? null,
        action,
        metadataSealed,
        ipSubnet: getIpSubnet(req),
        createdAt: new Date(),
      });
    } catch (err) {
      req.log?.error?.({ err, action }, 'Audit log write failed');
    }
  };

  setImmediate(write);
}

async function serializeAuditLog(log, onDecryptError) {
  let meta = null;
  if (log.metadataSealed) {
    try {
      const raw = await mlkem.decryptMetadata(log.metadataSealed);
      meta = JSON.parse(raw);
    } catch (err) {
      onDecryptError?.(err);
    }
  }
  const actorUsername = meta && typeof meta === 'object' && !Array.isArray(meta)
    ? normalizeActorUsername(meta.actorUsername)
    : null;
  return {
    ...log,
    metadataSealed: undefined,
    metadata: meta,
    actorUsername,
    actorName: actorUsername,
  };
}

module.exports = { audit, getIpSubnet, serializeAuditLog, normalizeActorUsername };

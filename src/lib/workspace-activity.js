'use strict';

const { Account } = require('../models');
const mlkem = require('./mlkem');
const { normalizeActorUsername } = require('./audit');

const ROLE_LABELS = { owner: 'Owner', admin: 'Admin', editor: 'Editor', viewer: 'Viewer' };

// Everyday workspace lifecycle events. Security/account events (logins, TOTP,
// key envelopes, webhooks) and sync plumbing share audit_logs with the
// enterprise audit log and must stay out of this surface.
const ACTIVITY_ACTIONS = new Set([
  'workspace_created',
  'workspace_renamed',
  'workspace_decorated',
  'workspace_deleted',
  'workspace_policy_updated',
  'member_added',
  'member_joined',
  'member_removed',
  'member_role_changed',
  'note_edited',
  'yjs_note_deleted',
]);

const ACTIVITY_ACTION_LIST = [...ACTIVITY_ACTIONS];

async function decryptMeta(log) {
  if (!log.metadataSealed) return {};
  try {
    const parsed = JSON.parse(await mlkem.decryptMetadata(log.metadataSealed));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function describe(event, { actor, target, role, previousRole }) {
  const who = actor || 'Someone';
  const member = target || 'a member';
  const roleLabel = ROLE_LABELS[role] || null;
  const previousLabel = ROLE_LABELS[previousRole] || null;
  switch (event) {
    case 'workspace.created': return `${who} created this workspace`;
    case 'workspace.updated': return `${who} updated this workspace`;
    case 'workspace.deleted': return `${who} deleted this workspace`;
    case 'workspace.policy_updated': return `${who} updated workspace policy`;
    case 'member.added': return roleLabel ? `${who} added ${member} as ${roleLabel}` : `${who} added ${member}`;
    case 'member.joined': return roleLabel ? `${who} joined as ${roleLabel}` : `${who} joined the workspace`;
    case 'member.removed': return `${who} removed ${member}`;
    case 'member.role_changed': {
      if (previousLabel && roleLabel) return `${who} changed ${member}'s role from ${previousLabel} to ${roleLabel}`;
      return roleLabel ? `${who} changed ${member}'s role to ${roleLabel}` : `${who} changed ${member}'s role`;
    }
    case 'note.edited': return `${who} edited a note`;
    case 'note.deleted': return `${who} deleted a note`;
    default: return null;
  }
}

const EVENT_BY_ACTION = {
  workspace_created: 'workspace.created',
  workspace_renamed: 'workspace.updated',
  workspace_decorated: 'workspace.updated',
  workspace_deleted: 'workspace.deleted',
  workspace_policy_updated: 'workspace.policy_updated',
  member_added: 'member.added',
  member_joined: 'member.joined',
  member_removed: 'member.removed',
  member_role_changed: 'member.role_changed',
  note_edited: 'note.edited',
  yjs_note_deleted: 'note.deleted',
};

async function serializeWorkspaceActivity(logs, options = {}) {
  const includeOrgFields = options.includeOrgFields === true;
  const rows = [];
  const targetIds = new Set();
  for (const log of logs) {
    const event = EVENT_BY_ACTION[log.action];
    if (!event) continue;
    const meta = await decryptMeta(log);
    if (typeof meta.targetUserId === 'string') targetIds.add(meta.targetUserId);
    rows.push({ log, event, meta });
  }

  const names = new Map();
  if (targetIds.size > 0) {
    const accounts = await Account
      .find({ _id: { $in: [...targetIds] } }, { id: 1, username: 1 })
      .lean();
    for (const account of accounts) {
      names.set(account.id || account._id, normalizeActorUsername(account.username));
    }
  }

  return rows.map(({ log, event, meta }) => {
    const actor = normalizeActorUsername(meta.actorUsername) || null;
    const target = typeof meta.targetUserId === 'string'
      ? (names.get(meta.targetUserId) || null)
      : null;
    const role = typeof meta.role === 'string' ? meta.role : null;
    const previousRole = typeof meta.previousRole === 'string' ? meta.previousRole : null;
    const entry = {
      event,
      description: describe(event, { actor, target, role, previousRole }),
      actorUsername: actor,
      targetUsername: target,
      role,
      previousRole,
      createdAt: log.createdAt,
    };
    if (includeOrgFields) {
      entry.action = log.action;
      entry.workspaceId = log.workspaceId ?? null;
      if (role || previousRole) {
        entry.changes = { role: { before: previousRole ?? null, after: role ?? null } };
      }
    }
    return entry;
  });
}

module.exports = { ACTIVITY_ACTION_LIST, serializeWorkspaceActivity, EVENT_BY_ACTION };

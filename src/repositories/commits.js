'use strict';

const { query } = require('../db');

// Client clocks drift. A commit stamped slightly ahead of the server must stay
// visible to its own author, so the future bound is a tolerance, not `now`.
const FUTURE_TS_TOLERANCE_MS = 5 * 60 * 1000;

// A note is "owned" by the workspace(s) holding its journal/snapshot rows,
// mirroring the collaboration bootstrap check. Any role counts: a viewer can
// read the note's content, so it can read its version history too.
async function userIsMemberOfNoteWorkspace(userId, noteId) {
  const { rows } = await query(`
    SELECT 1 FROM yjs_doc_updates u
      JOIN workspace_members m ON m.workspace_id = u.workspace_id
    WHERE u.note_id = $1 AND m.account_id = $2
    UNION ALL
    SELECT 1 FROM sync_document_state s
      JOIN workspace_members m ON m.workspace_id = s.workspace_id
     WHERE s.note_id = $1 AND m.account_id = $2
     UNION ALL
     SELECT 1 FROM note_invitations i
     WHERE i.note_id = $1 AND i.user_id = $2
     LIMIT 1
  `, [noteId, userId]);
  return rows.length > 0;
}

// `allAccounts` returns every account's commits for the note hash (the caller
// is a member of the workspace that owns the note). Otherwise only the caller's
// own commits, which covers personal notes and a pusher who is not a workspace
// member.
async function listHistory({ userId, noteIdHash, before, beforeId, cutoffTs, limit, allAccounts = false }) {
  const params = [noteIdHash];
  let sql = `
    SELECT
      commits.commit_id AS commitId,
      commits.account_id AS authorId,
      commits.device_id AS deviceId,
      commits.clock,
      commits.ts,
      commits.created_at AS createdAt,
      accounts.username AS authorName,
      devices.label AS deviceLabel
    FROM commits
    LEFT JOIN accounts ON commits.account_id = accounts.id
    LEFT JOIN devices ON commits.account_id = devices.account_id AND commits.device_id = devices.device_id
    WHERE commits.note_id_hash = $1
  `;
  if (!allAccounts) {
    params.push(userId);
    sql += ` AND commits.account_id = $${params.length}`;
  }
  if (before) {
    params.push(before.toISOString());
    const beforeParam = params.length;
    if (beforeId) {
      params.push(beforeId);
      sql += ` AND (commits.created_at < $${beforeParam} OR (commits.created_at = $${beforeParam} AND commits.commit_id < $${params.length}))`;
    } else {
      sql += ` AND commits.created_at < $${beforeParam}`;
    }
  }
  const nowMs = Date.now();
  if (cutoffTs > 0) {
    // S-04: the retention window is the server's `created_at`, not the
    // client-supplied `ts`. A client that backdates `ts` can only change where
    // its commit sorts inside the window, not whether it is inside it, so a plan
    // window cannot be bypassed by dating an upload into it. `ts` stays the
    // ordering key above, which is what multi-device backfill needs.
    params.push(new Date(cutoffTs).toISOString());
    sql += ` AND commits.created_at >= $${params.length}`;
  }
  // `ts` is client-supplied, so a wildly future-dated commit would otherwise
  // park itself outside the window forever. Allow real clock skew: a device
  // a few seconds ahead must still see its own history.
  params.push(nowMs + FUTURE_TS_TOLERANCE_MS);
  sql += ` AND commits.ts <= $${params.length}`;
  params.push(limit);
  sql += ` ORDER BY commits.created_at DESC, commits.commit_id DESC LIMIT $${params.length}`;

  const { rows } = await query(sql, params);
  return rows;
}

// Server-trusted authors for note-key recovery proof. `ts` is client-supplied
// and forgeable; `created_at` is set by the database. Only commits written by
// the note's owner/inviter BEFORE the recipient's grant may prove a recovered
// key — a collaborator can wrap a self-chosen key to anyone, so its own later
// commit is not proof of the original note key.
async function trustedCommitAuthors(noteId, recipientId) {
  const { rows } = await query(`
    SELECT DISTINCT author_id, granted_at FROM (
    SELECT w.owner_id AS author_id, i.created_at AS granted_at
      FROM note_invitations i
      JOIN workspaces w ON w.id = i.workspace_id
     WHERE i.note_id = $1 AND i.user_id = $2 AND i.workspace_id IS NOT NULL
    UNION ALL
    SELECT i.invited_by AS author_id, i.created_at AS granted_at
      FROM note_invitations i
     WHERE i.note_id = $1 AND i.user_id = $2 AND i.invited_by IS NOT NULL
    ) AS authors
  `, [noteId, recipientId]);
  return rows.map((r) => ({
    authorId: r.author_id,
    grantedAt: r.granted_at ? new Date(r.granted_at).getTime() : null,
  }));
}

module.exports = { listHistory, userIsMemberOfNoteWorkspace, trustedCommitAuthors };

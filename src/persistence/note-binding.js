'use strict';

const CHUNK_SLOT_SUFFIX = /_(c\d+|manifest)$/;
// New chunk slots are explicitly prefixed with `c_`; real new notes use
// `n_`. Only a `c_` id is unambiguously a derived chunk. Legacy suffix ids
// still resolve literal-first (see resolveBindingIds) until rebuilt.
const CHUNK_PREFIX = /^c_(.+)_(?:c\d+|manifest)$/;

function bindingIdForNote(noteId) {
  const id = String(noteId || '');
  const match = CHUNK_PREFIX.exec(id);
  const base = match ? match[1] : id.replace(CHUNK_SLOT_SUFFIX, '');
  return base === 'meta' ? null : base;
}

// The workspace meta document is named 'meta' in EVERY workspace. It is
// workspace-scoped, not a note: it never takes a workspace binding, and
// paths that gate on bindings must skip it explicitly.
function isMetaDoc(noteId) {
  return noteId === 'meta';
}

// Literal-first resolution: an id that already has rows IS a note, even when it
// ends in `_c5` / `_manifest` (note ids are nanoids, whose alphabet includes
// `_`), and only an id with no rows is a chunk slot deriving from its base.
// Stripping unconditionally made a real note `x_c5` inherit note `x`'s workspace
// binding and invitations, i.e. the wrong note's access.
async function resolveBindingIds(client, noteIds) {
  const ids = [...new Set(noteIds.map(String).filter(Boolean))];
  if (ids.length === 0) return [];
  const { rows } = await client.query(`
    SELECT id FROM (
      SELECT note_id AS id FROM yjs_doc_updates WHERE note_id = ANY($1::text[])
      UNION
      SELECT note_id FROM sync_document_state WHERE note_id = ANY($1::text[])
    ) t
  `, [ids]);
  const known = new Set(rows.map((r) => r.id));
  // A literal id with rows is a real note, even when it ends in `_c5`. New
  // `c_` slots resolve to their parent by prefix; legacy no-row ids inherit
  // their base's binding (slot-inheritance semantics). `meta` is named in
  // every workspace, so it is workspace-scoped and never a binding id —
  // the literal-known path must not resurrect it (bindingIdForNote drops it).
  const bases = ids.map((id) => (known.has(id) ? id : bindingIdForNote(id)));
  return [...new Set(bases.filter((id) => id && id !== 'meta'))].sort();
}

// Binding of one id given the already-resolved binding set: a literal id binds
// itself, anything else is a chunk slot of its base.
function bindingIdAmong(noteId, bindingIds) {
  const id = String(noteId || '');
  if (bindingIds.includes(id)) return id === 'meta' ? null : id;
  return bindingIdForNote(id);
}

async function lockNoteBindings(client, noteIds) {
  const bindingIds = await resolveBindingIds(client, noteIds);
  for (const bindingId of bindingIds) {
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [bindingId]);
  }
  return bindingIds;
}

// The one binding lookup for every path (push route, journal persistence,
// snapshot promote, initialize/complete): binding id -> workspace ids that
// hold rows for it. Chunk-slot rows (`c_<base>_c<N>` / legacy `<base>_c<N>`)
// resolve to their base here, in SQL, so callers never re-derive it.
async function findBindingWorkspaces(client, bindingIds) {
  if (bindingIds.length === 0) return new Map();
  const { rows } = await client.query(`
    WITH known_bindings AS (
      SELECT workspace_id,
             CASE
               WHEN note_id LIKE 'c\\_%' ESCAPE '\\' THEN regexp_replace(note_id, '^c_(.+)_(c[0-9]+|manifest)$', '\\1')
               ELSE regexp_replace(note_id, '_(c[0-9]+|manifest)$', '')
             END AS note_id
         FROM yjs_doc_updates
        WHERE CASE
                WHEN note_id LIKE 'c\\_%' ESCAPE '\\' THEN regexp_replace(note_id, '^c_(.+)_(c[0-9]+|manifest)$', '\\1')
                ELSE regexp_replace(note_id, '_(c[0-9]+|manifest)$', '')
              END = ANY($1::text[])
       UNION
      SELECT workspace_id,
             CASE
               WHEN note_id LIKE 'c\\_%' ESCAPE '\\' THEN regexp_replace(note_id, '^c_(.+)_(c[0-9]+|manifest)$', '\\1')
               ELSE regexp_replace(note_id, '_(c[0-9]+|manifest)$', '')
             END
         FROM sync_document_state
        WHERE CASE
                WHEN note_id LIKE 'c\\_%' ESCAPE '\\' THEN regexp_replace(note_id, '^c_(.+)_(c[0-9]+|manifest)$', '\\1')
                ELSE regexp_replace(note_id, '_(c[0-9]+|manifest)$', '')
              END = ANY($1::text[])
    )
    SELECT note_id, array_agg(workspace_id ORDER BY workspace_id) AS workspace_ids
      FROM known_bindings
     GROUP BY note_id
  `, [bindingIds]);
  return new Map(rows.map((row) => [row.note_id, row.workspace_ids]));
}

async function findNoteBindingConflicts(client, workspaceId, bindingIds) {
  const bound = await findBindingWorkspaces(client, bindingIds);
  return new Set([...bound.entries()]
    .filter(([, workspaceIds]) => workspaceIds.length !== 1 || workspaceIds[0] !== workspaceId)
    .map(([noteId]) => noteId));
}

module.exports = {
  bindingIdForNote,
  bindingIdAmong,
  isMetaDoc,
  resolveBindingIds,
  lockNoteBindings,
  findBindingWorkspaces,
  findNoteBindingConflicts,
};

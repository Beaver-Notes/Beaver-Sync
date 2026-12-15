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
  // their base's binding (slot-inheritance semantics).
  const bases = ids.map((id) => (known.has(id) ? id : bindingIdForNote(id)));
  return [...new Set(bases.filter(Boolean))].sort();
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

async function findNoteBindingConflicts(client, workspaceId, bindingIds) {
  if (bindingIds.length === 0) return new Set();
  const { rows } = await client.query(`
    WITH known_bindings AS (
      SELECT workspace_id, regexp_replace(note_id, '_(c[0-9]+|manifest)$', '') AS note_id
        FROM yjs_doc_updates
       WHERE regexp_replace(note_id, '_(c[0-9]+|manifest)$', '') = ANY($1::text[])
      UNION
      SELECT workspace_id, regexp_replace(note_id, '_(c[0-9]+|manifest)$', '') AS note_id
        FROM sync_document_state
       WHERE regexp_replace(note_id, '_(c[0-9]+|manifest)$', '') = ANY($1::text[])
    )
    SELECT note_id, array_agg(workspace_id ORDER BY workspace_id) AS workspace_ids
      FROM known_bindings
     GROUP BY note_id
  `, [bindingIds]);
  return new Set(rows
    .filter((row) => row.workspace_ids.length !== 1 || row.workspace_ids[0] !== workspaceId)
    .map((row) => row.note_id));
}

module.exports = {
  bindingIdForNote,
  bindingIdAmong,
  resolveBindingIds,
  lockNoteBindings,
  findNoteBindingConflicts,
};

'use strict';

// These fixtures sign in with password credentials, which are opt-in (S-15).
process.env.LEGACY_AUTH_ENABLED = 'true';

const assert = require('node:assert/strict');
const test = require('node:test');
const {
  bindingIdForNote,
  bindingIdAmong,
  resolveBindingIds,
} = require('../src/persistence/note-binding');

function fakeClient(knownIds) {
  return {
    query: async (_sql, params) => ({
      rows: [...knownIds].filter((id) => params[0].includes(id)).map((id) => ({ id })),
    }),
  };
}

test('new c_ chunk ids resolve to their parent note id', async () => {
  const resolved = await resolveBindingIds(fakeClient(new Set()), ['c_n_parent_c5_c0', 'c_n_parent_manifest']);
  assert.deepEqual(resolved, ['n_parent', 'n_parent_c5']);
  assert.equal(bindingIdForNote('c_n_parent_c5_c0'), 'n_parent_c5');
  assert.equal(bindingIdAmong('c_n_parent_c5_c0', ['n_parent_c5']), 'n_parent_c5');
});

test('a real n_ note whose id ends in _c5 keeps its own binding', async () => {
  const id = 'n_real_c5';
  const resolved = await resolveBindingIds(fakeClient(new Set([id])), [id]);
  assert.deepEqual(resolved, [id]);
  assert.equal(bindingIdAmong(id, [id]), id);
});

test('legacy no-row slot still inherits its base binding', async () => {
  const resolved = await resolveBindingIds(fakeClient(new Set()), ['legacy_c0']);
  assert.deepEqual(resolved, ['legacy']);
});

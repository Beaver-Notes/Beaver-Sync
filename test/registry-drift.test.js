'use strict';

// These fixtures sign in with password credentials, which are opt-in (S-15).
process.env.LEGACY_AUTH_ENABLED = 'true';

// S-21 guard: the two repos still keep separate registries. This test fails on
// drift instead of silently shipping a client that disagrees with the server.
// It reads the client sources as text so it stays a pure, DB-free unit test
// (the client registry is ESM; this suite is CommonJS).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { VALID_PLANS } = require('../src/lib/plans');

const notesRoot = path.resolve(__dirname, '..', '..', 'Beaver-Notes', 'src');

function readNotes(file) {
  const full = path.join(notesRoot, file);
  assert.ok(fs.existsSync(full), `client source missing: ${full}`);
  return fs.readFileSync(full, 'utf8');
}

function clientCheckedOut() {
  return fs.existsSync(path.join(notesRoot, 'lib', 'api', 'types.js'));
}

function frozenObject(source, name, file) {
  const block = source.match(new RegExp(`export const ${name} = Object\\.freeze\\(\\{([\\s\\S]*?)\\}\\)`));
  assert.ok(block, `${file} no longer exports ${name} as a frozen object`);
  const entries = {};
  for (const [, key, value] of block[1].matchAll(/^\s*([A-Z_]+):\s*'([^']+)'/gm)) {
    entries[key] = value;
  }
  return entries;
}

test('client and server plan ids stay identical', (t) => {
  if (!clientCheckedOut()) return t.skip('client repo not checked out');
  const source = readNotes(path.join('lib', 'api', 'types.js'));
  const clientPlans = frozenObject(source, 'PLAN_NAMES', 'types.js');

  assert.deepEqual(
    Object.values(clientPlans).sort(),
    [...VALID_PLANS].sort(),
    'client PLAN_NAMES values must match server VALID_PLANS'
  );

  // The paid tier list is a second copy of the same ids; catching it here too
  // keeps a rename of one tier from passing half the registry.
  const paidBlock = source.match(/export const PAID_PLANS = Object\.freeze\(\[([\s\S]*?)\]\);/);
  assert.ok(paidBlock, 'types.js no longer exports PAID_PLANS');
  const paidIds = [...paidBlock[1].matchAll(/PLAN_NAMES\.([A-Z_]+)/g)]
    .map((m) => clientPlans[m[1]]);
  assert.deepEqual(
    paidIds.sort(),
    [...VALID_PLANS].filter((p) => p !== 'free').sort(),
    'client PAID_PLANS must cover exactly the server paid tiers'
  );
});

test('client transport strings and their call sites stay in sync', (t) => {
  if (!clientCheckedOut()) return t.skip('client repo not checked out');
  const source = readNotes(path.join('lib', 'api', 'types.js'));
  const transport = frozenObject(source, 'SYNC_TRANSPORT', 'types.js');

  assert.deepEqual(transport, { FOLDER: 'folder', REMOTE: 'remote' });

  // The transport a build runs is decided in one place, from the plan:
  // folder sync is the free/anonymous transport and cloud sync needs a paid
  // plan (client 5.0.2, SY-15). A call site that picks one itself, or
  // hardcodes the string, drifts from the registry unnoticed even while
  // SYNC_TRANSPORT itself stays correct.
  assert.match(
    source,
    /export function resolveSyncTransport\(isPaid\)\s*\{\s*return isPaid \? SYNC_TRANSPORT\.REMOTE : SYNC_TRANSPORT\.FOLDER;/,
    'types.js must resolve the transport from the plan'
  );

  for (const file of [
    path.join('utils', 'sync', 'rust-shim.js'),
    path.join('utils', 'sync', 'app-sync.js'),
  ]) {
    const callSite = readNotes(file);
    assert.ok(
      callSite.includes('resolveSyncTransport') ||
        callSite.includes('isPaidPlan') ||
        callSite.includes('activeSyncMode') ||
        callSite.includes('resolveSyncMode'),
      `${file} must decide the transport from the plan`
    );
    assert.doesNotMatch(callSite, /'(?:folder|remote)'/, `${file} hardcodes a transport string`);
  }
});
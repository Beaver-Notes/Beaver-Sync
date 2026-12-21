'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  POLICY_KEYS,
  validatePolicy,
  parseStoredPolicy,
  computeEffectivePolicy,
  changedPolicyKeys,
  isSsoBootstrapRoute,
} = require('../src/lib/policy');

test('policy validation accepts only the small non-secret allowlist and exact types', () => {
  const valid = validatePolicy({
    policy: {
      'branding.workspaceName': '  Design Team  ',
      'branding.organizationName': 'Acme',
      'collaboration.allowGuests': true,
      'collaboration.allowPublicLinks': false,
      'collaboration.membersCanInvite': true,
      'collaboration.requireInviteApproval': true,
      'security.allowExport': false,
      'security.requireSso': true,
      'workspace.limitCreationToOwners': true,
    },
    locked: ['security.requireSso', 'branding.organizationName'],
  });
  assert.equal(valid.ok, true);
  assert.equal(valid.values['branding.workspaceName'], 'Design Team');
  assert.deepEqual(valid.locked, ['branding.organizationName', 'security.requireSso']);
  assert.deepEqual(Object.keys(valid.values), POLICY_KEYS);

  const bad = [
    { policy: { 'notes.content': 'secret note body' }, locked: [] },
    { policy: { 'keys.workspaceKey': 'wrapped-key' }, locked: [] },
    { policy: { 'branding.workspaceName': 42 }, locked: [] },
    { policy: { 'branding.workspaceName': '   ' }, locked: [] },
    { policy: { 'branding.workspaceName': 'a'.repeat(101) }, locked: [] },
    { policy: { 'branding.workspaceName': 'line\nbreak' }, locked: [] },
    { policy: { 'security.allowExport': 'false' }, locked: [] },
    { policy: { 'security.allowExport': 0 }, locked: [] },
    { policy: { 'collaboration.membersCanInvite': 'true' }, locked: [] },
    { policy: { 'collaboration.membersCanInvite': 1 }, locked: [] },
    { policy: { 'workspace.limitCreationToOwners': 'true' }, locked: [] },
    { policy: { 'workspace.limitCreationToOwners': 1 }, locked: [] },
    { policy: { 'branding.organizationName': null }, locked: [] },
    { policy: { 'security.allowExport': false }, locked: ['security.allowExport', 'security.allowExport'] },
    { policy: { 'security.allowExport': false }, locked: ['security.requireSso'] },
    { policy: { 'security.allowExport': false }, locked: ['not.a.key'] },
    { policy: [], locked: [] },
  ];
  for (const input of bad) {
    const result = validatePolicy(input);
    assert.equal(result.ok, false, `expected validation failure for ${JSON.stringify(input)}`);
    assert.equal(typeof result.error, 'string');
  }
});

test('stored policy parsing drops unknown or malformed keys instead of trusting them', () => {
  const parsed = parseStoredPolicy({
    values: {
      'security.requireSso': true,
      'branding.workspaceName': 'Team',
      'notes.content': 'leak',
      'security.allowExport': 'yes',
    },
    locked: ['security.requireSso', 'notes.content', 'branding.workspaceName', 'security.requireSso'],
  });
  assert.deepEqual(parsed, {
    values: { 'branding.workspaceName': 'Team', 'security.requireSso': true },
    locked: ['branding.workspaceName', 'security.requireSso'],
  });
  assert.deepEqual(parseStoredPolicy(null), { values: {}, locked: [] });
});

test('effective policy defaults have source default and are unlocked', () => {
  const effective = computeEffectivePolicy(null, null);
  assert.deepEqual(Object.keys(effective), POLICY_KEYS);
  for (const key of POLICY_KEYS) {
    assert.equal(effective[key].source, 'default');
    assert.equal(effective[key].locked, false);
  }
  assert.equal(effective['security.allowExport'].value, true);
  assert.equal(effective['security.requireSso'].value, false);
  assert.equal(effective['collaboration.allowPublicLinks'].value, true);
  assert.equal(effective['collaboration.membersCanInvite'].value, false);
  assert.equal(effective['collaboration.requireInviteApproval'].value, false);
  assert.equal(effective['branding.workspaceName'].value, null);
  assert.equal(effective['workspace.limitCreationToOwners'].value, false);
});

test('workspace.limitCreationToOwners defaults false and org true cannot be weakened by workspace false', () => {
  const defaults = computeEffectivePolicy(null, null);
  assert.deepEqual(defaults['workspace.limitCreationToOwners'], { value: false, locked: false, source: 'default' });

  const orgTrue = computeEffectivePolicy(
    { values: { 'workspace.limitCreationToOwners': true }, locked: [] },
    { values: { 'workspace.limitCreationToOwners': false }, locked: [] }
  );
  assert.deepEqual(orgTrue['workspace.limitCreationToOwners'], { value: true, locked: false, source: 'org' });

  const orgLockedTrue = computeEffectivePolicy(
    { values: { 'workspace.limitCreationToOwners': true }, locked: ['workspace.limitCreationToOwners'] },
    { values: { 'workspace.limitCreationToOwners': false }, locked: ['workspace.limitCreationToOwners'] }
  );
  assert.deepEqual(orgLockedTrue['workspace.limitCreationToOwners'], { value: true, locked: true, source: 'org' });

  const orgFalseWsTrue = computeEffectivePolicy(
    { values: { 'workspace.limitCreationToOwners': false }, locked: [] },
    { values: { 'workspace.limitCreationToOwners': true }, locked: [] }
  );
  assert.deepEqual(orgFalseWsTrue['workspace.limitCreationToOwners'], { value: true, locked: false, source: 'workspace' });
});

test('effective policy takes stricter booleans and workspace-overrides-unlocked strings', () => {
  const org = {
    values: {
      'branding.organizationName': 'Acme',
      'branding.workspaceName': 'Org Default',
      'collaboration.allowGuests': true,
      'collaboration.allowPublicLinks': false,
      'collaboration.requireInviteApproval': true,
      'security.allowExport': true,
      'security.requireSso': false,
    },
    locked: [],
  };
  const workspace = {
    values: {
      'branding.organizationName': 'Workspace Name',
      'branding.workspaceName': 'Actual Workspace',
      'collaboration.allowPublicLinks': true,
      'collaboration.requireInviteApproval': false,
      'security.allowExport': false,
      'security.requireSso': true,
    },
    locked: ['security.allowExport', 'security.requireSso'],
  };
  const effective = computeEffectivePolicy(org, workspace);
  assert.deepEqual(effective['branding.organizationName'], { value: 'Workspace Name', locked: false, source: 'workspace' });
  assert.deepEqual(effective['branding.workspaceName'], { value: 'Actual Workspace', locked: false, source: 'workspace' });
  assert.deepEqual(effective['collaboration.allowPublicLinks'], { value: false, locked: false, source: 'org' });
  assert.deepEqual(effective['collaboration.requireInviteApproval'], { value: true, locked: false, source: 'org' });
  assert.deepEqual(effective['security.allowExport'], { value: false, locked: true, source: 'workspace' });
  assert.deepEqual(effective['security.requireSso'], { value: true, locked: true, source: 'workspace' });
});

test('collaboration.membersCanInvite defaults false and keeps the stricter false over workspace true', () => {
  const defaults = computeEffectivePolicy(null, null);
  assert.deepEqual(defaults['collaboration.membersCanInvite'], { value: false, locked: false, source: 'default' });

  // Unlocked org false + workspace true: false is stricter, so org wins.
  const orgFalse = computeEffectivePolicy(
    { values: { 'collaboration.membersCanInvite': false }, locked: [] },
    { values: { 'collaboration.membersCanInvite': true }, locked: [] }
  );
  assert.deepEqual(orgFalse['collaboration.membersCanInvite'], { value: false, locked: false, source: 'org' });

  // Org lock false wins over workspace true even if workspace locks true.
  const orgLockedFalse = computeEffectivePolicy(
    { values: { 'collaboration.membersCanInvite': false }, locked: ['collaboration.membersCanInvite'] },
    { values: { 'collaboration.membersCanInvite': true }, locked: ['collaboration.membersCanInvite'] }
  );
  assert.deepEqual(orgLockedFalse['collaboration.membersCanInvite'], { value: false, locked: true, source: 'org' });

  // Org lock true wins over workspace false.
  const orgLockedTrue = computeEffectivePolicy(
    { values: { 'collaboration.membersCanInvite': true }, locked: ['collaboration.membersCanInvite'] },
    { values: { 'collaboration.membersCanInvite': false }, locked: [] }
  );
  assert.deepEqual(orgLockedTrue['collaboration.membersCanInvite'], { value: true, locked: true, source: 'org' });

  // Org true unlocked + workspace false: false is stricter, workspace wins.
  const wsFalse = computeEffectivePolicy(
    { values: { 'collaboration.membersCanInvite': true }, locked: [] },
    { values: { 'collaboration.membersCanInvite': false }, locked: [] }
  );
  assert.deepEqual(wsFalse['collaboration.membersCanInvite'], { value: false, locked: false, source: 'workspace' });

  // Workspace-managed org (no org override) + workspace true: allowed.
  const wsTrue = computeEffectivePolicy({ values: {}, locked: [] }, { values: { 'collaboration.membersCanInvite': true }, locked: [] });
  assert.deepEqual(wsTrue['collaboration.membersCanInvite'], { value: true, locked: false, source: 'workspace' });
});

test('org locks cannot be weakened or overridden by workspace policy', () => {
  const org = {
    values: {
      'branding.organizationName': 'Locked Org',
      'collaboration.allowPublicLinks': true,
      'security.requireSso': false,
    },
    locked: [
      'branding.organizationName',
      'collaboration.allowPublicLinks',
      'security.requireSso',
    ],
  };
  const workspace = {
    values: {
      'branding.organizationName': 'Rename Attempt',
      'collaboration.allowGuests': true,
      'collaboration.allowPublicLinks': false,
      'security.requireSso': true,
    },
    locked: ['security.requireSso'],
  };
  const effective = computeEffectivePolicy(org, workspace);
  assert.deepEqual(effective['branding.organizationName'], { value: 'Locked Org', locked: true, source: 'org' });
  assert.deepEqual(effective['collaboration.allowPublicLinks'], { value: true, locked: true, source: 'org' });
  assert.deepEqual(effective['security.requireSso'], { value: false, locked: true, source: 'org' });
});

test('changedPolicyKeys reports key names for value, lock and removal changes only', () => {
  const before = {
    values: {
      'branding.workspaceName': 'Old',
      'security.allowExport': false,
      'security.requireSso': true,
    },
    locked: ['security.allowExport'],
  };
  const after = {
    values: {
      'branding.workspaceName': 'New',
      'security.allowExport': false,
    },
    locked: [],
  };
  assert.deepEqual(changedPolicyKeys(before, after), [
    'branding.workspaceName',
    'security.allowExport',
    'security.requireSso',
  ]);
  assert.deepEqual(changedPolicyKeys(before, before), []);
  assert.deepEqual(changedPolicyKeys(null, null), []);
});


test('SSO bootstrap allowlist is method-aware and limited to owner/admin management paths', () => {
  assert.equal(isSsoBootstrapRoute('/organizations/o1/policy', 'GET'), true);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/sso/c1', 'PATCH'), true);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/workspace-access', 'GET'), true);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/members', 'POST'), true);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/members/u1', 'PATCH'), true);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/members/u1', 'DELETE'), true);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/workspaces/w1/members/u1', 'PUT'), true);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/workspaces/w1/members/u1', 'DELETE'), true);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/invite', 'GET'), true);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/invite', 'POST'), true);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/invite/i1/approve', 'POST'), true);

  // Member-readable org data is not widened for non-SSO sessions.
  assert.equal(isSsoBootstrapRoute('/organizations/o1/members', 'GET'), false);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/workspaces', 'GET'), false);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/activity', 'GET'), false);
  assert.equal(isSsoBootstrapRoute('/organizations/o1/keys', 'POST'), false);
  assert.equal(isSsoBootstrapRoute('/organizations/o1', 'PATCH'), false);
  assert.equal(isSsoBootstrapRoute('/workspaces/w1/members', 'POST'), false);
});

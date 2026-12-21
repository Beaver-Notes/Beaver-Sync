'use strict';

const { render, getLogoDataUri } = require('./renderer');
const { sendWithAlias, sendToAddress } = require('../lib/email');

function buildData(overrides = {}) {
  return { logoUrl: getLogoDataUri(), ...overrides };
}

async function sendWelcomeEmail(app, userId, data = {}) {
  const html = render('welcome', buildData(data));
  if (!html) return;
  return sendWithAlias(app, userId, 'Welcome to Beaver Sync', html);
}

async function sendVerifyEmail(app, userId, data) {
  const html = render('verify', buildData(data));
  if (!html) return;
  return sendWithAlias(app, userId, 'Verify your Beaver Sync email', html);
}

// Intentionally deferred: there is no password-reset request flow, so this sender has no call site yet.
async function sendPasswordResetEmail(app, userId, data) {
  const html = render('password-reset', buildData(data));
  if (!html) return;
  return sendWithAlias(app, userId, 'Reset your Beaver Sync password', html);
}

// Intentionally deferred: there is no password-change endpoint (account.js delete handler only
// confirms deletion), so this sender has no natural call site yet.
async function sendPasswordChangedEmail(app, userId, data = {}) {
  const html = render('password-changed', buildData(data));
  if (!html) return;
  return sendWithAlias(app, userId, 'Your password was changed', html);
}

async function sendAccountDeletedEmail(app, userId, data = {}) {
  const html = render('account-deleted', buildData(data));
  if (!html) return;
  return sendWithAlias(app, userId, 'Your account has been deleted', html);
}

async function sendWorkspaceInviteEmail(app, userId, data) {
  const html = render('workspace-invite', buildData(data));
  if (!html) return;
  return sendWithAlias(app, userId, `${data.inviterName} invited you to a workspace`, html);
}

// Org invites may target an address that has no account yet, so they go to the
// raw address instead of an alias. Callers must not look the address up first:
// delivery must not reveal whether an account exists.
async function sendOrgInviteEmail(app, to, data) {
  const html = render('org-invite', buildData(data));
  if (!html) return;
  return sendToAddress(app, to, `${data.inviterName} invited you to an organization`, html);
}

async function sendNoteInviteEmail(app, userId, data) {
  const html = render('note-invite', buildData(data));
  if (!html) return;
  return sendWithAlias(app, userId, `${data.inviterName} wants to collaborate on a note`, html);
}

async function sendSubscriptionReceiptEmail(app, userId, data) {
  const html = render('subscription-receipt', buildData(data));
  if (!html) return;
  return sendWithAlias(app, userId, 'Your subscription has been updated', html);
}

module.exports = {
  sendWelcomeEmail,
  sendVerifyEmail,
  sendPasswordResetEmail,
  sendPasswordChangedEmail,
  sendAccountDeletedEmail,
  sendWorkspaceInviteEmail,
  sendOrgInviteEmail,
  sendNoteInviteEmail,
  sendSubscriptionReceiptEmail,
};

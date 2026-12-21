'use strict';

function inviteBaseUrl() {
  return (process.env.INVITE_URL_BASE || process.env.APP_URL || 'http://localhost:4000')
    .replace(/\/+$/, '');
}

function workspaceInviteUrl(token) {
  return `${inviteBaseUrl()}/join-ws/${encodeURIComponent(token)}`;
}

function noteInviteUrl(token) {
  return `${inviteBaseUrl()}/join/${encodeURIComponent(token)}`;
}

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{16,512}$/;

function isValidInviteToken(token) {
  return typeof token === 'string' && TOKEN_PATTERN.test(token);
}

module.exports = { workspaceInviteUrl, noteInviteUrl, isValidInviteToken };

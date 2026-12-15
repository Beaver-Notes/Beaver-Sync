'use strict';

// S-15: password ("legacy") authentication is an opt-in. The default is off:
// a deployment that never sets the variable keeps only passkey sign-in, so the
// password surface (register, token, reset, refresh-by-password) is not
// reachable by existing on the network. A deployment that still has accounts
// with no passkey turns it on deliberately with LEGACY_AUTH_ENABLED=true.
//
// Read per call, not once at load, so a test or a script can flip it without a
// new process.
function legacyAuthEnabled() {
  return process.env.LEGACY_AUTH_ENABLED === 'true';
}

module.exports = { legacyAuthEnabled };

'use strict';

const { isValidInviteToken } = require('../lib/invite-links');

function relayHtml(target) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="refresh" content="0;url=${target}">
  <title>Open Beaver Notes</title>
</head>
<body>
  <p>Opening Beaver Notes…</p>
  <p><a href="${target}">Open Beaver Notes</a></p>
</body>
</html>`;
}

module.exports = async function inviteRelayRoutes(app) {
  const config = {
    security: { public: true },
    rateLimit: {
      max: parseInt(process.env.INVITE_RELAY_RATE_LIMIT_PER_MINUTE ?? '60', 10),
      timeWindow: '1 minute',
    },
  };

  const send = (reply, scheme, token) => {
    if (!isValidInviteToken(token)) {
      return reply.code(400).send({ error: 'invalid_token', message: 'Invalid invite token.' });
    }
    return reply.type('text/html; charset=utf-8').send(relayHtml(`${scheme}${token}`));
  };

  app.get('/join/:token', { config }, async (req, reply) =>
    send(reply, 'beaver-notes://join/', req.params.token));

  app.get('/join-ws/:token', { config }, async (req, reply) =>
    send(reply, 'beaver-notes://join-ws/', req.params.token));

  app.get('/join-org/:token', { config }, async (req, reply) =>
    send(reply, 'beaver-notes://join-org/', req.params.token));
};

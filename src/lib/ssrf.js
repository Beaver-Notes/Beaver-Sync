'use strict';

const net = require('net');
const dns = require('dns').promises;
const https = require('https');

// SC-3-05: a hostname-literal blocklist is bypassed by any DNS name the
// attacker controls (a public A record flipping to 169.254.169.254 passes a
// literal check). The real gate is the RESOLVED address set: everything
// loopback, private, link-local, CGNAT, unique-local or multicast/reserved is
// refused for server-side fetches.

function isBlockedIpv4(address) {
  const parts = address.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true; // this-network, private, loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 169 && b === 254) return true; // link-local (cloud metadata lives here)
  if (a === 172 && b >= 16 && b <= 31) return true; // private
  if (a === 192 && b === 168) return true; // private
  if (a === 192 && b === 0) return true; // protocol assignments
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a >= 224) return true; // multicast + reserved
  return false;
}

function isBlockedIpv6(address) {
  const low = String(address || '').toLowerCase();
  if (!net.isIPv6(low)) return true; // unparseable = refuse
  if (low === '::' || low === '::1') return true; // unspecified, loopback
  const mapped = low.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mapped) return isBlockedIpv4(mapped[1]);
  if (low.startsWith('fe8') || low.startsWith('fe9') || low.startsWith('fea') || low.startsWith('feb')) return true; // link-local fe80::/10
  if (low.startsWith('fc') || low.startsWith('fd')) return true; // unique local fc00::/7
  if (low.startsWith('ff')) return true; // multicast
  return false;
}

function isBlockedIp(address) {
  const family = net.isIP(address);
  if (family === 4) return isBlockedIpv4(address);
  if (family === 6) return isBlockedIpv6(address);
  return true;
}

// Resolve every A/AAAA record and refuse if ANY of them lands in a blocked
// range — an attacker only needs one poisoned record to hit an internal target.
async function resolvePublicAddresses(hostname) {
  const results = await dns.lookup(hostname, { all: true, verbatim: true });
  if (!results || results.length === 0) {
    const err = new Error(`DNS resolution returned no addresses for ${hostname}`);
    err.statusCode = 400;
    throw err;
  }
  for (const { address } of results) {
    if (isBlockedIp(address)) {
      const err = new Error(`Host ${hostname} resolves to a forbidden address (${address})`);
      err.statusCode = 400;
      throw err;
    }
  }
  return results;
}

// Same address set, delivered as a lookup hook for an https.Agent so the
// connection is pinned to an address that was validated above. SNI and
// certificate validation still use the real hostname.
function pinnedLookup(address, family) {
  return (hostname, options, callback) => {
    process.nextTick(() => callback(null, address, family));
  };
}

// A fetch() replacement that validates the resolved IPs at request time and
// pins the TLS connection to one of them. Used as openid-client's customFetch
// so discovery, token, userinfo and JWKS requests all run through the same
// guard. Redirects are refused: each hop would need its own resolution and the
// OIDC endpoints are not expected to redirect.
async function guardedFetch(input, init = {}) {
  const url = typeof input === 'string' ? new URL(input)
    : input instanceof URL ? input
    : new URL(input.url);
  const allowDevLoopback = process.env.NODE_ENV !== 'production';
  const isLoopbackHost = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '::1';
  if (url.protocol !== 'https:' && !(allowDevLoopback && isLoopbackHost && url.protocol === 'http:')) {
    throw Object.assign(new Error(`Refusing non-HTTPS fetch to ${url.host}`), { statusCode: 400 });
  }
  if (isLoopbackHost && !allowDevLoopback) {
    throw Object.assign(new Error(`Refusing loopback fetch to ${url.host}`), { statusCode: 400 });
  }
  if (isLoopbackHost && allowDevLoopback) {
    // Dev-loopback exemption: no resolution, no pinning — the address IS the
    // literal loopback the developer aimed at. Redirects stay refused so the
    // exemption cannot be used as a pivot either.
    const res = await fetch(url, {
      method: init.method || 'GET',
      headers: init.headers,
      body: init.body,
      signal: init.signal,
      redirect: 'manual',
    });
    if (res.status >= 300 && res.status < 400) {
      throw Object.assign(new Error(`Refusing redirect to ${res.headers.get('location') || 'unknown target'}`), { statusCode: 400 });
    }
    return res;
  }
  const addresses = await resolvePublicAddresses(url.hostname);
  const pin = addresses[0];
  const agent = new https.Agent({
    lookup: pinnedLookup(pin.address, pin.family),
    keepAlive: false,
  });
  return await new Promise((resolve, reject) => {
    const headers = { ...(init.headers || {}) };
    let body = init.body;
    if (body != null && typeof body !== 'string') {
      body = String(body);
      if (!Object.keys(headers).some((h) => h.toLowerCase() === 'content-type')) {
        headers['content-type'] = 'application/x-www-form-urlencoded;charset=UTF-8';
      }
    }
    const req = https.request(url, {
      method: init.method || 'GET',
      headers,
      agent,
      redirect: 'manual',
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400) {
        res.resume();
        reject(Object.assign(new Error(`Refusing redirect to ${res.headers.location || 'unknown target'}`), { statusCode: 400 }));
        return;
      }
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        agent.destroy();
        resolve(new Response(Buffer.concat(chunks), {
          status: res.statusCode,
          headers: res.headers,
        }));
      });
    });
    req.on('error', (err) => { agent.destroy(); reject(err); });
    if (init.signal) {
      if (init.signal.aborted) { req.destroy(); agent.destroy(); return reject(new Error('Request aborted')); }
      init.signal.addEventListener('abort', () => { req.destroy(); agent.destroy(); reject(new Error('Request aborted')); }, { once: true });
    }
    if (body != null && init.method && init.method !== 'GET' && init.method !== 'HEAD') req.write(body);
    req.end();
  });
}

module.exports = { isBlockedIp, resolvePublicAddresses, guardedFetch };

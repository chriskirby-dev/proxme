'use strict';

/**
 * Parsing of proxy list lines.
 *
 * Accepted shapes:
 *   host:port
 *   host:port:user:pass
 *   user:pass@host:port
 *   scheme://host:port
 *   scheme://user:pass@host:port
 *   [2001:db8::1]:1080
 *
 * scheme is one of http, https, socks, socks4, socks4a, socks5, socks5h, socks5a
 */

const SCHEME_ALIASES = {
  http: 'http',
  https: 'https',
  socks: 'socks5',
  socks4: 'socks4',
  socks4a: 'socks4',
  socks5: 'socks5',
  socks5a: 'socks5',
  socks5h: 'socks5',
};

const DEFAULT_PORTS = { http: 8080, https: 443, socks4: 1080, socks5: 1080 };

const SUPPORTED_DEFAULT_PROTOCOLS = ['http', 'https', 'socks4', 'socks5'];

const PROTOCOL_LABELS = {
  http: 'HTTP',
  https: 'HTTPS',
  socks4: 'SOCKS4',
  socks5: 'SOCKS5',
};

function normalizeProtocol(value) {
  const alias = SCHEME_ALIASES[String(value || '').trim().toLowerCase()];
  return alias || null;
}

function isIpv4(value) {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function isIpv6(value) {
  return value.includes(':') && /^[0-9a-f:.]+$/i.test(value);
}

function hostIsValid(host) {
  if (!host) return false;
  if (host.includes('/') || host.includes('@') || /\s/.test(host)) return false;
  if (isIpv4(host) || isIpv6(host)) return true;
  return /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i.test(host);
}

/**
 * @param {string} line
 * @param {string} defaultProtocol
 * @returns {{ok: true, proxy: object} | {ok: false, error: string}}
 */
function parseProxyLine(line, defaultProtocol = 'http') {
  const raw = String(line || '').trim();
  if (!raw) return { ok: false, error: 'empty line' };
  if (raw.startsWith('#') || raw.startsWith('//')) return { ok: false, error: 'comment' };

  let body = raw;
  let protocol = null;

  const schemeMatch = /^([a-z][a-z0-9+.-]*):\/\//i.exec(body);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    protocol = normalizeProtocol(scheme);
    if (!protocol) return { ok: false, error: `unsupported scheme "${scheme}"` };
    body = body.slice(schemeMatch[0].length);
  }

  if (!protocol) {
    protocol = normalizeProtocol(defaultProtocol) || 'http';
  }

  let username = '';
  let password = '';

  const at = body.lastIndexOf('@');
  if (at !== -1) {
    const creds = body.slice(0, at);
    body = body.slice(at + 1);
    const colon = creds.indexOf(':');
    try {
      if (colon === -1) {
        username = decodeURIComponent(creds);
      } else {
        username = decodeURIComponent(creds.slice(0, colon));
        password = decodeURIComponent(creds.slice(colon + 1));
      }
    } catch {
      return { ok: false, error: 'invalid URL encoding in credentials' };
    }
  }

  let host = '';
  let portPart = '';

  if (body.startsWith('[')) {
    const end = body.indexOf(']');
    if (end === -1) return { ok: false, error: 'malformed IPv6 address' };
    host = body.slice(1, end);
    const rest = body.slice(end + 1);
    if (rest.startsWith(':')) portPart = rest.slice(1);
  } else {
    const parts = body.split(':');
    if (parts.length === 2) {
      host = parts[0];
      portPart = parts[1];
    } else if (parts.length === 4 && !username) {
      host = parts[0];
      portPart = parts[1];
      username = parts[2];
      password = parts[3];
    } else if (parts.length === 3 && !username) {
      host = parts[0];
      portPart = parts[1];
      username = parts[2];
    } else if (parts.length === 1) {
      host = parts[0];
    } else {
      return { ok: false, error: 'expected host:port' };
    }
  }

  portPart = portPart.split(/[/?#]/)[0].trim();
  host = host.trim().toLowerCase();

  if (!host) return { ok: false, error: 'missing host' };
  if (!hostIsValid(host)) return { ok: false, error: `invalid host "${host}"` };

  let port = Number(portPart);
  if (!portPart) {
    if (schemeMatch) port = DEFAULT_PORTS[protocol];
    else return { ok: false, error: 'missing port' };
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: `invalid port "${portPart}"` };
  }

  return {
    ok: true,
    proxy: {
      raw,
      protocol,
      host,
      port,
      username,
      password,
      hasAuth: Boolean(username || password),
    },
  };
}

function parseProxyList(text, defaultProtocol = 'http') {
  const lines = String(text || '').split(/\r?\n/);
  const parsed = [];
  const invalid = [];
  const seen = new Set();

  lines.forEach((line, index) => {
    if (!String(line).trim()) return;
    const result = parseProxyLine(line, defaultProtocol);
    if (!result.ok) {
      if (result.error !== 'comment') {
        invalid.push({ line: index + 1, text: String(line).trim(), error: result.error });
      }
      return;
    }
    const key = proxyIdentity(result.proxy);
    if (seen.has(key)) return;
    seen.add(key);
    parsed.push(result.proxy);
  });

  return { parsed, invalid };
}

function proxyIdentity(proxy) {
  return [proxy.protocol, proxy.host, proxy.port, proxy.username || '', proxy.password || ''].join('|');
}

function hostForUrl(host) {
  return host.includes(':') ? `[${host}]` : host;
}

function proxyUrl(proxy) {
  const scheme = proxy.protocol === 'socks4' ? 'socks4' : proxy.protocol;
  const auth = proxy.username || proxy.password
    ? `${encodeURIComponent(proxy.username || '')}:${encodeURIComponent(proxy.password || '')}@`
    : '';
  return `${scheme}://${auth}${hostForUrl(proxy.host)}:${proxy.port}`;
}

function proxyLabel(proxy) {
  const proto = PROTOCOL_LABELS[proxy.protocol] || String(proxy.protocol).toUpperCase();
  return `${proto} ${hostForUrl(proxy.host)}:${proxy.port}`;
}

function proxyLocationLabel(proxy) {
  if (!proxy) return '';
  const bits = [proxy.city, proxy.region, proxy.country].filter(Boolean);
  return bits.join(', ');
}

module.exports = {
  DEFAULT_PORTS,
  PROTOCOL_LABELS,
  SUPPORTED_DEFAULT_PROTOCOLS,
  normalizeProtocol,
  parseProxyLine,
  parseProxyList,
  proxyIdentity,
  proxyUrl,
  proxyLabel,
  proxyLocationLabel,
  hostForUrl,
};

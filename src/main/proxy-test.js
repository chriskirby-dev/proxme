'use strict';

/**
 * Proxy testing.
 *
 * A proxy is tested by fetching an IP/geo endpoint *through* the proxy itself.
 * If the request succeeds, the endpoint's answer describes the proxy's exit
 * node, which is exactly what we want to store. If every attempt fails, the
 * proxy is marked failed. No fallback request is ever made directly.
 */

// Measured on a local forwarding proxy: a HEAD probe first made every working
// proxy ~55% slower (152 ms vs 98 ms) and saved nothing on dead ones, which
// already fail in a few ms when the connection is refused. A probe would only
// pay off for a proxy that allows some hosts but not the lookup endpoints.

const http = require('node:http');
const https = require('node:https');
const { SocksProxyAgent } = require('socks-proxy-agent');
const { HttpsProxyAgent } = require('https-proxy-agent');
const { HttpProxyAgent } = require('http-proxy-agent');

const { proxyUrl } = require('./proxy-parse');
const { userAgent } = require('./ua');

const DEFAULT_TIMEOUT_MS = 10000;
const MAX_BODY_BYTES = 512 * 1024;
const MAX_REDIRECTS = 3;
const MAX_CONCURRENCY = 24;
const HEAD_BYTES = 512;

const ENDPOINTS = [
  {
    // The only location source. A second endpoint was removed because two
    // databases can disagree on the city (and, in one case, the country) for
    // the same exit IP, which made a row's label depend on which answer
    // arrived first. The service name is stored with every result and shown
    // in the row tooltip, so a surprising label is traceable to one provider.
    name: 'ipwho.is',
    url: 'https://ipwho.is/',
    normalize(json) {
      if (!json || json.success === false) {
        return { ok: false, error: (json && json.message) || 'lookup unavailable' };
      }
      return normalizeResult({
        ip: json.ip,
        country: json.country,
        countryCode: json.country_code,
        region: json.region,
        city: json.city,
        isp: json.connection && json.connection.isp,
        organization: json.connection && json.connection.org,
        domain: json.connection && json.connection.domain,
        timezone: json.timezone && json.timezone.id,
        latitude: json.latitude,
        longitude: json.longitude,
      });
    },
  },
];

function normalizeResult(value) {
  const ip = String(value.ip || '').trim();
  if (!ip) return { ok: false, error: 'lookup returned no exit IP' };
  const isp = clean(value.isp);
  const organization = clean(value.organization);
  const asName = clean(value.asName);
  const domain = clean(value.domain);
  return {
    ok: true,
    exitIp: ip,
    country: clean(value.country),
    countryCode: clean(value.countryCode),
    region: clean(value.region),
    city: clean(value.city),
    isp,
    network: classifyNetwork({
      hosting: value.hosting,
      mobile: value.mobile,
      isp,
      organization,
      asName,
      domain,
    }),
    timezone: clean(value.timezone),
    latitude: Number.isFinite(Number(value.latitude)) ? Number(value.latitude) : null,
    longitude: Number.isFinite(Number(value.longitude)) ? Number(value.longitude) : null,
  };
}

/**
 * Match the first non-whitespace byte against JSON. A proxy that injects its own
 * web page (captive portal, login page, error page) is rejected on its first
 * byte instead of after the page has been buffered to the timeout.
 * @returns {boolean|null} null while no non-whitespace byte has arrived yet
 */
function jsonHeadShape(bytes) {
  let index = 0;
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    index = 3;
  }
  for (; index < bytes.length; index += 1) {
    const byte = bytes[index];
    if (byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d) continue;
    return byte === 0x7b || byte === 0x5b;
  }
  return null;
}

function clean(value) {
  if (value === null || value === undefined) return null;
  const text = String(value).trim();
  return text && text !== '-' ? text : null;
}

// Names that identify hosting, cloud and VPN networks. Only used when the
// lookup gives no hosting/mobile flag, so a wrong name costs a wrong guess.
const DATACENTER_MARKERS = [
  'amazon',
  'aws',
  'google cloud',
  'google llc',
  'microsoft',
  'azure',
  'oracle',
  'alibaba',
  'tencent cloud',
  'huawei cloud',
  'digitalocean',
  'digital ocean',
  'linode',
  'akamai',
  'hetzner',
  'ovh',
  'contabo',
  'vultr',
  'choopa',
  'scaleway',
  'leaseweb',
  'netcup',
  'hostinger',
  'godaddy',
  'cloudflare',
  'fastly',
  'equinix',
  'colocation',
  'data center',
  'datacenter',
  'hosting',
  'server',
  'vpn',
  'm247',
  'psychz',
  'quadranet',
  'tzulo',
  'gcore',
  'kaopu',
  'servermania',
  'hostwinds',
  'serverhub',
  'softlayer',
  'racknerd',
  'hosthatch',
  'frantech',
  'buyvm',
];

/**
 * Guess whether an exit IP belongs to a datacenter, a mobile carrier or a
 * consumer ISP. The lookup's own hosting/mobile flags win; otherwise the
 * network names are matched against known hosting providers.
 *
 * This is a signal, not proof: a residential proxy network can exit from a
 * household IP while the thing you bought is a commercial pool, and business
 * lines sold by consumer ISPs look residential. Unknown means the endpoint gave
 * neither a flag nor a usable network name.
 */
function classifyNetwork(parts = {}) {
  if (parts.hosting === true) return 'datacenter';
  if (parts.mobile === true) return 'mobile';
  const haystack = [parts.isp, parts.organization, parts.asName, parts.domain]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
  if (!haystack) return 'unknown';
  if (DATACENTER_MARKERS.some((marker) => haystack.includes(marker))) return 'datacenter';
  return 'residential';
}

function sanitizeError(error) {
  const message = String((error && error.message) || error || 'unknown error');
  return message.replace(/\s+/g, ' ').slice(0, 240);
}

function buildAgent(proxy, secure) {
  const url = proxyUrl(proxy);
  if (proxy.protocol === 'socks4' || proxy.protocol === 'socks5') {
    return new SocksProxyAgent(url);
  }
  return secure ? new HttpsProxyAgent(url) : new HttpProxyAgent(url);
}

/**
 * Make a JSON request through a proxy.
 *
 * The proxy is the only way out: there is no direct fallback, so a request
 * the proxy cannot carry fails. Extra headers and a body are used by the ban
 * list check, which posts to an API instead of reading a lookup page.
 *
 * @param {string} url absolute http(s) URL
 * @param {object} proxy parsed proxy
 * @param {number} timeoutMs overall timeout
 * @param {AbortSignal} [signal] cancels the request
 * @param {{method?: string, headers?: object, body?: string, redirects?: number}} [options]
 */
function requestJson(url, proxy, timeoutMs, signal, options = {}) {
  const method = String(options.method || 'GET').toUpperCase();
  const body = options.body ? Buffer.from(String(options.body), 'utf8') : null;
  const extra = options.headers || {};
  const redirects = Number(options.redirects) || 0;

  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      return reject(new Error('invalid test URL'));
    }
    const secure = parsed.protocol === 'https:';
    const agent = buildAgent(proxy, secure);
    const client = secure ? https : http;
    let settled = false;

    const onAbort = () => finish(new Error('test cancelled'));
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      if (signal) signal.removeEventListener('abort', onAbort);
      agent.destroy?.();
      if (error) reject(error);
      else resolve(value);
    };

    if (signal) {
      if (signal.aborted) return finish(new Error('test cancelled'));
      signal.addEventListener('abort', onAbort, { once: true });
    }

    const headers = {
      'user-agent': userAgent,
      accept: 'application/json',
      'accept-language': 'en-US,en;q=0.9',
      ...extra,
    };
    if (body) {
      headers['content-type'] = headers['content-type'] || 'application/json';
      headers['content-length'] = String(body.length);
    }

    const request = client.request(
      parsed,
      {
        agent,
        method,
        headers,
        timeout: timeoutMs,
      },
      (response) => {
        const status = response.statusCode || 0;
        if (status >= 300 && status < 400 && response.headers.location) {
          response.resume();
          if (redirects >= MAX_REDIRECTS) return finish(new Error('too many redirects'));
          let next;
          try {
            next = new URL(response.headers.location, parsed).toString();
          } catch {
            return finish(new Error('invalid redirect'));
          }
          return requestJson(next, proxy, timeoutMs, signal, {
            ...options,
            redirects: redirects + 1,
          }).then(
            (value) => finish(null, value),
            (error) => finish(error)
          );
        }
        if (status !== 200) {
          response.resume();
          return finish(new Error(`endpoint returned HTTP ${status}`));
        }

        const contentType = String(response.headers['content-type'] || '').toLowerCase();
        if (contentType.includes('text/html')) {
          response.resume();
          return finish(new Error('endpoint returned a web page instead of JSON'));
        }

        const chunks = [];
        let size = 0;
        let head = Buffer.alloc(0);
        let headShape = null;

        response.on('data', (chunk) => {
          if (headShape === null) {
            head = Buffer.concat([head, chunk]).subarray(0, HEAD_BYTES);
            headShape = jsonHeadShape(head);
            if (headShape === false) {
              response.destroy();
              finish(new Error('endpoint returned a web page instead of JSON'));
              return;
            }
          }
          size += chunk.length;
          if (size > MAX_BODY_BYTES) {
            response.destroy();
            finish(new Error('endpoint response too large'));
            return;
          }
          chunks.push(chunk);
        });
        response.on('error', (error) => finish(error));
        response.on('end', () => {
          try {
            const text = Buffer.concat(chunks).toString('utf8');
            finish(null, JSON.parse(text));
          } catch {
            finish(new Error('endpoint returned invalid JSON'));
          }
        });
      }
    );

    if (body) request.write(body);
    request.end();

    request.on('timeout', () => {
      request.destroy(new Error('request timed out'));
    });
    request.on('error', (error) => finish(error));
  });
}

function fetchJson(url, proxy, timeoutMs, signal, redirects = 0) {
  return requestJson(url, proxy, timeoutMs, signal, { redirects });
}

/**
 * Test a proxy and resolve its exit location.
 *
 * The lookup goes through the proxy itself, with ipwho.is as the only source.
 * One source means two answers can never disagree, and the service name is
 * carried on the result so the row can show where its location came from.
 *
 * @param {object} proxy parsed proxy
 * @param {{timeoutMs?: number}} [options]
 * @returns {Promise<object>} test result matching the database columns
 */
async function testProxy(proxy, options = {}) {
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : DEFAULT_TIMEOUT_MS;
  const startedAt = Date.now();
  const errors = [];
  const controller = new AbortController();

  const attempt = (endpoint) =>
    fetchJson(endpoint.url, proxy, timeoutMs, controller.signal).then((json) => {
      const result = endpoint.normalize(json);
      if (!result.ok) throw new Error(result.error || 'lookup unavailable');
      return { ...result, source: endpoint.name || endpoint.url };
    });

  const result = await new Promise((resolve) => {
    let remaining = ENDPOINTS.length;
    let settled = false;

    for (const endpoint of ENDPOINTS) {
      attempt(endpoint).then(
        (value) => {
          if (settled) return;
          settled = true;
          controller.abort();
          resolve(value);
        },
        (error) => {
          if (!settled) errors.push(sanitizeError(error));
          remaining -= 1;
          if (remaining === 0 && !settled) {
            settled = true;
            resolve(null);
          }
        }
      );
    }
  });

  if (result) {
    return {
      status: 'working',
      latencyMs: Date.now() - startedAt,
      exitIp: result.exitIp,
      country: result.country,
      countryCode: result.countryCode,
      region: result.region,
      city: result.city,
      isp: result.isp,
      network: result.network,
      timezone: result.timezone,
      latitude: result.latitude,
      longitude: result.longitude,
      source: result.source,
      error: null,
      testedAt: new Date().toISOString(),
    };
  }

  const unique = [...new Set(errors)].filter(Boolean);
  return {
    status: 'failed',
    latencyMs: Date.now() - startedAt,
    exitIp: null,
    country: null,
    countryCode: null,
    region: null,
    city: null,
          isp: null,
      network: null,
      timezone: null,
      latitude: null,
      longitude: null,
      source: null,
      error: unique.join(' · ') || 'lookup failed',
    testedAt: new Date().toISOString(),
  };
}

/**
 * Test many proxies with bounded concurrency, reporting each result as it lands.
 */
async function testMany(proxies, concurrency, onResult) {
  let index = 0;
  const workers = [];
  const limit = Math.max(1, Math.min(Number(concurrency) || 12, MAX_CONCURRENCY));

  async function worker() {
    for (;;) {
      const current = index;
      index += 1;
      if (current >= proxies.length) return;
      const proxy = proxies[current];
      let result;
      try {
        result = await testProxy(proxy);
      } catch (error) {
        result = {
          status: 'failed',
          latencyMs: null,
          exitIp: null,
          country: null,
          countryCode: null,
          region: null,
          city: null,
          isp: null,
          timezone: null,
          latitude: null,
          longitude: null,
          error: sanitizeError(error),
          testedAt: new Date().toISOString(),
        };
      }
      onResult(proxy, result);
    }
  }

  for (let i = 0; i < Math.min(limit, proxies.length); i += 1) workers.push(worker());
  await Promise.all(workers);
}

module.exports = {
  testProxy,
  testMany,
  requestJson,
  buildAgent,
  classifyNetwork,
  ENDPOINTS,
  DEFAULT_TIMEOUT_MS,
  MAX_CONCURRENCY,
};

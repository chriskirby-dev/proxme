'use strict';

/**
 * Reputation check.
 *
 * Scamalytics publishes a fraud score and external blacklist hits for an IP
 * and needs no account or API key, but it renders them into a web page instead
 * of a JSON API. The page is loaded through the proxy being checked (see
 * page-reputation.js) and the score is read from the rendered text, so the
 * service sees the proxy and never this machine.
 *
 * APIVoid's IP reputation API is optional. When a key is saved its named
 * blacklist engines are merged into the same verdict, which makes the check
 * stricter without making a key a requirement.
 */

const { requestJson } = require('./proxy-test');

const SCAMALYTICS_URL = 'https://scamalytics.com/ip/';
const APIVOID_ENDPOINT = 'https://api.apivoid.com/v2/ip-reputation';
const TIMEOUT_MS = 25000;

// Sections that follow the two blocks we read, used to stop scanning them.
const AFTER_EXTERNAL = ['Proxies', 'Residential Proxy', 'Datacenter', 'Location', 'Operator'];
const AFTER_PROXIES = ['Residential Proxy', 'Datacenter', 'Location', 'Operator'];
const AFTER_RESIDENTIAL = ['Datacenter', 'Location', 'Operator'];

function bandForScore(score) {
  if (score >= 76) return 'very high';
  if (score >= 51) return 'high';
  if (score >= 26) return 'medium';
  return 'low';
}

function textLines(text) {
  return String(text || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

/**
 * Read "name / Yes|No" pairs from the section that starts at `title` and ends
 * at the first line that is one of `stopTitles`.
 */
function readPairs(lines, title, stopTitles) {
  const start = lines.findIndex((line) => line.toLowerCase() === title.toLowerCase());
  if (start === -1) return [];
  const pairs = [];
  for (let index = start + 1; index < lines.length; index += 1) {
    const line = lines[index];
    if (stopTitles.some((stop) => line.toLowerCase() === stop.toLowerCase())) break;
    if (!/^(yes|no)$/i.test(line)) continue;
    const name = lines[index - 1];
    if (name && !/^(yes|no)$/i.test(name)) pairs.push({ name, yes: /^yes$/i.test(line) });
  }
  return pairs;
}

/**
 * Turn Scamalytics' rendered page into the stored result.
 *
 * The page always prints "Fraud Score: N"; its "External Blacklists" section
 * lists open datasets (Firehol, Spamhaus, IPsum, ...) with Yes/No. A page
 * without a score is a blocked or changed page, never a clean result.
 */
function parseScamalytics(text, fallbackIp = '') {
  const lines = textLines(text);
  const joined = lines.join('\n');
  const scoreMatch = joined.match(/Fraud Score:\s*(\d{1,3})/i);
  if (!scoreMatch) throw new Error('Scamalytics showed no fraud score');
  const score = Math.max(0, Math.min(100, Number(scoreMatch[1])));
  const bandMatch = joined.match(/^(Very High|High|Medium|Low) Risk$/im);
  const band = (bandMatch ? bandMatch[1] : bandForScore(score)).toLowerCase();

  const blacklists = readPairs(lines, 'External Blacklists', AFTER_EXTERNAL)
    .filter((pair) => pair.yes)
    .map((pair) => pair.name);

  const proxyFlags = readPairs(lines, 'Proxies', AFTER_PROXIES)
    .filter((pair) => pair.yes)
    .map((pair) => pair.name);
  const residential = readPairs(lines, 'Residential Proxy', AFTER_RESIDENTIAL).some(
    (pair) => pair.yes && /residential proxy/i.test(pair.name)
  );

  const lists = [...blacklists];
  if (proxyFlags.some((name) => /tor exit/i.test(name))) lists.push('Tor exit node');
  if (residential) lists.push('Residential proxy');

  const ipMatch = joined.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);

  return {
    ip: String(fallbackIp || (ipMatch ? ipMatch[1] : '')).trim(),
    score,
    band,
    listed: blacklists.length > 0,
    lists: [...new Set(lists)].slice(0, 200),
    checkedAt: new Date().toISOString(),
  };
}

/** Ask APIVoid's IP reputation API about one exit IP, through the proxy. */
async function checkApivoid(proxy, ip, apiKey, options = {}) {
  const endpoint = options.apivoidEndpoint || APIVOID_ENDPOINT;
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : TIMEOUT_MS;
  if (!apiKey) throw new Error('add an APIVoid API key to use it');
  const json = await requestJson(endpoint, proxy, timeoutMs, null, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': apiKey },
    body: JSON.stringify({ ip, disable_reverse_dns: true }),
  });
  return parseReputation(json, ip);
}

/**
 * Turn an IP reputation answer into the stored result. An IP is listed when
 * any engine flagged it, when the Spamhaus DROP list contains it, or when the
 * service counted detections (even if it named no engine).
 */
function parseReputation(json, fallbackIp = '') {
  if (!json || typeof json !== 'object') throw new Error('ban check returned no data');
  const blacklists = json.blacklists || {};
  const engines =
    blacklists.engines && typeof blacklists.engines === 'object'
      ? Object.values(blacklists.engines)
      : [];
  const lists = engines
    .filter((engine) => engine && engine.detected === true)
    .map((engine) => String(engine.name || '').trim())
    .filter(Boolean);
  const information = json.information || {};
  if (information.is_spamhaus_drop === true && !lists.includes('Spamhaus DROP')) {
    lists.push('Spamhaus DROP');
  }
  const detections = Number(blacklists.detections);
  return {
    ip: String(json.ip || fallbackIp),
    listed: lists.length > 0 || (Number.isFinite(detections) && detections > 0),
    lists: lists.slice(0, 200),
    checkedAt: new Date().toISOString(),
  };
}

/**
 * Check one exit IP's reputation.
 *
 * @param {object} proxy the proxy whose exit IP is being checked, used as the way out
 * @param {string} exitIp the proxy's exit IP from its last test
 * @param {string} [apiKey] optional APIVoid key for extra blacklist engines
 * @param {{loadPage?: Function, endpoint?: string, apivoidEndpoint?: string, timeoutMs?: number}} [options]
 *   loadPage(url, proxy, timeoutMs) must render the page through that proxy.
 * @returns {Promise<{ip: string, score: number|null, band: string|null, listed: boolean, lists: string[], checkedAt: string}>}
 */
async function checkBans(proxy, exitIp, apiKey, options = {}) {
  const ip = String(exitIp || '').trim();
  if (!ip) throw new Error('test the proxy first: there is no exit IP to check');
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : TIMEOUT_MS;
  const base = String(options.endpoint || SCAMALYTICS_URL);
  const url = `${base.replace(/\/+$/, '')}/${encodeURIComponent(ip)}`;

  const jobs = [];
  if (typeof options.loadPage === 'function') {
    jobs.push(
      Promise.resolve()
        .then(() => options.loadPage(url, proxy, timeoutMs))
        .then((page) => parseScamalytics(page, ip))
    );
  } else {
    jobs.push(Promise.reject(new Error('no reputation page reader is available')));
  }
  if (apiKey) jobs.push(checkApivoid(proxy, ip, apiKey, options));

  const settled = await Promise.allSettled(jobs);
  const page = settled[0];
  const apivoid = apiKey ? settled[1] : null;

  if (page.status === 'rejected' && (!apivoid || apivoid.status === 'rejected')) {
    throw page.reason;
  }

  let score = null;
  let band = null;
  let listed = false;
  const lists = [];
  if (page.status === 'fulfilled') {
    score = page.value.score;
    band = page.value.band;
    listed = page.value.listed;
    lists.push(...page.value.lists);
  }
  if (apivoid && apivoid.status === 'fulfilled') {
    listed = listed || apivoid.value.listed;
    lists.push(...apivoid.value.lists);
  }

  return {
    ip,
    score,
    band,
    listed,
    lists: [...new Set(lists)].slice(0, 200),
    checkedAt: new Date().toISOString(),
  };
}

module.exports = {
  checkBans,
  checkApivoid,
  parseScamalytics,
  parseReputation,
  bandForScore,
  SCAMALYTICS_URL,
  APIVOID_ENDPOINT,
  TIMEOUT_MS,
};

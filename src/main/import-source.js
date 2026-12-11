'use strict';

/**
 * Recurring import sources.
 *
 * A recurring import is the paste box fed from a URL: the file is downloaded as
 * plain text and parsed by the same code as a pasted list. The download is the
 * one request ProxMe makes directly, because the list cannot be fetched through
 * a proxy that has not been imported yet; the proxies found in it are still
 * tested through themselves.
 */

const http = require('node:http');
const https = require('node:https');
const zlib = require('node:zlib');

const { userAgent } = require('./ua');

const DEFAULT_TIMEOUT_MS = 20000;
const MAX_BYTES = 8 * 1024 * 1024;
const MAX_REDIRECTS = 6;
const MAX_URL_LENGTH = 2048;
const MIN_INTERVAL_MINUTES = 5;
const MAX_INTERVAL_MINUTES = 7 * 24 * 60;

// The intervals the UI offers. Any value in the allowed range is accepted, so
// a source saved with an older option keeps working.
const INTERVAL_OPTIONS = [15, 30, 60, 180, 360, 720, 1440];

/**
 * @param {string} value
 * @returns {{ok: true, url: string} | {ok: false, error: string}}
 */
function normalizeImportUrl(value) {
  const raw = String(value || '').trim();
  if (!raw) return { ok: false, error: 'Paste a URL first' };
  if (raw.length > MAX_URL_LENGTH) return { ok: false, error: 'That URL is too long' };

  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, error: 'That is not a valid URL' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only http:// and https:// URLs are supported' };
  }
  if (!parsed.hostname) return { ok: false, error: 'That URL has no host' };
  parsed.hash = '';
  return { ok: true, url: parsed.toString() };
}

/**
 * @param {unknown} value refresh interval in minutes
 * @returns {{ok: true, minutes: number} | {ok: false, error: string}}
 */
function normalizeInterval(value) {
  const minutes = Number(value);
  if (!Number.isInteger(minutes) || minutes < MIN_INTERVAL_MINUTES || minutes > MAX_INTERVAL_MINUTES) {
    return {
      ok: false,
      error: `Refresh must be between ${MIN_INTERVAL_MINUTES} and ${MAX_INTERVAL_MINUTES} minutes`,
    };
  }
  return { ok: true, minutes };
}

/**
 * A source is due when it is enabled and its last run is at least one interval
 * old. A source that has never run is due at once.
 */
function isDue(source, now = Date.now()) {
  if (!source || !source.enabled) return false;
  const intervalMs = (Number(source.intervalMinutes) || 60) * 60 * 1000;
  if (!source.lastRunAt) return true;
  const last = Date.parse(source.lastRunAt);
  if (!Number.isFinite(last)) return true;
  return now - last >= intervalMs;
}

function decodeBody(buffer, encoding) {
  const value = String(encoding || '').toLowerCase();
  if (value.includes('gzip')) return zlib.gunzipSync(buffer);
  if (value.includes('deflate')) {
    try {
      return zlib.inflateSync(buffer);
    } catch {
      return zlib.inflateRawSync(buffer);
    }
  }
  if (value.includes('br')) return zlib.brotliDecompressSync(buffer);
  return buffer;
}

function sanitizeFailure(error) {
  const code = error && error.code;
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return 'the list host could not be found';
  if (code === 'ECONNREFUSED') return 'the list host refused the connection';
  if (code === 'ETIMEDOUT' || code === 'ECONNRESET') return 'the list host did not respond';
  return String((error && error.message) || error || 'download failed')
    .replace(/\s+/g, ' ')
    .slice(0, 240);
}

/**
 * Download a proxy list as plain text.
 *
 * The file is capped so a misconfigured URL cannot fill memory, redirects are
 * followed, and an HTML page is refused on arrival: a paste site's viewer page
 * is not a list.
 *
 * @param {string} url
 * @param {{timeoutMs?: number, maxBytes?: number, redirects?: number}} [options]
 * @returns {Promise<{text: string, bytes: number, url: string}>}
 */
function fetchText(url, options = {}) {
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : DEFAULT_TIMEOUT_MS;
  const maxBytes = Number(options.maxBytes) > 0 ? Number(options.maxBytes) : MAX_BYTES;
  const redirects = Number(options.redirects) || 0;

  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      return reject(new Error('invalid URL'));
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return reject(new Error('only http:// and https:// URLs are supported'));
    }

    const client = parsed.protocol === 'https:' ? https : http;
    let settled = false;
    let timer = null;

    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (error) reject(error);
      else resolve(value);
    };

    const request = client.request(
      parsed,
      {
        method: 'GET',
        headers: {
          'user-agent': userAgent,
          accept: 'text/plain,text/*;q=0.9,*/*;q=0.5',
          'accept-encoding': 'gzip, deflate, br',
        },
        timeout: timeoutMs,
      },
      (response) => {
        const status = response.statusCode || 0;
        if (status >= 300 && status < 400 && response.headers.location) {
          response.resume();
          if (redirects >= MAX_REDIRECTS) return finish(new Error('the URL redirected too many times'));
          let next;
          try {
            next = new URL(response.headers.location, parsed).toString();
          } catch {
            return finish(new Error('the URL redirected somewhere invalid'));
          }
          return fetchText(next, { ...options, timeoutMs, maxBytes, redirects: redirects + 1 }).then(
            (value) => finish(null, value),
            (error) => finish(error)
          );
        }
        if (status !== 200) {
          response.resume();
          return finish(new Error(`the URL answered HTTP ${status}`));
        }

        const chunks = [];
        let size = 0;
        response.on('data', (chunk) => {
          size += chunk.length;
          if (size > maxBytes) {
            response.destroy();
            finish(new Error('the file is too large'));
            return;
          }
          chunks.push(chunk);
        });
        response.on('error', (error) => finish(new Error(sanitizeFailure(error))));
        response.on('end', () => {
          let text;
          try {
            text = decodeBody(Buffer.concat(chunks), response.headers['content-encoding']).toString('utf8');
          } catch {
            return finish(new Error('the file could not be decoded'));
          }
          const trimmed = text.trim();
          if (!trimmed) return finish(new Error('the URL returned an empty file'));
          if (/^<(!doctype|html|head|body|\?xml)/i.test(trimmed)) {
            return finish(new Error('the URL returned a web page, not a proxy list'));
          }
          finish(null, { text, bytes: size, url: parsed.toString() });
        });
      }
    );

    timer = setTimeout(() => request.destroy(new Error('the download timed out')), timeoutMs);
    request.on('timeout', () => request.destroy(new Error('the download timed out')));
    request.on('error', (error) => finish(new Error(sanitizeFailure(error))));
    request.end();
  });
}

module.exports = {
  DEFAULT_TIMEOUT_MS,
  INTERVAL_OPTIONS,
  MIN_INTERVAL_MINUTES,
  MAX_INTERVAL_MINUTES,
  normalizeImportUrl,
  normalizeInterval,
  isDue,
  fetchText,
};

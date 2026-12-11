'use strict';

/**
 * Reputation page reader.
 *
 * Some reputation services publish their score only as a rendered web page.
 * Scamalytics is one of them, and it needs no account or key, so its page is
 * loaded in a hidden Electron window and the text is read back.
 *
 * The window's session is forced through the local relay to the proxy whose
 * exit IP is being checked, exactly like a profile window: the service sees the
 * proxy, never this machine, and there is no direct fallback. Images, fonts and
 * media are cancelled so a check costs the proxy a few dozen kilobytes.
 */

const crypto = require('node:crypto');
const { BrowserWindow } = require('electron');

const ua = require('./ua');

const READ_TIMEOUT_MS = 25000;
const POLL_MS = 400;

// The page is ready once one of these appears in its rendered text.
const READY_PATTERN = /Fraud Score|External Blacklists/i;

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const TIMED_OUT = Symbol('timed out');

/** Resolve with the promise's value, or TIMED_OUT once the budget is spent. */
const bound = (promise, ms) => Promise.race([promise, delay(ms).then(() => TIMED_OUT)]);

class PageReader {
  constructor({ relayPool }) {
    this.relayPool = relayPool;
  }

  /**
   * Load a page through a proxy and return the rendered body text.
   *
   * @param {string} url absolute http(s) URL
   * @param {object} proxy parsed proxy record
   * @param {number} [timeoutMs]
   * @returns {Promise<string>}
   */
  async read(url, proxy, timeoutMs) {
    const limit = Number(timeoutMs) > 0 ? Number(timeoutMs) : READ_TIMEOUT_MS;
    const relayKey = `reputation:${crypto.randomUUID()}`;
    const partition = `proxme-reputation-${crypto.randomUUID()}`;

    const relay = await this.relayPool.acquire(relayKey, proxy);

    const win = new BrowserWindow({
      show: false,
      width: 1000,
      height: 800,
      webPreferences: {
        partition,
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        spellcheck: false,
        backgroundThrottling: false,
        images: false,
      },
    });

    const ses = win.webContents.session;
    try {
      ses.setUserAgent(ua.userAgent, ua.acceptLanguages);
      ses.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
      ses.setPermissionCheckHandler(() => false);
      if (typeof ses.setSpellCheckerEnabled === 'function') ses.setSpellCheckerEnabled(false);
      ses.webRequest.onBeforeRequest({ urls: ['*://*/*'] }, (details, callback) => {
        const type = details.resourceType;
        callback({ cancel: type === 'image' || type === 'media' || type === 'font' });
      });
      // Without the proxy applied there is nothing safe to load: fail the
      // check rather than request the page directly.
      const applied = await bound(
        ses.setProxy({
          mode: 'fixed_servers',
          proxyRules: `http://127.0.0.1:${relay.port}`,
          proxyBypassRules: '<-loopback>',
        }),
        8000
      );
      if (applied === TIMED_OUT) throw new Error('could not apply the proxy to the check window');

      const deadline = Date.now() + limit;
      // A proxy that stalls can leave navigation pending forever, so every step
      // is bounded: the page below is polled until the deadline, and an empty
      // result is a failure rather than a clean score.
      await bound(win.loadURL(url).catch(() => ''), Math.max(1000, Math.min(limit, 20000)));

      let text = '';
      while (Date.now() < deadline) {
        const value = await bound(
          win.webContents
            .executeJavaScript('document.body ? document.body.innerText : ""', true)
            .catch(() => ''),
          5000
        );
        text = typeof value === 'string' ? value : text;
        if (READY_PATTERN.test(text)) return text;
        await delay(POLL_MS);
      }
      if (text) return text;
      throw new Error('the reputation page did not render');
    } finally {
      try {
        win.destroy();
      } catch {
        /* the window may already be gone */
      }
      this.relayPool.release(relayKey).catch(() => {});
      // Non-persistent partition: everything dies with the session, so this is
      // best effort and must never hold the check open.
      ses.clearStorageData().catch(() => {});
      ses.clearCache().catch(() => {});
    }
  }
}

module.exports = { PageReader, READ_TIMEOUT_MS };

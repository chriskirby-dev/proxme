'use strict';

/**
 * The list of recurring imports.
 *
 * Each source is a URL plus an interval. Adding one imports its file right
 * away; a timer then re-runs it whenever its interval is up. The text goes
 * through the same import path as the paste box, so both produce identical
 * rows, duplicates are skipped the same way and the same test-after-adding
 * rule applies.
 */

const crypto = require('node:crypto');

const { normalizeProtocol } = require('./proxy-parse');
const { normalizeImportUrl, normalizeInterval, isDue, fetchText } = require('./import-source');

const TICK_MS = 60 * 1000;
const FIRST_TICK_MS = 4000;

class ImportSources {
  constructor({
    store,
    importText,
    testIds,
    notify = () => {},
    log = () => {},
    fetcher = fetchText,
  }) {
    this.store = store;
    this.importText = importText;
    this.testIds = testIds;
    this.notify = notify;
    this.log = log;
    this.fetcher = fetcher;
    this.running = new Set();
    this.timer = null;
    this.firstTimer = null;
    this.chain = Promise.resolve();
  }

  list() {
    return this.store.listImportSources();
  }

  start() {
    if (this.timer) return;
    // One pass shortly after boot picks up anything that fell due while the
    // app was closed, then every source is checked once a minute.
    this.firstTimer = setTimeout(() => {
      this.firstTimer = null;
      this.tick();
    }, FIRST_TICK_MS);
    this.firstTimer.unref?.();
    this.timer = setInterval(() => this.tick(), TICK_MS);
    this.timer.unref?.();
  }

  stop() {
    if (this.firstTimer) clearTimeout(this.firstTimer);
    if (this.timer) clearInterval(this.timer);
    this.firstTimer = null;
    this.timer = null;
  }

  /** Queue every source whose interval has passed. Runs never overlap. */
  tick() {
    for (const source of this.store.listImportSources()) {
      if (!isDue(source)) continue;
      if (this.running.has(source.id)) continue;
      this.chain = this.chain
        .then(() => this.run(source.id))
        .catch((error) =>
          this.log('[ProxMe] Recurring import failed:', String((error && error.message) || error))
        );
    }
  }

  /**
   * Add a URL, or update the existing source for that URL.
   * The first fetch happens immediately so adding a source shows its result.
   */
  async add(payload = {}) {
    const url = normalizeImportUrl(payload.url);
    if (!url.ok) throw new Error(url.error);
    const interval = normalizeInterval(payload.intervalMinutes);
    if (!interval.ok) throw new Error(interval.error);
    const protocol = normalizeProtocol(payload.protocol) || 'http';
    const testAfterImport = Boolean(payload.testAfterImport);

    const existing = this.store.getImportSourceByUrl(url.url);
    if (existing) {
      this.store.updateImportSource(existing.id, {
        protocol,
        intervalMinutes: interval.minutes,
        testAfterImport,
        enabled: true,
      });
      const run = await this.run(existing.id);
      return { created: false, ...run };
    }

    const id = crypto.randomUUID();
    this.store.addImportSource({
      id,
      url: url.url,
      protocol,
      intervalMinutes: interval.minutes,
      testAfterImport,
    });
    const run = await this.run(id);
    return { created: true, ...run };
  }

  update(id, patch = {}) {
    const source = this.store.getImportSource(id);
    if (!source) throw new Error('Import not found');

    const next = {};
    if (patch.enabled !== undefined) next.enabled = Boolean(patch.enabled);
    if (patch.testAfterImport !== undefined) next.testAfterImport = Boolean(patch.testAfterImport);
    if (patch.protocol !== undefined) {
      const protocol = normalizeProtocol(patch.protocol);
      if (!protocol) throw new Error('Unsupported protocol');
      next.protocol = protocol;
    }
    if (patch.intervalMinutes !== undefined) {
      const interval = normalizeInterval(patch.intervalMinutes);
      if (!interval.ok) throw new Error(interval.error);
      next.intervalMinutes = interval.minutes;
    }

    this.store.updateImportSource(id, next);
    this.notify();
    return this.store.getImportSource(id);
  }

  remove(id) {
    const source = this.store.getImportSource(id);
    if (!source) throw new Error('Import not found');
    this.store.deleteImportSource(id);
    this.notify();
    return { deleted: 1 };
  }

  /**
   * Fetch one source and import it.
   *
   * A failure (bad URL, HTTP error, web page instead of a list, no proxy
   * lines) is recorded on the source and returned, not thrown: the list keeps
   * the row so the next attempt is visible and the schedule keeps running.
   */
  async run(id) {
    const source = this.store.getImportSource(id);
    if (!source) throw new Error('Import not found');
    if (this.running.has(id)) {
      return { source, result: { ok: false, error: 'A fetch is already running' } };
    }

    this.running.add(id);
    let result;
    try {
      const download = await this.fetcher(source.url);
      const imported = this.importText(download.text, source.protocol);
      if (!imported.valid) throw new Error('no proxy lines were found in the file');

      this.store.recordImportRun(id, {
        status: 'ok',
        error: null,
        added: imported.added,
        duplicates: imported.duplicates,
        seen: imported.valid,
        invalid: imported.invalid.length,
      });

      result = {
        ok: true,
        added: imported.added,
        duplicates: imported.duplicates,
        invalid: imported.invalid.length,
        archivedSkipped: imported.archivedSkipped,
        fresh: imported.untestedIds.length,
      };

      // Testing continues in the background; rows stream back over proxy:update.
      if (source.testAfterImport && imported.untestedIds.length) {
        this.testIds(imported.untestedIds);
      }
    } catch (error) {
      const message = String((error && error.message) || error || 'fetch failed').slice(0, 240);
      this.store.recordImportRun(id, { status: 'error', error: message });
      result = { ok: false, error: message };
    } finally {
      this.running.delete(id);
    }

    this.notify();
    return { source: this.store.getImportSource(id), result };
  }
}

module.exports = { ImportSources };

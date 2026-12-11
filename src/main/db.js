'use strict';

/**
 * SQLite storage (sql.js, pure WASM) persisted to a single file.
 *
 * All data stays in the user-data directory. Nothing is sent anywhere by the
 * store itself; proxy tests are the only outbound traffic and they always go
 * through the proxy being tested.
 */

const fs = require('node:fs');
const path = require('node:path');
const initSqlJs = require('sql.js');

const SCHEMA_VERSION = 7;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS proxies (
  id TEXT PRIMARY KEY,
  raw TEXT NOT NULL,
  protocol TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  has_auth INTEGER NOT NULL DEFAULT 0,
  auth_enc TEXT,
  auth_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'untested',
  last_error TEXT,
  latency_ms INTEGER,
  exit_ip TEXT,
  country TEXT,
  country_code TEXT,
  region TEXT,
  city TEXT,
  isp TEXT,
  timezone TEXT,
  latitude REAL,
  longitude REAL,
  geo_source TEXT,
  network_type TEXT,
  ban_status TEXT,
  ban_score INTEGER,
  ban_band TEXT,
  ban_lists TEXT,
  ban_checked_at TEXT,
  tested_at TEXT,
  archived_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(protocol, host, port, auth_hash)
);

CREATE TABLE IF NOT EXISTS profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  proxy_id TEXT REFERENCES proxies(id) ON DELETE SET NULL,
  partition TEXT NOT NULL UNIQUE,
  user_agent TEXT,
  wipe_on_close INTEGER NOT NULL DEFAULT 0,
  notes TEXT,
  created_at TEXT NOT NULL,
  last_opened_at TEXT,
  open_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS import_sources (
  id TEXT PRIMARY KEY,
  url TEXT NOT NULL UNIQUE,
  protocol TEXT NOT NULL DEFAULT 'http',
  interval_minutes INTEGER NOT NULL DEFAULT 60,
  test_after_import INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_run_at TEXT,
  last_status TEXT,
  last_error TEXT,
  last_added INTEGER,
  last_duplicates INTEGER,
  last_seen INTEGER,
  last_invalid INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
`;

const ISO = () => new Date().toISOString();

/** Blacklist engine names are stored as a JSON array. */
function parseBanLists(value) {
  if (!value) return [];
  try {
    const list = JSON.parse(value);
    return Array.isArray(list) ? list.filter(Boolean).map(String) : [];
  } catch {
    return [];
  }
}

class Store {
  constructor(file) {
    this.file = file;
    this.db = null;
    this.flushTimer = null;
    this.dirty = false;
    this.closed = false;
  }

  static async open(file) {
    const store = new Store(file);
    await store.init();
    return store;
  }

  async init() {
    const wasmPath = require.resolve('sql.js/dist/sql-wasm.wasm');
    const SQL = await initSqlJs({ wasmBinary: fs.readFileSync(wasmPath) });
    const existing = fs.existsSync(this.file) ? fs.readFileSync(this.file) : null;
    this.db = new SQL.Database(existing || undefined);
    this.db.run('PRAGMA foreign_keys = ON');
    this.db.run(SCHEMA);
    this.migrateSchema();
    this.setUserVersion(SCHEMA_VERSION);
    this.flushNow();
  }

  /** Add columns introduced after the first schema without losing data. */
  migrateSchema() {
    const info = this.db.exec('PRAGMA table_info(proxies)');
    const columns = info && info[0] ? info[0].values.map((row) => row[1]) : [];
    if (!columns.includes('archived_at')) {
      this.db.run('ALTER TABLE proxies ADD COLUMN archived_at TEXT');
    }
    if (!columns.includes('network_type')) {
      this.db.run('ALTER TABLE proxies ADD COLUMN network_type TEXT');
    }
    if (!columns.includes('ban_status')) {
      this.db.run('ALTER TABLE proxies ADD COLUMN ban_status TEXT');
    }
    if (!columns.includes('ban_lists')) {
      this.db.run('ALTER TABLE proxies ADD COLUMN ban_lists TEXT');
    }
    if (!columns.includes('ban_checked_at')) {
      this.db.run('ALTER TABLE proxies ADD COLUMN ban_checked_at TEXT');
    }
    if (!columns.includes('ban_score')) {
      this.db.run('ALTER TABLE proxies ADD COLUMN ban_score INTEGER');
    }
    if (!columns.includes('ban_band')) {
      this.db.run('ALTER TABLE proxies ADD COLUMN ban_band TEXT');
    }
    if (!columns.includes('geo_source')) {
      this.db.run('ALTER TABLE proxies ADD COLUMN geo_source TEXT');
    }
  }

  getUserVersion() {
    const result = this.db.exec('PRAGMA user_version');
    return Number(result?.[0]?.values?.[0]?.[0] || 0);
  }

  setUserVersion(version) {
    this.db.run(`PRAGMA user_version = ${Number(version) || 0}`);
  }

  /* ---------------------------------------------------------------- */
  /* internals                                                         */
  /* ---------------------------------------------------------------- */

  run(sql, params = []) {
    if (this.closed) throw new Error('database is closed');
    this.db.run(sql, params);
    this.scheduleFlush();
  }

  all(sql, params = []) {
    const stmt = this.db.prepare(sql);
    try {
      stmt.bind(params);
      const rows = [];
      while (stmt.step()) rows.push(stmt.getAsObject());
      return rows;
    } finally {
      stmt.free();
    }
  }

  get(sql, params = []) {
    return this.all(sql, params)[0] || null;
  }

  scheduleFlush() {
    this.dirty = true;
    if (this.flushTimer || this.closed) return;
    this.flushTimer = setTimeout(() => {
      this.flushTimer = null;
      this.flushNow();
    }, 150);
  }

  flushNow() {
    if (!this.db) return;
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    const data = Buffer.from(this.db.export());
    const tmp = `${this.file}.tmp`;
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(tmp, data);
    fs.renameSync(tmp, this.file);
    this.dirty = false;
  }

  close() {
    if (this.closed) return;
    this.flushNow();
    this.closed = true;
    try {
      this.db.close();
    } catch {
      /* ignore */
    }
  }

  /* ---------------------------------------------------------------- */
  /* proxies                                                           */
  /* ---------------------------------------------------------------- */

  mapProxy(row) {
    if (!row) return null;
    return {
      id: row.id,
      raw: row.raw,
      protocol: row.protocol,
      host: row.host,
      port: Number(row.port),
      hasAuth: Boolean(row.has_auth),
      authEnc: row.auth_enc || null,
      authHash: row.auth_hash || '',
      status: row.status,
      lastError: row.last_error || null,
      latencyMs: row.latency_ms === null ? null : Number(row.latency_ms),
      exitIp: row.exit_ip || null,
      country: row.country || null,
      countryCode: row.country_code || null,
      region: row.region || null,
      city: row.city || null,
      isp: row.isp || null,
      networkType: row.network_type || null,
      banStatus: row.ban_status || null,
      banScore: row.ban_score === null || row.ban_score === undefined ? null : Number(row.ban_score),
      banBand: row.ban_band || null,
      banLists: parseBanLists(row.ban_lists),
      banCheckedAt: row.ban_checked_at || null,
      timezone: row.timezone || null,
      latitude: row.latitude === null ? null : Number(row.latitude),
      longitude: row.longitude === null ? null : Number(row.longitude),
      geoSource: row.geo_source || null,
      testedAt: row.tested_at || null,
      archivedAt: row.archived_at || null,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  listProxies() {
    return this.all('SELECT * FROM proxies ORDER BY created_at DESC').map((row) => this.mapProxy(row));
  }

  getProxy(id) {
    return this.mapProxy(this.get('SELECT * FROM proxies WHERE id = ?', [id]));
  }

  /**
   * Insert proxy records. Existing records (same protocol/host/port/credentials)
   * are refreshed but keep their test results.
   * @returns {{added: number, duplicates: number}}
   */
  insertProxies(items) {
    let added = 0;
    let duplicates = 0;
    const entries = [];
    this.db.run('BEGIN');
    try {
      for (const item of items) {
        const timestamp = ISO();
        const authHash = item.authHash || '';
        // Look the row up before the upsert: afterwards it always exists, so
        // that cannot tell a new proxy from one already stored.
        const existing = this.get(
          'SELECT id FROM proxies WHERE protocol = ? AND host = ? AND port = ? AND auth_hash = ?',
          [item.protocol, item.host, item.port, authHash]
        );
        this.db.run(
          `INSERT INTO proxies
             (id, raw, protocol, host, port, has_auth, auth_enc, auth_hash, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(protocol, host, port, auth_hash) DO UPDATE SET
             raw = excluded.raw,
             updated_at = excluded.updated_at`,
          [
            item.id,
            item.raw,
            item.protocol,
            item.host,
            item.port,
            item.hasAuth ? 1 : 0,
            item.authEnc || null,
            authHash,
            timestamp,
            timestamp,
          ]
        );
        if (existing) duplicates += 1;
        else added += 1;
        entries.push({ id: existing ? existing.id : item.id, created: !existing });
      }
      this.db.run('COMMIT');
    } catch (error) {
      this.db.run('ROLLBACK');
      throw error;
    }
    this.scheduleFlush();
    return { added, duplicates, entries };
  }

  updateProxyTest(id, result) {
    const timestamp = ISO();
    this.run(
      `UPDATE proxies SET
         status = ?,
         latency_ms = ?,
         exit_ip = ?,
         country = ?,
         country_code = ?,
         region = ?,
         city = ?,
         isp = ?,
         network_type = ?,
         ban_status = NULL,
         ban_score = NULL,
         ban_band = NULL,
         ban_lists = NULL,
         ban_checked_at = NULL,
         timezone = ?,
         latitude = ?,
         longitude = ?,
         geo_source = ?,
         last_error = ?,
         tested_at = ?,
         updated_at = ?
       WHERE id = ?`,
      [
        result.status || 'failed',
        result.latencyMs ?? null,
        result.exitIp || null,
        result.country || null,
        result.countryCode || null,
        result.region || null,
        result.city || null,
        result.isp || null,
        result.network || null,
        result.timezone || null,
        result.latitude ?? null,
        result.longitude ?? null,
        result.source || null,
        result.error || null,
        timestamp,
        timestamp,
        id,
      ]
    );
  }

  /** Store a ban list check; a new test clears it again. */
  updateProxyBan(id, result) {
    const timestamp = ISO();
    const lists = Array.isArray(result.lists) ? result.lists.slice(0, 200) : [];
    this.run(
      `UPDATE proxies SET
         ban_status = ?,
         ban_score = ?,
         ban_band = ?,
         ban_lists = ?,
         ban_checked_at = ?,
         updated_at = ?
       WHERE id = ?`,
      [
        result.listed ? 'listed' : 'clean',
        Number.isFinite(Number(result.score)) && result.score !== null ? Number(result.score) : null,
        result.band || null,
        JSON.stringify(lists),
        result.checkedAt || timestamp,
        timestamp,
        id,
      ]
    );
  }

  deleteProxies(ids) {
    if (!ids.length) return 0;
    const placeholders = ids.map(() => '?').join(', ');
    this.run(`DELETE FROM proxies WHERE id IN (${placeholders})`, ids);
    return ids.length;
  }

  deleteFailedProxies() {
    const row = this.get('SELECT COUNT(*) AS count FROM proxies WHERE status = ?', ['failed']);
    const count = Number(row?.count || 0);
    this.run('DELETE FROM proxies WHERE status = ?', ['failed']);
    return count;
  }

  deleteUntestedProxies() {
    const row = this.get('SELECT COUNT(*) AS count FROM proxies WHERE status = ?', ['untested']);
    const count = Number(row?.count || 0);
    this.run('DELETE FROM proxies WHERE status = ?', ['untested']);
    return count;
  }

  /**
   * Hide every failed proxy from the main list without deleting it.
   * @returns {number} how many proxies were archived
   */
  archiveFailedProxies() {
    const row = this.get(
      "SELECT COUNT(*) AS count FROM proxies WHERE status = 'failed' AND archived_at IS NULL"
    );
    const count = Number(row?.count || 0);
    if (count > 0) {
      const timestamp = ISO();
      this.run(
        "UPDATE proxies SET archived_at = ?, updated_at = ? WHERE status = 'failed' AND archived_at IS NULL",
        [timestamp, timestamp]
      );
    }
    return count;
  }

  unarchiveProxy(id) {
    this.run('UPDATE proxies SET archived_at = NULL, updated_at = ? WHERE id = ?', [ISO(), id]);
    return this.getProxy(id);
  }

  /** Clear an archived proxy's results so its next test starts from scratch. */
  resetProxyForRetest(id) {
    this.run(
      `UPDATE proxies SET
         status = 'untested',
         last_error = NULL,
         latency_ms = NULL,
         exit_ip = NULL,
         country = NULL,
         country_code = NULL,
         region = NULL,
         city = NULL,
         isp = NULL,
         network_type = NULL,
         timezone = NULL,
         latitude = NULL,
         longitude = NULL,
         geo_source = NULL,
         tested_at = NULL,
         archived_at = NULL,
         updated_at = ?
       WHERE id = ?`,
      [ISO(), id]
    );
    return this.getProxy(id);
  }

  stats() {
    const row = this.get(
      `SELECT
         COUNT(*) AS total,
         SUM(CASE WHEN status = 'working' THEN 1 ELSE 0 END) AS working,
         SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
         SUM(CASE WHEN status = 'untested' THEN 1 ELSE 0 END) AS untested
       FROM proxies`,
      []
    ) || {};
    const profileRow = this.get('SELECT COUNT(*) AS profiles FROM profiles', []) || {};
    const countryRow = this.get(
      `SELECT COUNT(DISTINCT country_code) AS countries FROM proxies WHERE status = 'working' AND country_code IS NOT NULL AND country_code != ''`,
      []
    ) || {};
    return {
      total: Number(row.total || 0),
      working: Number(row.working || 0),
      failed: Number(row.failed || 0),
      untested: Number(row.untested || 0),
      profiles: Number(profileRow.profiles || 0),
      countries: Number(countryRow.countries || 0),
    };
  }

  /* ---------------------------------------------------------------- */
  /* profiles                                                          */
  /* ---------------------------------------------------------------- */

  mapProfile(row) {
    if (!row) return null;
    return {
      id: row.id,
      name: row.name,
      proxyId: row.proxy_id || null,
      partition: row.partition,
      userAgent: row.user_agent || null,
      wipeOnClose: Boolean(row.wipe_on_close),
      notes: row.notes || '',
      createdAt: row.created_at,
      lastOpenedAt: row.last_opened_at || null,
      openCount: Number(row.open_count || 0),
      proxy: row.proxy_protocol
        ? {
            protocol: row.proxy_protocol,
            host: row.proxy_host,
            port: Number(row.proxy_port),
            status: row.proxy_status,
            country: row.proxy_country,
            countryCode: row.proxy_country_code,
            city: row.proxy_city,
            exitIp: row.proxy_exit_ip,
          }
        : null,
    };
  }

  listProfiles() {
    return this.all(
      `SELECT pr.*,
              p.protocol AS proxy_protocol,
              p.host AS proxy_host,
              p.port AS proxy_port,
              p.status AS proxy_status,
              p.country AS proxy_country,
              p.country_code AS proxy_country_code,
              p.city AS proxy_city,
              p.exit_ip AS proxy_exit_ip
         FROM profiles pr
         LEFT JOIN proxies p ON p.id = pr.proxy_id
        ORDER BY COALESCE(pr.last_opened_at, pr.created_at) DESC`
    ).map((row) => this.mapProfile(row));
  }

  getProfile(id) {
    return this.mapProfile(
      this.get(
        `SELECT pr.*,
                p.protocol AS proxy_protocol,
                p.host AS proxy_host,
                p.port AS proxy_port,
                p.status AS proxy_status,
                p.country AS proxy_country,
                p.country_code AS proxy_country_code,
                p.city AS proxy_city,
                p.exit_ip AS proxy_exit_ip
           FROM profiles pr
           LEFT JOIN proxies p ON p.id = pr.proxy_id
          WHERE pr.id = ?`,
        [id]
      )
    );
  }

  createProfile(profile) {
    const timestamp = ISO();
    this.run(
      `INSERT INTO profiles
         (id, name, proxy_id, partition, user_agent, wipe_on_close, notes, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        profile.id,
        profile.name,
        profile.proxyId || null,
        profile.partition,
        profile.userAgent || null,
        profile.wipeOnClose ? 1 : 0,
        profile.notes || '',
        timestamp,
      ]
    );
    return this.getProfile(profile.id);
  }

  touchProfile(id) {
    this.run(
      'UPDATE profiles SET last_opened_at = ?, open_count = open_count + 1 WHERE id = ?',
      [ISO(), id]
    );
  }

  deleteProfile(id) {
    this.run('DELETE FROM profiles WHERE id = ?', [id]);
  }

  countProfilesForProxy(proxyId) {
    const row = this.get('SELECT COUNT(*) AS count FROM profiles WHERE proxy_id = ?', [proxyId]);
    return Number(row?.count || 0);
  }

  /* ---------------------------------------------------------------- */
  /* recurring imports                                                 */
  /* ---------------------------------------------------------------- */

  mapImportSource(row) {
    if (!row) return null;
    const count = (value) =>
      value === null || value === undefined ? null : Number(value);
    return {
      id: row.id,
      url: row.url,
      protocol: row.protocol,
      intervalMinutes: Number(row.interval_minutes) || 60,
      testAfterImport: Boolean(row.test_after_import),
      enabled: Boolean(row.enabled),
      lastRunAt: row.last_run_at || null,
      lastStatus: row.last_status || null,
      lastError: row.last_error || null,
      lastAdded: count(row.last_added),
      lastDuplicates: count(row.last_duplicates),
      lastSeen: count(row.last_seen),
      lastInvalid: count(row.last_invalid),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  listImportSources() {
    return this.all('SELECT * FROM import_sources ORDER BY created_at ASC').map((row) =>
      this.mapImportSource(row)
    );
  }

  getImportSource(id) {
    return this.mapImportSource(this.get('SELECT * FROM import_sources WHERE id = ?', [id]));
  }

  getImportSourceByUrl(url) {
    return this.mapImportSource(this.get('SELECT * FROM import_sources WHERE url = ?', [url]));
  }

  addImportSource(source) {
    const timestamp = ISO();
    this.run(
      `INSERT INTO import_sources
         (id, url, protocol, interval_minutes, test_after_import, enabled, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 1, ?, ?)`,
      [
        source.id,
        source.url,
        source.protocol || 'http',
        Number(source.intervalMinutes) || 60,
        source.testAfterImport ? 1 : 0,
        timestamp,
        timestamp,
      ]
    );
    return this.getImportSource(source.id);
  }

  updateImportSource(id, patch = {}) {
    const columns = { protocol: 'protocol', intervalMinutes: 'interval_minutes', testAfterImport: 'test_after_import', enabled: 'enabled' };
    const sets = [];
    const values = [];
    for (const [key, column] of Object.entries(columns)) {
      if (patch[key] === undefined) continue;
      sets.push(`${column} = ?`);
      if (key === 'testAfterImport' || key === 'enabled') values.push(patch[key] ? 1 : 0);
      else values.push(patch[key]);
    }
    if (!sets.length) return this.getImportSource(id);
    sets.push('updated_at = ?');
    values.push(ISO(), id);
    this.run(`UPDATE import_sources SET ${sets.join(', ')} WHERE id = ?`, values);
    return this.getImportSource(id);
  }

  /** Record how the last fetch went; a failed run keeps the source on the list. */
  recordImportRun(id, result = {}) {
    const count = (value) =>
      value === null || value === undefined || !Number.isFinite(Number(value)) ? null : Number(value);
    const timestamp = ISO();
    this.run(
      `UPDATE import_sources SET
         last_run_at = ?,
         last_status = ?,
         last_error = ?,
         last_added = ?,
         last_duplicates = ?,
         last_seen = ?,
         last_invalid = ?,
         updated_at = ?
       WHERE id = ?`,
      [
        timestamp,
        result.status === 'ok' ? 'ok' : 'error',
        result.error || null,
        count(result.added),
        count(result.duplicates),
        count(result.seen),
        count(result.invalid),
        timestamp,
        id,
      ]
    );
    return this.getImportSource(id);
  }

  deleteImportSource(id) {
    this.run('DELETE FROM import_sources WHERE id = ?', [id]);
    return 1;
  }

  /* ---------------------------------------------------------------- */
  /* settings                                                          */
  /* ---------------------------------------------------------------- */

  getSetting(key, fallback = null) {
    const row = this.get('SELECT value FROM settings WHERE key = ?', [key]);
    if (!row) return fallback;
    try {
      return JSON.parse(row.value);
    } catch {
      return row.value;
    }
  }

  setSetting(key, value) {
    this.run(
      'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      [key, JSON.stringify(value)]
    );
  }

  deleteSetting(key) {
    this.run('DELETE FROM settings WHERE key = ?', [key]);
  }
}

module.exports = { Store, SCHEMA_VERSION };

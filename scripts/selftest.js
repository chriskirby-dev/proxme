'use strict';

/**
 * Self-test for the parts that do not need a running Electron app.
 *
 *   node scripts/selftest.js
 *
 * Covers proxy parsing, the persisted SQLite store, the loopback relay
 * (HTTP CONNECT, plain HTTP, SOCKS4a and authenticated SOCKS5), the
 * failed-proxy path and the ban list check. All servers are local; the only
 * outbound attempt is a
 * test of a closed port, which fails immediately without reaching the
 * network. Run it from the project root.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

const { parseProxyLine, parseProxyList, proxyUrl } = require('../src/main/proxy-parse');
const { Store } = require('../src/main/db');
const { Relay } = require('../src/main/relay');
const {
  testProxy,
  requestJson,
  classifyNetwork,
  ENDPOINTS,
} = require('../src/main/proxy-test');
const { checkBans, checkApivoid, parseScamalytics, parseReputation } = require('../src/main/ban-check');
const {
  normalizeImportUrl,
  normalizeInterval,
  isDue,
  fetchText,
} = require('../src/main/import-source');
const { ImportSources } = require('../src/main/import-sources');

let failures = 0;
let passes = 0;

function check(name, fn) {
  try {
    const result = fn();
    if (result && typeof result.then === 'function') {
      return result.then(
        () => pass(name),
        (error) => fail(name, error)
      );
    }
    return pass(name);
  } catch (error) {
    return fail(name, error);
  }
}

function pass(name) {
  passes += 1;
  console.log(`  PASS  ${name}`);
}

function fail(name, error) {
  failures += 1;
  console.log(`  FAIL  ${name}`);
  console.log(`        ${(error && error.message) || error}`);
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    try {
      server.close(() => resolve());
    } catch {
      resolve();
    }
  });
}

/* ------------------------------------------------------------------ */
/* Parsing                                                             */
/* ------------------------------------------------------------------ */

async function testParsing() {
  await check('parses host:port', () => {
    const result = parseProxyLine('198.51.100.7:8080');
    assert.equal(result.ok, true);
    assert.equal(result.proxy.protocol, 'http');
    assert.equal(result.proxy.host, '198.51.100.7');
    assert.equal(result.proxy.port, 8080);
  });

  await check('parses scheme and credentials', () => {
    const result = parseProxyLine('socks5://agent:secret@203.0.113.4:1080');
    assert.equal(result.ok, true);
    assert.equal(result.proxy.protocol, 'socks5');
    assert.equal(result.proxy.username, 'agent');
    assert.equal(result.proxy.password, 'secret');
    assert.equal(result.proxy.hasAuth, true);
  });

  await check('parses host:port:user:pass', () => {
    const result = parseProxyLine('proxy.example.net:3128:user:pass');
    assert.equal(result.ok, true);
    assert.equal(result.proxy.host, 'proxy.example.net');
    assert.equal(result.proxy.port, 3128);
    assert.equal(result.proxy.username, 'user');
    assert.equal(result.proxy.password, 'pass');
  });

  await check('parses bracketed IPv6', () => {
    const result = parseProxyLine('socks5://[2001:db8::1]:1080');
    assert.equal(result.ok, true);
    assert.equal(result.proxy.host, '2001:db8::1');
    assert.equal(result.proxy.port, 1080);
    assert.equal(proxyUrl(result.proxy), 'socks5://[2001:db8::1]:1080');
  });

  await check('rejects malformed lines', () => {
    assert.equal(parseProxyLine('not a proxy').ok, false);
    assert.equal(parseProxyLine('1.2.3.4:99999').ok, false);
    assert.equal(parseProxyLine('ftp://1.2.3.4:21').ok, false);
    assert.equal(parseProxyLine('').ok, false);
  });

  await check('bulk parsing reports invalid lines and duplicates', () => {
    const result = parseProxyList(
      [
        '198.51.100.7:8080',
        '198.51.100.7:8080',
        '# comment',
        'socks5://203.0.113.4:1080',
        'broken',
      ].join('\n'),
      'http'
    );
    assert.equal(result.parsed.length, 2);
    assert.equal(result.invalid.length, 1);
    assert.equal(result.invalid[0].line, 5);
  });
}

/* ------------------------------------------------------------------ */
/* Store                                                               */
/* ------------------------------------------------------------------ */

async function testStore() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxme-test-'));
  const file = path.join(dir, 'proxme.db');
  let store = await Store.open(file);

  await check('stores proxies and deduplicates', () => {
    const first = store.insertProxies([
      {
        id: 'p1',
        raw: '198.51.100.7:8080',
        protocol: 'http',
        host: '198.51.100.7',
        port: 8080,
        hasAuth: false,
        authEnc: null,
        authHash: '',
      },
    ]);
    assert.equal(first.added, 1);
    assert.equal(first.duplicates, 0);
    assert.equal(first.entries.length, 1);

    const second = store.insertProxies([
      {
        id: 'p2',
        raw: '198.51.100.7:8080',
        protocol: 'http',
        host: '198.51.100.7',
        port: 8080,
        hasAuth: false,
        authEnc: null,
        authHash: '',
      },
    ]);
    assert.equal(second.added, 0);
    assert.equal(second.duplicates, 1);
    assert.equal(second.entries[0].id, 'p1');
    assert.equal(store.listProxies().length, 1);
  });

  await check('keeps test results when a proxy is re-imported', () => {
    store.updateProxyTest('p1', {
      status: 'working',
      latencyMs: 120,
      exitIp: '203.0.113.9',
      country: 'Germany',
      countryCode: 'DE',
      city: 'Berlin',
      isp: 'Example ISP',
      testedAt: new Date().toISOString(),
    });
    const again = store.insertProxies([
      {
        id: 'p3',
        raw: '198.51.100.7:8080',
        protocol: 'http',
        host: '198.51.100.7',
        port: 8080,
        hasAuth: false,
        authEnc: null,
        authHash: '',
      },
    ]);
    const proxy = store.listProxies()[0];
    assert.equal(proxy.status, 'working');
    assert.equal(proxy.countryCode, 'DE');
    assert.equal(again.added, 0);
    assert.equal(again.duplicates, 1);
    assert.equal(store.listProxies().length, 1);
  });

  await check('deletes only untested proxies', () => {
    store.insertProxies([
      {
        id: 'u1',
        raw: '198.51.100.8:8080',
        protocol: 'http',
        host: '198.51.100.8',
        port: 8080,
        hasAuth: false,
        authEnc: null,
        authHash: '',
      },
    ]);
    assert.equal(store.deleteUntestedProxies(), 1);
    assert.equal(store.deleteUntestedProxies(), 0);
    assert.equal(store.listProxies().length, 1);
    assert.equal(store.listProxies()[0].id, 'p1');
  });

  await check('persists profiles with their own partitions', () => {
    const profile = store.createProfile({
      id: 'profile-1',
      name: 'Work',
      proxyId: 'p1',
      partition: 'persist:proxme-profile-1',
      userAgent: 'test',
      wipeOnClose: false,
      notes: '',
    });
    assert.equal(profile.partition, 'persist:proxme-profile-1');
    store.touchProfile('profile-1');
    const listed = store.listProfiles();
    assert.equal(listed.length, 1);
    assert.equal(listed[0].openCount, 1);
    assert.equal(listed[0].proxy.host, '198.51.100.7');
  });

  await check('persists everything across reopen', async () => {
    const stats = store.stats();
    assert.equal(stats.total, 1);
    assert.equal(stats.profiles, 1);
    store.close();

    store = await Store.open(file);
    const proxies = store.listProxies();
    assert.equal(proxies.length, 1);
    assert.equal(proxies[0].status, 'working');
    assert.equal(proxies[0].country, 'Germany');
    const profiles = store.listProfiles();
    assert.equal(profiles.length, 1);
    assert.equal(profiles[0].partition, 'persist:proxme-profile-1');
  });

  await check('stores which lookup service answered', () => {
    store.updateProxyTest('p1', { status: 'working', latencyMs: 80, source: 'ipwho.is' });
    assert.equal(store.getProxy('p1').geoSource, 'ipwho.is');
    store.updateProxyTest('p1', { status: 'working', latencyMs: 90 });
    assert.equal(store.getProxy('p1').geoSource, null);
  });

  await check('stores a ban list check and clears it on a new test', () => {
    store.updateProxyBan('p1', {
      listed: true,
      score: 35,
      band: 'medium',
      lists: ['Backscatterer', 'Spamhaus DROP'],
      checkedAt: '2024-01-01T00:00:00.000Z',
    });
    assert.equal(store.getProxy('p1').banStatus, 'listed');
    assert.equal(store.getProxy('p1').banScore, 35);
    assert.equal(store.getProxy('p1').banBand, 'medium');
    assert.deepEqual(store.getProxy('p1').banLists, ['Backscatterer', 'Spamhaus DROP']);
    assert.equal(store.getProxy('p1').banCheckedAt, '2024-01-01T00:00:00.000Z');

    store.updateProxyTest('p1', { status: 'working', latencyMs: 90 });
    assert.equal(store.getProxy('p1').banStatus, null);
    assert.equal(store.getProxy('p1').banScore, null);
    assert.equal(store.getProxy('p1').banBand, null);
    assert.deepEqual(store.getProxy('p1').banLists, []);
  });

  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
}

/* ------------------------------------------------------------------ */
/* Archive                                                             */
/* ------------------------------------------------------------------ */

async function testArchive() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxme-archive-'));
  const file = path.join(dir, 'proxme.db');
  let store = await Store.open(file);

  await check('archives failed proxies, then restores or retests them', () => {
    store.insertProxies([
      {
        id: 'a1',
        raw: '203.0.113.77:3128',
        protocol: 'http',
        host: '203.0.113.77',
        port: 3128,
        hasAuth: false,
        authEnc: null,
        authHash: '',
      },
      {
        id: 'a2',
        raw: '203.0.113.78:3128',
        protocol: 'http',
        host: '203.0.113.78',
        port: 3128,
        hasAuth: false,
        authEnc: null,
        authHash: '',
      },
    ]);
    store.updateProxyTest('a1', { status: 'failed', error: 'timed out' });
    store.updateProxyTest('a2', {
      status: 'working',
      exitIp: '198.51.100.9',
      country: 'France',
      countryCode: 'FR',
    });

    assert.equal(store.archiveFailedProxies(), 1);
    assert.equal(store.archiveFailedProxies(), 0);
    assert.ok(store.getProxy('a1').archivedAt);
    assert.equal(store.getProxy('a2').archivedAt, null);
    assert.equal(store.listProxies().length, 2);

    assert.equal(store.unarchiveProxy('a1').archivedAt, null);
    assert.equal(store.archiveFailedProxies(), 1);
    const reset = store.resetProxyForRetest('a1');
    assert.equal(reset.status, 'untested');
    assert.equal(reset.archivedAt, null);
    assert.equal(reset.testedAt, null);
  });

  await check('keeps archive state across reopen', async () => {
    store.updateProxyTest('a1', { status: 'failed', error: 'timed out again' });
    store.archiveFailedProxies();
    store.close();
    store = await Store.open(file);
    assert.ok(store.getProxy('a1').archivedAt);
    assert.equal(store.getProxy('a1').status, 'failed');
  });

  await check('adds the archive and network columns to an old database', async () => {
    const initSqlJs = require('sql.js');
    const SQL = await initSqlJs({
      wasmBinary: fs.readFileSync(require.resolve('sql.js/dist/sql-wasm.wasm')),
    });
    const legacyFile = path.join(dir, 'legacy.db');
    const legacy = new SQL.Database();
    legacy.run(`
      CREATE TABLE proxies (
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
        tested_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(protocol, host, port, auth_hash)
      )`);
    legacy.run(
      `INSERT INTO proxies (id, raw, protocol, host, port, created_at, updated_at)
       VALUES ('old', '198.51.100.1:80', 'http', '198.51.100.1', 80,
               '2024-01-01T00:00:00.000Z', '2024-01-01T00:00:00.000Z')`
    );
    fs.writeFileSync(legacyFile, Buffer.from(legacy.export()));
    legacy.close();

    const upgraded = await Store.open(legacyFile);
    assert.equal(upgraded.getProxy('old').archivedAt, null);
    assert.equal(upgraded.getProxy('old').networkType, null);
    assert.deepEqual(upgraded.listImportSources(), []);
    upgraded.updateProxyTest('old', { status: 'working', network: 'datacenter' });
    assert.equal(upgraded.getProxy('old').networkType, 'datacenter');
    upgraded.updateProxyTest('old', { status: 'failed', error: 'refused' });
    assert.equal(upgraded.archiveFailedProxies(), 1);
    assert.ok(upgraded.getProxy('old').archivedAt);
    upgraded.close();
  });

  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
}

/* ------------------------------------------------------------------ */
/* Recurring imports                                                   */
/* ------------------------------------------------------------------ */

async function testImportSources() {
  await check('accepts only http and https list URLs', () => {
    assert.deepEqual(normalizeImportUrl('https://example.com/proxies.txt'), {
      ok: true,
      url: 'https://example.com/proxies.txt',
    });
    assert.equal(normalizeImportUrl('  http://example.com/list  ').url, 'http://example.com/list');
    assert.equal(normalizeImportUrl('ftp://example.com/list').ok, false);
    assert.equal(normalizeImportUrl('not a url').ok, false);
    assert.equal(normalizeImportUrl('').ok, false);
  });

  await check('validates the refresh interval', () => {
    assert.equal(normalizeInterval(60).minutes, 60);
    assert.equal(normalizeInterval('15').minutes, 15);
    assert.equal(normalizeInterval(1).ok, false);
    assert.equal(normalizeInterval('soon').ok, false);
  });

  await check('marks a source due only when its interval has passed', () => {
    const now = Date.UTC(2024, 0, 1, 12, 0, 0);
    assert.equal(isDue({ enabled: true, intervalMinutes: 60, lastRunAt: null }, now), true);
    assert.equal(isDue({ enabled: false, intervalMinutes: 60, lastRunAt: null }, now), false);
    assert.equal(
      isDue({ enabled: true, intervalMinutes: 60, lastRunAt: new Date(now - 30 * 60000).toISOString() }, now),
      false
    );
    assert.equal(
      isDue({ enabled: true, intervalMinutes: 60, lastRunAt: new Date(now - 61 * 60000).toISOString() }, now),
      true
    );
  });

  const server = http.createServer((req, res) => {
    if (req.url === '/redirect') {
      res.writeHead(302, { location: '/list' });
      res.end();
      return;
    }
    if (req.url === '/html') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!DOCTYPE html><html><body>not a list</body></html>');
      return;
    }
    if (req.url === '/empty') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('   \n');
      return;
    }
    if (req.url === '/list') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('198.51.100.7:8080\n');
      return;
    }
    res.writeHead(404);
    res.end('missing');
  });
  const port = await listen(server);
  const base = `http://127.0.0.1:${port}`;

  await check('downloads a list from a URL', async () => {
    const result = await fetchText(`${base}/list`);
    assert.equal(result.text.trim(), '198.51.100.7:8080');
  });

  await check('follows a redirect to the list', async () => {
    const result = await fetchText(`${base}/redirect`);
    assert.equal(result.text.trim(), '198.51.100.7:8080');
  });

  await check('refuses a web page instead of a proxy list', async () => {
    await assert.rejects(fetchText(`${base}/html`), /web page/i);
  });

  await check('refuses an empty file', async () => {
    await assert.rejects(fetchText(`${base}/empty`), /empty/i);
  });

  await check('reports an HTTP error', async () => {
    await assert.rejects(fetchText(`${base}/missing`), /HTTP 404/);
  });

  await closeServer(server);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxme-imports-'));
  const file = path.join(dir, 'proxme.db');
  const store = await Store.open(file);
  const tested = [];
  let fetched = 0;
  const imports = new ImportSources({
    store,
    importText: () => ({ added: 2, duplicates: 1, invalid: [], valid: 3, untestedIds: ['a', 'b'], archivedSkipped: 0 }),
    testIds: (ids) => tested.push(...ids),
    fetcher: async () => {
      fetched += 1;
      return { text: '198.51.100.7:8080\n' };
    },
  });

  await check('adds a recurring import and fetches it at once', async () => {
    const result = await imports.add({
      url: 'https://example.com/list.txt',
      intervalMinutes: 60,
      testAfterImport: true,
    });
    assert.equal(result.created, true);
    assert.equal(result.result.ok, true);
    assert.equal(fetched, 1);

    const saved = imports.list()[0];
    assert.equal(saved.url, 'https://example.com/list.txt');
    assert.equal(saved.intervalMinutes, 60);
    assert.equal(saved.testAfterImport, true);
    assert.equal(saved.lastStatus, 'ok');
    assert.equal(saved.lastAdded, 2);
    assert.equal(saved.lastSeen, 3);
    assert.deepEqual(tested, ['a', 'b']);
  });

  await check('adding the same URL updates instead of duplicating', async () => {
    const again = await imports.add({ url: 'https://example.com/list.txt', intervalMinutes: 15 });
    assert.equal(again.created, false);
    assert.equal(imports.list().length, 1);
    assert.equal(imports.list()[0].intervalMinutes, 15);
    assert.equal(imports.list()[0].testAfterImport, false);
  });

  await check('records a failed fetch and keeps the source', async () => {
    imports.fetcher = async () => {
      throw new Error('the list host refused the connection');
    };
    const id = imports.list()[0].id;
    const result = await imports.run(id);
    assert.equal(result.result.ok, false);
    assert.match(result.result.error, /refused/);
    assert.equal(imports.list()[0].lastStatus, 'error');
    assert.match(imports.list()[0].lastError, /refused/);
  });

  await check('refuses a file with no proxy lines', async () => {
    imports.fetcher = async () => ({ text: '# nothing here\n' });
    const id = imports.list()[0].id;
    const empty = new ImportSources({
      store,
      importText: () => ({ added: 0, duplicates: 0, invalid: [], valid: 0, untestedIds: [], archivedSkipped: 0 }),
      testIds: () => {},
      fetcher: imports.fetcher,
    });
    const result = await empty.run(id);
    assert.equal(result.result.ok, false);
    assert.match(result.result.error, /no proxy lines/i);
  });

  await check('pauses, resumes and removes a recurring import', () => {
    const id = imports.list()[0].id;
    assert.equal(imports.update(id, { enabled: false }).enabled, false);
    assert.equal(isDue(imports.list()[0], Date.now()), false);
    assert.equal(imports.update(id, { enabled: true }).enabled, true);
    imports.remove(id);
    assert.equal(imports.list().length, 0);
  });

  await check('keeps recurring imports across reopen', async () => {
    await imports.add({ url: 'https://example.com/again.txt', intervalMinutes: 720 });
    store.close();
    const reopened = await Store.open(file);
    assert.equal(reopened.listImportSources().length, 1);
    assert.equal(reopened.listImportSources()[0].intervalMinutes, 720);
    reopened.close();
  });

  fs.rmSync(dir, { recursive: true, force: true });
}

/* ------------------------------------------------------------------ */
/* Relay                                                               */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Relay shut-down on proxy failure                                     */
/* ------------------------------------------------------------------ */

async function testRelayDiesWithProxy() {
  await check('stops the relay when the proxy stops working', async () => {
    const relay = await Relay.start({
      protocol: 'http',
      host: '127.0.0.1',
      port: 1,
      username: '',
      password: '',
    });
    let died = 0;
    relay.once('dead', () => {
      died += 1;
    });

    const attempt = () =>
      new Promise((resolve) => {
        const request = http.request(
          {
            host: '127.0.0.1',
            port: relay.port,
            method: 'GET',
            path: 'http://example.com/',
          },
          (response) => {
            response.resume();
            response.on('end', resolve);
            response.on('error', resolve);
          }
        );
        request.on('error', resolve);
        request.end();
      });

    await attempt();
    await attempt();
    await attempt();

    assert.equal(died, 1, 'the relay did not report the proxy as dead');
    assert.equal(relay.dead, true);

    const refused = await new Promise((resolve) => {
      const request = http.request(
        {
          host: '127.0.0.1',
          port: relay.port,
          method: 'GET',
          path: 'http://example.com/',
        },
        (response) => {
          response.resume();
          resolve(response.statusCode);
        }
      );
      request.on('error', () => resolve(0));
      request.end();
    });
    assert.equal(refused, 503, `a dead relay answered ${refused}`);

    await relay.close();
  });
}

/* ------------------------------------------------------------------ */
/* Exit network classification                                         */
/* ------------------------------------------------------------------ */

async function testNetworkClassification() {
  await check('classifies exit networks from flags and names', async () => {
    assert.equal(classifyNetwork({ hosting: true }), 'datacenter');
    assert.equal(classifyNetwork({ mobile: true }), 'mobile');
    assert.equal(classifyNetwork({ isp: 'Hetzner Online GmbH' }), 'datacenter');
    assert.equal(classifyNetwork({ isp: 'Comcast Cable Communications, LLC' }), 'residential');
    assert.equal(classifyNetwork({}), 'unknown');
  });

  await check('uses ipwho.is as the only location source', () => {
    assert.equal(ENDPOINTS.length, 1, 'a second location source is still configured');
    const [only] = ENDPOINTS;
    assert.ok(/^https:\/\/ipwho\.is\//.test(only.url), `unexpected source: ${only.url}`);
    assert.equal(only.name, 'ipwho.is');

    const result = only.normalize({
      ip: '47.89.159.212',
      success: true,
      country: 'United States',
      country_code: 'US',
      region: 'Virginia',
      city: 'Virginia Beach',
      latitude: 36.8529327,
      longitude: -75.9779911,
      connection: {
        isp: 'Alibaba US Technology Co., Ltd.',
        org: 'Alibaba Cloud - US',
        domain: 'alibabacloud.com',
      },
      timezone: { id: 'America/New_York' },
    });
    assert.equal(result.ok, true);
    assert.equal(result.exitIp, '47.89.159.212');
    assert.equal(result.country, 'United States');
    assert.equal(result.countryCode, 'US');
    assert.equal(result.city, 'Virginia Beach');
    assert.equal(result.network, 'datacenter');

    const limited = only.normalize({ success: false, message: 'Rate limited' });
    assert.equal(limited.ok, false);
    assert.equal(limited.error, 'Rate limited');
  });
}

/* ------------------------------------------------------------------ */
/* Relay                                                               */
/* ------------------------------------------------------------------ */

function echoServer() {
  const server = net.createServer((socket) => {
    socket.on('data', (chunk) => socket.write(chunk));
    socket.on('error', () => socket.destroy());
  });
  return server;
}

function fakeHttpProxy({ requireAuth = false } = {}) {
  const expected = Buffer.from('user:pass').toString('base64');
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ via: 'fake-http-proxy', url: req.url }));
  });
  server.on('connect', (req, clientSocket) => {
    if (requireAuth) {
      if (req.headers['proxy-authorization'] !== `Basic ${expected}`) {
        clientSocket.end('HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n');
        return;
      }
    }
    const index = req.url.lastIndexOf(':');
    const host = req.url.slice(0, index).replace(/^\[|\]$/g, '');
    const port = Number(req.url.slice(index + 1));
    const target = net.connect(port, host, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      target.pipe(clientSocket);
      clientSocket.pipe(target);
    });
    target.on('error', () => clientSocket.destroy());
    clientSocket.on('error', () => target.destroy());
  });
  return server;
}

function fakeSocks5Proxy() {
  const server = net.createServer((socket) => {
    let stage = 0;
    let buffer = Buffer.alloc(0);

    const feed = (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      step();
    };
    const step = () => {
      if (stage === 0 && buffer.length >= 2) {
        const count = buffer[1];
        if (buffer.length < 2 + count) return;
        const methods = [...buffer.subarray(2, 2 + count)];
        buffer = buffer.subarray(2 + count);
        if (!methods.includes(0x02)) {
          socket.end(Buffer.from([0x05, 0xff]));
          return;
        }
        socket.write(Buffer.from([0x05, 0x02]));
        stage = 1;
      }
      if (stage === 1 && buffer.length >= 2) {
        const userLength = buffer[1];
        if (buffer.length < 2 + userLength + 1) return;
        const passwordLength = buffer[2 + userLength];
        if (buffer.length < 3 + userLength + passwordLength) return;
        const username = buffer.subarray(2, 2 + userLength).toString('utf8');
        const password = buffer
          .subarray(3 + userLength, 3 + userLength + passwordLength)
          .toString('utf8');
        buffer = buffer.subarray(3 + userLength + passwordLength);
        if (username !== 'user' || password !== 'pass') {
          socket.write(Buffer.from([0x01, 0x01]));
          socket.end();
          return;
        }
        socket.write(Buffer.from([0x01, 0x00]));
        stage = 2;
      }
      if (stage === 2 && buffer.length >= 5) {
        const addressType = buffer[3];
        let host = '';
        let offset = 4;
        if (addressType === 0x01) {
          if (buffer.length < offset + 4 + 2) return;
          host = [...buffer.subarray(offset, offset + 4)].join('.');
          offset += 4;
        } else if (addressType === 0x03) {
          const length = buffer[offset];
          if (buffer.length < offset + 1 + length + 2) return;
          host = buffer.subarray(offset + 1, offset + 1 + length).toString('utf8');
          offset += 1 + length;
        } else {
          socket.end(Buffer.from([0x05, 0x08, 0, 1, 0, 0, 0, 0, 0, 0]));
          return;
        }
        const port = buffer.readUInt16BE(offset);
        buffer = buffer.subarray(offset + 2);
        stage = 3;
        const target = net.connect(port, host, () => {
          socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          if (buffer.length) target.write(buffer);
          target.pipe(socket);
          socket.pipe(target);
        });
        target.on('error', () => {
          socket.end(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        });
        socket.on('error', () => target.destroy());
      }
    };
    socket.on('data', feed);
    socket.on('error', () => socket.destroy());
  });
  return server;
}

function tunnelThroughRelay(port, targetPort) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () => {
      socket.write(`CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\n\r\n`);
    });
    let buffer = '';
    const onData = (chunk) => {
      buffer += chunk.toString('latin1');
      const end = buffer.indexOf('\r\n\r\n');
      if (end === -1) return;
      socket.removeListener('data', onData);
      const status = Number((/^HTTP\/1\.[01] (\d{3})/.exec(buffer) || [])[1]);
      if (status !== 200) {
        socket.destroy();
        reject(new Error(`relay CONNECT answered ${status}`));
        return;
      }
      const leftover = Buffer.from(buffer.slice(end + 4), 'latin1');
      resolve({ socket, leftover });
    };
    socket.on('data', onData);
    socket.once('error', reject);
  });
}

async function testRelay() {
  const echo = echoServer();
  const echoPort = await listen(echo);

  const target = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ url: req.url, host: req.headers.host }));
  });
  const targetPort = await listen(target);

  const httpProxy = fakeHttpProxy({ requireAuth: true });
  const httpProxyPort = await listen(httpProxy);

  const socks5 = fakeSocks5Proxy();
  const socks5Port = await listen(socks5);

  let relay = await Relay.start({
    protocol: 'http',
    host: '127.0.0.1',
    port: httpProxyPort,
    username: 'user',
    password: 'pass',
  });

  await check('relays an authenticated HTTP proxy CONNECT tunnel', async () => {
    const { socket } = await tunnelThroughRelay(relay.port, echoPort);
    await new Promise((resolve, reject) => {
      socket.once('data', (chunk) => {
        try {
          assert.equal(chunk.toString('utf8'), 'ping');
          resolve();
        } catch (error) {
          reject(error);
        }
      });
      socket.once('error', reject);
      socket.write('ping');
    });
    socket.destroy();
  });

  await check('relays plain HTTP through the proxy', async () => {
    const result = await new Promise((resolve, reject) => {
      const request = http.request(
        {
          host: '127.0.0.1',
          port: relay.port,
          path: `http://127.0.0.1:${targetPort}/health`,
          headers: { host: `127.0.0.1:${targetPort}` },
        },
        (response) => {
          const chunks = [];
          response.on('data', (chunk) => chunks.push(chunk));
          response.on('end', () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
        }
      );
      request.on('error', reject);
      request.end();
    });
    assert.equal(result.status, 200);
    const parsed = JSON.parse(result.body);
    assert.equal(parsed.url, '/health');
    assert.equal(parsed.host, `127.0.0.1:${targetPort}`);
  });

  await check('relay refuses direct traffic when the proxy dies', async () => {
    await relay.close();
    await closeServer(httpProxy);
    await assert.rejects(tunnelThroughRelay(relay.port, echoPort));
  });

  relay = await Relay.start({
    protocol: 'socks5',
    host: '127.0.0.1',
    port: socks5Port,
    username: 'user',
    password: 'pass',
  });

  await check('relays an authenticated SOCKS5 proxy', async () => {
    const { socket } = await tunnelThroughRelay(relay.port, echoPort);
    await new Promise((resolve, reject) => {
      socket.once('data', (chunk) => {
        try {
          assert.equal(chunk.toString('utf8'), 'pong');
          resolve();
        } catch (error) {
          reject(error);
        }
      });
      socket.once('error', reject);
      socket.write('pong');
    });
    socket.destroy();
  });

  await relay.close();
  await closeServer(socks5);
  await closeServer(echo);
  await closeServer(target);
}

/* ------------------------------------------------------------------ */
/* Failed proxy path                                                   */
/* ------------------------------------------------------------------ */

async function testBanCheck() {
  // The rendered Scamalytics page. The score and the blacklist section are the
  // only things a check reads, and a page without a score is never "clean".
  const scamalyticsPage = [
    '104.168.74.173 Fraud Risk',
    'Medium Risk',
    '0',
    'Fraud Score: 35',
    '100',
    'External Blacklists',
    'Firehol',
    'No',
    'IP2ProxyLite',
    'No',
    'IPsum',
    'No',
    'Spamhaus',
    'No',
    'Proxies',
    'Anonymizing VPN',
    'No',
    'Tor Exit Node',
    'No',
    'Server',
    'Yes',
    'Public Proxy',
    'No',
    'Web Proxy',
    'No',
    'Residential Proxy',
    'Is this IP address part of a residential proxy network?',
    'Residential Proxy',
    'Yes',
    'Datacenter',
    'No',
  ].join('\n');

  await check('reads the Scamalytics score and blacklists from the page', () => {
    const parsed = parseScamalytics(scamalyticsPage, '104.168.74.173');
    assert.equal(parsed.score, 35);
    assert.equal(parsed.band, 'medium');
    assert.equal(parsed.listed, false);
    assert.deepEqual(parsed.lists, ['Residential proxy']);

    const listed = parseScamalytics(
      scamalyticsPage
        .replace('Firehol\nNo', 'Firehol\nYes')
        .replace('Fraud Score: 35', 'Fraud Score: 78')
        .replace('Medium Risk', 'Very High Risk'),
      '104.168.74.173'
    );
    assert.equal(listed.score, 78);
    assert.equal(listed.band, 'very high');
    assert.equal(listed.listed, true);
    assert.ok(listed.lists.includes('Firehol'), `unexpected lists: ${listed.lists.join(', ')}`);

    assert.throws(() => parseScamalytics('<p>Access denied</p>'), /no fraud score/i);
  });

  await check('checks reputation without a key by rendering the page', async () => {
    let requested = '';
    const result = await checkBans(
      { protocol: 'http', host: '127.0.0.1', port: 1, username: '', password: '' },
      '104.168.74.173',
      '',
      {
        timeoutMs: 1000,
        loadPage: async (url) => {
          requested = url;
          return scamalyticsPage;
        },
      }
    );
    assert.equal(requested, 'https://scamalytics.com/ip/104.168.74.173');
    assert.equal(result.score, 35);
    assert.equal(result.band, 'medium');
    assert.equal(result.listed, false);
  });

  await check('reads listed engines out of a reputation answer', () => {
    const parsed = parseReputation({
      ip: '80.82.77.139',
      blacklists: {
        detections: 2,
        engines_count: 80,
        engines: {
          0: { name: '0spam', detected: false },
          5: { name: 'Backscatterer', detected: true },
          7: { name: 'BitNinja', detected: true },
        },
      },
      information: { is_spamhaus_drop: false },
    });
    assert.equal(parsed.listed, true);
    assert.deepEqual(parsed.lists, ['Backscatterer', 'BitNinja']);

    const clean = parseReputation({
      ip: '198.51.100.9',
      blacklists: { detections: 0, engines: { 0: { name: '0spam', detected: false } } },
    });
    assert.equal(clean.listed, false);
    assert.deepEqual(clean.lists, []);

    const dropped = parseReputation({
      ip: '198.51.100.10',
      blacklists: { detections: 0, engines: {} },
      information: { is_spamhaus_drop: true },
    });
    assert.equal(dropped.listed, true);
    assert.deepEqual(dropped.lists, ['Spamhaus DROP']);
  });

  await check('asks APIVoid through the proxy with the key and exit IP', async () => {
    const seen = [];
    const server = fakeBanService(seen);
    const port = await listen(server);
    try {
      const result = await checkApivoid(
        { protocol: 'http', host: '127.0.0.1', port, username: '', password: '' },
        '203.0.113.9',
        'test-key',
        { apivoidEndpoint: `http://127.0.0.1:${port}/v2/ip-reputation`, timeoutMs: 5000 }
      );
      assert.equal(result.listed, true);
      assert.deepEqual(result.lists, ['Backscatterer', 'BitNinja']);
      assert.equal(seen.length, 1);
      assert.equal(seen[0].method, 'POST');
      assert.equal(seen[0].key, 'test-key');
      assert.equal(JSON.parse(seen[0].body).ip, '203.0.113.9');
    } finally {
      server.closeAllConnections?.();
      await closeServer(server);
    }
  });
}

/** A stand-in for the reputation API: it answers every request with one report. */
function fakeBanService(seen) {
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
    });
    req.on('end', () => {
      seen.push({ method: req.method, key: req.headers['x-api-key'], body });
      const payload = JSON.stringify({
        ip: '203.0.113.9',
        blacklists: {
          detections: 2,
          engines: {
            0: { name: 'Backscatterer', detected: true },
            1: { name: 'BitNinja', detected: true },
          },
        },
        information: { is_spamhaus_drop: false },
      });
      res.writeHead(200, {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(payload),
      });
      res.end(payload);
    });
  });
  server.on('connect', (req, socket) => {
    socket.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n');
  });
  return server;
}

async function testFailedProxy() {
  await check('marks unreachable proxies as failed', async () => {
    const result = await testProxy(
      { protocol: 'http', host: '127.0.0.1', port: 1, username: '', password: '' },
      { timeoutMs: 3000 }
    );
    assert.equal(result.status, 'failed');
    assert.ok(result.error && result.error.length > 0);
  });
}

/* ------------------------------------------------------------------ */
/* Injected page path                                                  */
/* ------------------------------------------------------------------ */

function fakeInjectedPageProxy() {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/octet-stream' });
    // Not JSON, and deliberately never ends: the client has to reject this on
    // the body's first byte instead of waiting for the response to finish.
    res.write('<!DOCTYPE html><html><body>Proxy sign-in</body></html>');
  });
  server.on('connect', (req, socket) => {
    socket.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n');
  });
  return server;
}

async function testInjectedPage() {
  const server = fakeInjectedPageProxy();
  const port = await listen(server);

  // Every lookup endpoint is HTTPS now, so a plain-HTTP page can no longer
  // reach testProxy. The head check still guards any response, including one a
  // proxy injects, so it is exercised through requestJson directly.
  await check('rejects an injected web page on its first byte', async () => {
    const started = Date.now();
    let error = null;
    try {
      await requestJson(
        'http://lookup.invalid/json',
        { protocol: 'http', host: '127.0.0.1', port, username: '', password: '' },
        5000
      );
    } catch (caught) {
      error = caught;
    }
    const elapsed = Date.now() - started;

    assert.ok(error, 'the injected page was accepted as JSON');
    assert.ok(/web page/i.test(error.message), `unexpected error: ${error.message}`);
    assert.ok(elapsed < 3000, `waited ${elapsed}ms, so it did not reject on the head`);
  });

  server.closeAllConnections?.();
  await closeServer(server);
}

/* ------------------------------------------------------------------ */

async function main() {
  console.log('ProxMe self-test\n');
  await testParsing();
  await testRelayDiesWithProxy();
  await testNetworkClassification();
  await testStore();
  await testArchive();
  await testBanCheck();
  await testImportSources();
  await testRelay();
  await testFailedProxy();
  await testInjectedPage();

  console.log(`\n${passes} passed, ${failures} failed`);
  process.exitCode = failures === 0 ? 0 : 1;
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

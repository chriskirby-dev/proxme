'use strict';

/**
 * ProxMe main process.
 *
 * Everything is local: the SQLite database, credential sealing and the code
 * itself. Outbound traffic is a proxy test, which always goes through the proxy
 * being tested; browsing inside a profile window, which always goes through that
 * profile's proxy via the local relay; and downloading a proxy list you added as
 * a recurring import, which has to be fetched before any proxy from it exists.
 */

const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');

const { app, BrowserWindow, dialog, ipcMain, Menu, shell, session } = require('electron');

const { Store } = require('./db');
const { parseProxyList, proxyLabel, proxyLocationLabel } = require('./proxy-parse');
const { testMany, MAX_CONCURRENCY } = require('./proxy-test');
const bans = require('./ban-check');
const { PageReader } = require('./page-reputation');
const { ImportSources } = require('./import-sources');
const {
  seal,
  unseal,
  sealCredentials,
  readCredentials,
  credentialsHash,
  encryptionAvailable,
  storageBackend,
} = require('./secrets');
const { RelayPool } = require('./relay');
const systemProxy = require('./system-proxy');
const ua = require('./ua');
const { ProfileWindows, wipeStorage } = require('./browser-window');

// Windows reads the .ico; macOS and Linux use the square PNG.
const APP_ICON = path.join(
  __dirname,
  '..',
  'img',
  process.platform === 'win32' ? 'logo.ico' : 'icon.png'
);

const SMOKE_MODE = process.env.PROXME_SMOKE || '';
const SIMPLE_SMOKE = SMOKE_MODE === '1';
const FULL_SMOKE = SMOKE_MODE === 'full';
const PERSIST_WRITE = SMOKE_MODE === 'persist-write';
const PERSIST_CHECK = SMOKE_MODE === 'persist-check';

// An archived failure stays parked while its last failed test is this fresh.
const ARCHIVED_FAILURE_TTL_MS = 24 * 60 * 60 * 1000;

// The APIVoid key is sealed like proxy credentials, never stored in plaintext.
const BAN_KEY_SETTING = 'apivoid_key';

const SMOKE_PROXY_ID = 'proxme-smoke-proxy';
const SMOKE_PROFILE_ID = 'proxme-smoke-profile';
const SMOKE_PARTITION = `persist:proxme-${SMOKE_PROFILE_ID}`;

// Smoke runs never touch the real profile directory.
if (SMOKE_MODE) {
  const directory = path.join(
    os.tmpdir(),
    SIMPLE_SMOKE || FULL_SMOKE ? 'proxme-smoke-userdata' : 'proxme-smoke-persist'
  );
  if (SIMPLE_SMOKE || FULL_SMOKE) fs.rmSync(directory, { recursive: true, force: true });
  fs.mkdirSync(directory, { recursive: true });
  app.setPath('userData', directory);
}

let store = null;
let relayPool = null;
let profileWindows = null;
let mainWindow = null;
let quitting = false;
let pageReader = null;
let importSources = null;
let testing = new Set();

let systemState = {
  active: false,
  proxyId: null,
  server: '',
  previous: null,
};

/* -------------------------------------------------------------------- */
/* App-wide privacy switches                                             */
/* -------------------------------------------------------------------- */

app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-component-update');
app.commandLine.appendSwitch('disable-domain-reliability');
app.commandLine.appendSwitch('disable-client-side-phishing-detection');
app.commandLine.appendSwitch('disable-breakpad');
app.commandLine.appendSwitch('no-pings');
app.commandLine.appendSwitch('dns-prefetch-disable');
app.commandLine.appendSwitch('force-webrtc-ip-handling-policy', 'disable_non_proxied_udp');
app.commandLine.appendSwitch('lang', 'en-US');
app.userAgentFallback = ua.userAgent;

if (process.platform === 'win32') {
  app.setAppUserModelId('com.proxme.app');
}

/* -------------------------------------------------------------------- */
/* Helpers                                                               */
/* -------------------------------------------------------------------- */

function dataFile(name) {
  return path.join(app.getPath('userData'), name);
}

function backupFile() {
  return dataFile('system-proxy-backup.json');
}

function writeBackup(payload) {
  const file = backupFile();
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(payload, null, 2), 'utf8');
  fs.renameSync(tmp, file);
}

function removeBackup() {
  try {
    fs.unlinkSync(backupFile());
  } catch {
    /* ignore */
  }
}

function broadcast(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

function decorate(proxy) {
  if (!proxy) return null;
  return {
    ...proxy,
    label: proxyLabel(proxy),
    location: proxyLocationLabel(proxy),
    authState: proxy.hasAuth ? 'auth' : 'open',
    archived: Boolean(proxy.archivedAt),
  };
}

function recentArchivedFailure(proxy) {
  if (proxy.status !== 'failed' || !proxy.testedAt) return false;
  const tested = Date.parse(proxy.testedAt);
  return Number.isFinite(tested) && Date.now() - tested < ARCHIVED_FAILURE_TTL_MS;
}

function wireProxy(proxy) {
  const credentials = proxy.authEnc
    ? readCredentials(proxy.authEnc)
    : { username: '', password: '' };
  return {
    protocol: proxy.protocol,
    host: proxy.host,
    port: portNumber(proxy.port),
    username: credentials.username,
    password: credentials.password,
  };
}

function readBanKey() {
  const sealed = store.getSetting(BAN_KEY_SETTING, null);
  return sealed ? unseal(String(sealed)) : '';
}

/**
 * Check each proxy's exit IP's reputation.
 *
 * Every check goes through the proxy whose exit IP is being checked: the
 * Scamalytics page is rendered in a hidden window behind that proxy, so no key
 * is needed. A saved APIVoid key adds its own blacklist engines.
 */
async function runBanChecks(ids) {
  if (!pageReader) throw new Error('The reputation reader is not ready');
  const apiKey = readBanKey();

  const proxies = [];
  let skipped = 0;
  for (const id of ids) {
    const proxy = store.getProxy(id);
    if (!proxy || proxy.archived) continue;
    if (proxy.status !== 'working' || !proxy.exitIp) {
      skipped += 1;
      continue;
    }
    proxies.push(proxy);
  }
  if (!proxies.length) {
    throw new Error('Test the proxies first: there is no exit IP to check');
  }

  let listed = 0;
  let failed = 0;
  let lastError = '';

  for (const proxy of proxies) {
    try {
      const result = await bans.checkBans(wireProxy(proxy), proxy.exitIp, apiKey, {
        loadPage: (url, wire, timeoutMs) => pageReader.read(url, wire, timeoutMs),
      });
      store.updateProxyBan(proxy.id, result);
      if (result.listed) listed += 1;
      broadcast('proxy:update', decorate(store.getProxy(proxy.id)));
    } catch (error) {
      failed += 1;
      lastError = String((error && error.message) || error);
      console.log('[ProxMe] Ban check failed:', lastError);
      // A rejected APIVoid key would fail for every proxy, so stop at once.
      if (apiKey && /HTTP 401|HTTP 403|api key/i.test(lastError)) throw new Error(lastError);
    }
  }

  return {
    checked: proxies.length - failed,
    listed,
    skipped,
    failed,
    error: failed ? lastError : '',
  };
}

function portNumber(value) {
  return Number(value) || 0;
}

function positiveId(value) {
  const text = String(value || '').trim();
  return text.length > 0 && text.length <= 64 ? text : null;
}

function profileWire(profile) {
  return {
    id: profile.id,
    name: profile.name,
    partition: profile.partition,
    wipeOnClose: profile.wipeOnClose,
  };
}

/* -------------------------------------------------------------------- */
/* System proxy                                                          */
/* -------------------------------------------------------------------- */

async function getSystemStatus() {
  let os;
  try {
    os = await systemProxy.getStatus();
  } catch (error) {
    os = {
      platform: process.platform,
      supported: systemProxy.supported(),
      enabled: false,
      server: '',
      detail: String((error && error.message) || error),
    };
  }
  return {
    os,
    supported: systemProxy.supported(),
    supportedMessage: systemProxy.unsupportedMessage(),
    active: systemState.active,
    proxyId: systemState.proxyId,
    server: systemState.server,
    relays: relayPool ? relayPool.list() : [],
    encryptionAvailable: encryptionAvailable(),
  };
}

async function applySystemProxy(proxyId) {
  const proxy = store.getProxy(proxyId);
  if (!proxy) throw new Error('Proxy not found');
  if (!systemProxy.supported()) throw new Error(systemProxy.unsupportedMessage());

  if (systemState.active) await restoreSystemProxy();

  const previous = await systemProxy.getStatus();
  const wire = wireProxy(proxy);
  const relay = await relayPool.acquire('system', wire);
  try {
    await systemProxy.apply('127.0.0.1', relay.port);
  } catch (error) {
    await relayPool.release('system').catch(() => {});
    throw error;
  }

  writeBackup({
    previous,
    proxyId,
    relayPort: relay.port,
    appliedAt: new Date().toISOString(),
  });

  systemState = {
    active: true,
    proxyId,
    server: `127.0.0.1:${relay.port}`,
    previous,
  };
  return getSystemStatus();
}

async function restoreSystemProxy() {
  if (!systemState.active) {
    removeBackup();
    return getSystemStatus();
  }
  const previous = systemState.previous;
  await systemProxy.restore(previous);
  await relayPool.release('system').catch(() => {});
  removeBackup();
  systemState = { active: false, proxyId: null, server: '', previous: null };
  return getSystemStatus();
}

async function startupRestore() {
  let backup = null;
  try {
    backup = JSON.parse(fs.readFileSync(backupFile(), 'utf8'));
  } catch {
    return;
  }
  if (!backup || !backup.previous) {
    removeBackup();
    return;
  }
  try {
    await systemProxy.restore(backup.previous);
    console.log('[ProxMe] Restored the previous system proxy settings after an unclean exit.');
  } catch (error) {
    console.log('[ProxMe] Could not restore system proxy settings:', String(error.message || error));
  }
  removeBackup();
}

/* -------------------------------------------------------------------- */
/* Proxy import / test                                                   */
/* -------------------------------------------------------------------- */

/**
 * Store proxies from a pasted or downloaded list.
 *
 * Both the paste box and a recurring URL import end up here, so the two paths
 * cannot drift: one parser, one duplicate rule, one archived-proxy rule.
 */
function importProxyText(text, defaultProtocol) {
  const parsed = parseProxyList(String(text || ''), defaultProtocol);

  const items = parsed.parsed.map((proxy) => ({
    id: crypto.randomUUID(),
    raw: proxy.raw,
    protocol: proxy.protocol,
    host: proxy.host,
    port: proxy.port,
    hasAuth: proxy.hasAuth,
    authEnc: proxy.hasAuth ? sealCredentials(proxy.username, proxy.password) : null,
    authHash: proxy.hasAuth ? credentialsHash(proxy.username, proxy.password) : '',
  }));

  const result = store.insertProxies(items);
  const freshIds = [];
  let archivedSkipped = 0;
  for (const entry of result.entries) {
    const stored = store.getProxy(entry.id);
    if (!stored) continue;
    if (stored.archivedAt) {
      // An archived proxy that shows up on another list is not tested again
      // while its failed test is still fresh; older entries get retested.
      if (recentArchivedFailure(stored)) {
        archivedSkipped += 1;
        continue;
      }
      store.resetProxyForRetest(entry.id);
      freshIds.push(entry.id);
      continue;
    }
    if (entry.created && stored.status === 'untested') freshIds.push(entry.id);
  }

  return {
    added: result.added,
    duplicates: result.duplicates,
    invalid: parsed.invalid,
    valid: parsed.parsed.length,
    ids: result.entries.map((entry) => entry.id),
    untestedIds: freshIds,
    archivedSkipped,
  };
}

async function runTests(ids) {
  const proxies = [];
  for (const id of ids) {
    if (testing.has(id)) continue;
    const proxy = store.getProxy(id);
    if (!proxy) continue;
    testing.add(id);
    proxies.push({ proxy, wire: wireProxy(proxy) });
  }
  if (!proxies.length) return;

  broadcast('proxies:testing', { ids: proxies.map((item) => item.proxy.id) });
  try {
    await testMany(
      proxies.map((item) => item.wire),
      Math.min(MAX_CONCURRENCY, Math.max(8, proxies.length)),
      async (wire, result) => {
        const item = proxies.find((candidate) => candidate.wire === wire);
        if (!item) return;
        store.updateProxyTest(item.proxy.id, result);
        // An archived row comes back to the list only when it works; a failed
        // attempt leaves it in the archive instead of filling the list again.
        if (item.proxy.archivedAt && result.status === 'working') {
          store.unarchiveProxy(item.proxy.id);
        }
        const updated = store.getProxy(item.proxy.id);
        testing.delete(item.proxy.id);
        broadcast('proxy:update', decorate(updated));
      }
    );
  } finally {
    for (const item of proxies) testing.delete(item.proxy.id);
    broadcast('proxies:test-complete', { ids: proxies.map((item) => item.proxy.id) });
  }
}

/* -------------------------------------------------------------------- */
/* Main window                                                           */
/* -------------------------------------------------------------------- */

/**
 * macOS needs an application menu: Cmd+C, Cmd+V, Cmd+Q and the window commands
 * come from it. Windows and Linux use the in-app controls only.
 */
function installApplicationMenu() {
  if (process.platform !== 'darwin') {
    Menu.setApplicationMenu(null);
    return;
  }
  Menu.setApplicationMenu(
    Menu.buildFromTemplate([{ role: 'appMenu' }, { role: 'editMenu' }, { role: 'windowMenu' }])
  );
}

function createMainWindow() {
  mainWindow = new BrowserWindow({
    width: 1240,
    height: 860,
    minWidth: 900,
    minHeight: 600,
    backgroundColor: '#080d17',
    icon: APP_ICON,
    title: 'ProxMe',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, '..', 'preload', 'main-preload.js'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      spellcheck: false,
    },
  });

  mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  if (SIMPLE_SMOKE) {
    mainWindow.webContents.once('did-finish-load', () => {
      console.log('PROXME_SMOKE_READY');
      setTimeout(() => app.quit(), 300);
    });
  }
}

/* -------------------------------------------------------------------- */
/* IPC                                                                   */
/* -------------------------------------------------------------------- */

function registerIpc() {
  ipcMain.handle('app:info', () => ({
    version: app.getVersion(),
    electron: process.versions.electron,
    chrome: process.versions.chrome,
    node: process.versions.node,
    platform: process.platform,
    arch: process.arch,
    userAgent: ua.userAgent,
    dataDir: app.getPath('userData'),
    databaseFile: dataFile('proxme.db'),
    encryptionAvailable: encryptionAvailable(),
    credentialBackend: storageBackend(),
    systemSupported: systemProxy.supported(),
    systemMessage: systemProxy.unsupportedMessage(),
    smoke: Boolean(SMOKE_MODE),
  }));

  ipcMain.handle('app:open-data-folder', async () => {
    await shell.openPath(app.getPath('userData'));
    return true;
  });

  ipcMain.handle('proxies:list', () => store.listProxies().map(decorate));

  ipcMain.handle('proxies:import', async (_event, payload = {}) => {
    const result = importProxyText(payload.text, String(payload.protocol || 'http'));
    return { ...result, proxies: store.listProxies().map(decorate) };
  });

  ipcMain.handle('imports:list', () => importSources.list());

  ipcMain.handle('imports:add', async (_event, payload = {}) => {
    const result = await importSources.add(payload);
    return {
      ...result,
      sources: importSources.list(),
      proxies: store.listProxies().map(decorate),
    };
  });

  ipcMain.handle('imports:update', (_event, payload = {}) => {
    importSources.update(payload.id, payload);
    return { sources: importSources.list(), proxies: store.listProxies().map(decorate) };
  });

  ipcMain.handle('imports:delete', (_event, payload = {}) => {
    importSources.remove(payload.id);
    return { sources: importSources.list(), proxies: store.listProxies().map(decorate) };
  });

  ipcMain.handle('imports:run', async (_event, payload = {}) => {
    const result = await importSources.run(payload.id);
    return {
      ...result,
      sources: importSources.list(),
      proxies: store.listProxies().map(decorate),
    };
  });

  ipcMain.handle('proxies:test', async (_event, payload = {}) => {
    const ids = Array.isArray(payload.ids) ? payload.ids.filter(Boolean) : [];
    // Refreshing every working proxy sends the whole list, so the cap must not
    // drop rows silently: a second click would start with the same first rows
    // and never reach the rest. Concurrency is still bounded inside runTests.
    const runnable = ids.filter((id) => !testing.has(id)).slice(0, 5000);
    if (runnable.length) {
      runTests(runnable).catch((error) => {
        console.log('[ProxMe] Proxy test run failed:', String((error && error.message) || error));
      });
    }
    return { started: runnable.length };
  });

  ipcMain.handle('proxies:delete', (_event, payload = {}) => {
    const ids = Array.isArray(payload.ids) ? payload.ids.filter(Boolean) : [];
    if (!ids.length) return { deleted: 0 };
    const deleted = store.deleteProxies(ids);
    return { deleted, proxies: store.listProxies().map(decorate) };
  });

  ipcMain.handle('proxies:delete-failed', () => {
    const deleted = store.deleteFailedProxies();
    return { deleted, proxies: store.listProxies().map(decorate) };
  });

  ipcMain.handle('proxies:delete-untested', () => {
    const deleted = store.deleteUntestedProxies();
    return { deleted, proxies: store.listProxies().map(decorate) };
  });

  ipcMain.handle('proxies:check-bans', async (_event, payload = {}) => {
    const ids = Array.isArray(payload.ids) ? payload.ids.filter(Boolean) : [];
    return runBanChecks(ids);
  });

  ipcMain.handle('settings:ban-key', () => ({ configured: Boolean(readBanKey()) }));

  ipcMain.handle('settings:set-ban-key', (_event, payload = {}) => {
    const key = String(payload.key || '').trim();
    if (key) store.setSetting(BAN_KEY_SETTING, seal(key));
    else store.deleteSetting(BAN_KEY_SETTING);
    return { configured: Boolean(key) };
  });

  ipcMain.handle('proxies:archive-failed', () => {
    const archived = store.archiveFailedProxies();
    return { archived, proxies: store.listProxies().map(decorate) };
  });

  ipcMain.handle('proxies:unarchive', (_event, payload = {}) => {
    const id = positiveId(payload.id);
    const proxy = id ? store.unarchiveProxy(id) : null;
    if (!proxy) throw new Error('Proxy not found');
    return { proxy: decorate(proxy), proxies: store.listProxies().map(decorate) };
  });

  ipcMain.handle('profiles:list', () =>
    store.listProfiles().map((profile) => ({
      ...profile,
      label: profile.proxy ? proxyLabel(profile.proxy) : 'No proxy',
      location: profile.proxy ? proxyLocationLabel(profile.proxy) : '',
      open: profileWindows ? profileWindows.isOpen(profile.id) : false,
    }))
  );

  ipcMain.handle('profiles:create', async (_event, payload = {}) => {
    const name = String(payload.name || '').trim();
    if (!name) throw new Error('Profile name is required');
    if (name.length > 80) throw new Error('Profile name is too long');
    const proxyId = positiveId(payload.proxyId);
    const proxy = proxyId ? store.getProxy(proxyId) : null;
    if (!proxy) throw new Error('Choose a proxy for this profile');

    const id = crypto.randomUUID();
    const profile = store.createProfile({
      id,
      name,
      proxyId: proxy.id,
      partition: `persist:proxme-${id}`,
      userAgent: ua.userAgent,
      wipeOnClose: Boolean(payload.wipeOnClose),
      notes: String(payload.notes || '').slice(0, 500),
    });

    return {
      profile: {
        ...profile,
        label: proxyLabel(profile.proxy),
        location: proxyLocationLabel(profile.proxy),
        open: false,
      },
      profiles: store.listProfiles().map((item) => ({
        ...item,
        label: item.proxy ? proxyLabel(item.proxy) : 'No proxy',
        location: item.proxy ? proxyLocationLabel(item.proxy) : '',
        open: profileWindows.isOpen(item.id),
      })),
    };
  });

  ipcMain.handle('profiles:open', async (_event, payload = {}) => {
    const id = positiveId(payload.id);
    if (!id) throw new Error('Profile not found');
    const profile = store.getProfile(id);
    if (!profile) throw new Error('Profile not found');
    if (!profile.proxyId) throw new Error('This profile has no proxy');

    const proxy = store.getProxy(profile.proxyId);
    if (!proxy) throw new Error('The profile proxy no longer exists');

    await profileWindows.open({
      profile: profileWire(profile),
      proxy: wireProxy(proxy),
    });
    return { opened: true, open: profileWindows.openProfileIds() };
  });

  ipcMain.handle('profiles:close', (_event, payload = {}) => {
    const id = positiveId(payload.id);
    if (id) profileWindows.close(id);
    return { open: profileWindows.openProfileIds() };
  });

  ipcMain.handle('profiles:wipe', async (_event, payload = {}) => {
    const id = positiveId(payload.id);
    if (!id) throw new Error('Profile not found');
    const profile = store.getProfile(id);
    if (!profile) throw new Error('Profile not found');
    profileWindows.close(id);
    await wipeStorage(profile.partition);
    return { wiped: true };
  });

  ipcMain.handle('profiles:delete', async (_event, payload = {}) => {
    const id = positiveId(payload.id);
    if (!id) throw new Error('Profile not found');
    const profile = store.getProfile(id);
    if (!profile) throw new Error('Profile not found');
    profileWindows.close(id);
    await wipeStorage(profile.partition);
    store.deleteProfile(profile.id);
    return { deleted: true };
  });

  ipcMain.handle('system:status', () => getSystemStatus());

  ipcMain.handle('system:apply', async (_event, payload = {}) => {
    const proxyId = positiveId(payload.proxyId);
    if (!proxyId) throw new Error('Choose a proxy first');
    return applySystemProxy(proxyId);
  });

  ipcMain.handle('system:clear', () => restoreSystemProxy());

  if (profileWindows) profileWindows.registerIpc(ipcMain);
}

/* -------------------------------------------------------------------- */
/* Lifecycle                                                             */
/* -------------------------------------------------------------------- */

async function boot() {
  const dbPath = dataFile('proxme.db');
  store = await Store.open(dbPath);
  relayPool = new RelayPool();
  pageReader = new PageReader({ relayPool });
  importSources = new ImportSources({
    store,
    importText: (text, protocol) => importProxyText(text, protocol),
    testIds: (ids) => {
      runTests(ids).catch((error) =>
        console.log('[ProxMe] Recurring import test run failed:', String((error && error.message) || error))
      );
    },
    notify: () =>
      broadcast('imports:update', {
        sources: importSources.list(),
        proxies: store.listProxies().map(decorate),
      }),
    log: (...args) => console.log(...args),
  });
  profileWindows = new ProfileWindows({
    relayPool,
    store,
    // A dead proxy closes its profile window; tell the main window why.
    onProxyFailure: (profile) => {
      broadcast('profile:proxy-failed', { id: profile.id, name: profile.name });
    },
  });

  await startupRestore();

  registerIpc();
  createMainWindow();
  importSources.start();

  if (FULL_SMOKE) runFullSmoke();
  if (PERSIST_WRITE) runPersistWrite();
  if (PERSIST_CHECK) runPersistCheck();

  app.on('second-instance', () => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.whenReady().then(async () => {
    installApplicationMenu();

    if (process.platform === 'darwin' && app.dock) {
      try {
        app.dock.setIcon(APP_ICON);
      } catch {
        /* the dock icon is cosmetic */
      }
    }

    // The ProxMe UI never needs devices, media, location or notifications.
    const defaultSession = require('electron').session.defaultSession;
    defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
    defaultSession.setPermissionCheckHandler(() => false);

    // The ProxMe UI never opens child windows or external browsers.
    app.on('web-contents-created', (_event, contents) => {
      contents.setWindowOpenHandler(() => ({ action: 'deny' }));
    });

    try {
      await boot();
    } catch (error) {
      console.error('[ProxMe] Failed to start:', error);
      app.quit();
    }
  });
}

app.on('activate', () => {
  if (!mainWindow && store && profileWindows) createMainWindow();
});

app.on('before-quit', (event) => {
  if (quitting) return;
  event.preventDefault();
  quitting = true;

  (async () => {
    let restoreError = null;
    try {
      if (systemState.active) await restoreSystemProxy();
    } catch (error) {
      restoreError = error;
      console.log('[ProxMe] Could not restore system proxy:', String((error && error.message) || error));
    }

    // macOS asks for administrator rights here. If the prompt is refused, the
    // system still points at ProxMe, so do not quit without a clear choice.
    if (restoreError && systemState.active) {
      const choice = dialog.showMessageBoxSync({
        type: 'warning',
        title: 'System proxy not restored',
        message: 'ProxMe could not restore the system proxy settings.',
        detail: `${String((restoreError && restoreError.message) || restoreError)}\n\nIf you quit now, internet traffic stays pointed at ProxMe and stops working. ProxMe restores the saved settings the next time it starts.`,
        buttons: ['Keep ProxMe open', 'Quit anyway'],
        defaultId: 0,
        cancelId: 0,
      });
      if (choice === 0) {
        quitting = false;
        return;
      }
    }
    try {
      if (profileWindows) await profileWindows.closeAll();
    } catch {
      /* ignore */
    }
    try {
      if (relayPool) await relayPool.closeAll();
    } catch {
      /* ignore */
    }
    try {
      if (importSources) importSources.stop();
    } catch {
      /* ignore */
    }
    try {
      if (store) store.close();
    } catch {
      /* ignore */
    }
    try {
      systemProxy.cleanupTempScript();
    } catch {
      /* ignore */
    }
    app.quit();
  })();
});

app.on('window-all-closed', () => {
  if (SIMPLE_SMOKE || FULL_SMOKE) return;
  // macOS apps stay in the dock with no window; Quit and the menu remain.
  if (process.platform !== 'darwin') app.quit();
});

/* -------------------------------------------------------------------- */
/* Smoke verification (temporary user-data directory only)                */
/* -------------------------------------------------------------------- */

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function waitForLoad(webContents) {
  if (!webContents.isLoading()) return Promise.resolve();
  return new Promise((resolve) => {
    // `loadFile` resolves on did-finish-load, while isLoading() only clears on
    // did-stop-loading, so wait for the latter (with a bound).
    const timer = setTimeout(done, 8000);
    function done() {
      clearTimeout(timer);
      webContents.removeListener('did-stop-loading', done);
      resolve();
    }
    webContents.once('did-stop-loading', done);
  });
}

function ensureSmokeProfile() {
  let proxy = store.getProxy(SMOKE_PROXY_ID);
  if (!proxy) {
    store.insertProxies([
      {
        id: SMOKE_PROXY_ID,
        raw: '127.0.0.1:1',
        protocol: 'http',
        host: '127.0.0.1',
        port: 1,
        hasAuth: false,
        authEnc: null,
        authHash: '',
      },
    ]);
    proxy = store.getProxy(SMOKE_PROXY_ID);
  }
  let profile = store.getProfile(SMOKE_PROFILE_ID);
  if (!profile) {
    profile = store.createProfile({
      id: SMOKE_PROFILE_ID,
      name: 'Smoke profile',
      proxyId: SMOKE_PROXY_ID,
      partition: SMOKE_PARTITION,
      userAgent: ua.userAgent,
      wipeOnClose: false,
      notes: '',
    });
  }
  if (!proxy || !profile) throw new Error('could not create smoke profile');
  return { proxy, profile };
}

async function openSmokeProfile() {
  const { proxy, profile } = ensureSmokeProfile();
  console.log('[smoke] opening profile window');
  await profileWindows.open({
    profile: profileWire(profile),
    proxy: wireProxy(proxy),
  });
  console.log('[smoke] profile window open');
  const content = profileWindows.contentFor(profile.id);
  if (!content) throw new Error('profile window did not open');
  await waitForLoad(content.webContents);
  console.log('[smoke] content loaded');
  return profile;
}

async function smokeResult(name, fn) {
  try {
    await fn();
    console.log(`PROXME_SMOKE_${name}_OK`);
  } catch (error) {
    process.exitCode = 1;
    console.error(`PROXME_SMOKE_${name}_FAILED`, (error && error.message) || error);
  }
  await delay(150);
  app.quit();
}

function runFullSmoke() {
  smokeResult('FULL', async () => {
    const profile = await openSmokeProfile();
    const ses = session.fromPartition(profile.partition);

    console.log('[smoke] resolving proxy for the profile session');
    const rules = await ses.resolveProxy('https://example.com/');
    console.log('SMOKE_PROXY_RULES=' + rules);
    if (!/PROXY\s+127\.0\.0\.1:\d+/.test(rules)) {
      throw new Error('profile session is not forced through the relay: ' + rules);
    }

    console.log('[smoke] gathering WebRTC candidates');
    const content = profileWindows.contentFor(profile.id);
    if (!content) throw new Error('profile content view missing');
    const candidates = await content.webContents.executeJavaScript(`new Promise((resolve) => {
      const seen = [];
      const peer = new RTCPeerConnection({ iceServers: [] });
      const finish = () => {
        try { peer.close(); } catch (error) { /* ignore */ }
        resolve(seen);
      };
      peer.onicecandidate = (event) => {
        if (!event.candidate) return finish();
        seen.push(event.candidate.candidate);
      };
      peer.createDataChannel('probe');
      peer.createOffer().then((offer) => peer.setLocalDescription(offer)).catch(finish);
      setTimeout(finish, 2500);
    })`);
    console.log('SMOKE_WEBRTC_CANDIDATES=' + JSON.stringify(candidates));
    if (candidates.length) {
      throw new Error('WebRTC gathered candidates instead of staying off the network: ' + candidates.join(' | '));
    }

    const agent = ses.getUserAgent();
    if (!agent.startsWith('Mozilla/5.0') || agent.includes('Electron')) {
      throw new Error('unexpected user agent: ' + agent);
    }
    if (!profile.partition.startsWith('persist:')) {
      throw new Error('profile session is not persistent: ' + profile.partition);
    }

    console.log('[smoke] setting cookie');
    await ses.cookies.set({
      url: 'https://example.test/',
      name: 'proxme_session_check',
      value: 'kept',
      expirationDate: Math.floor(Date.now() / 1000) + 3600,
    });
    console.log('[smoke] cookie set; closing and reopening the window');

    profileWindows.close(profile.id);
    await delay(500);

    const reopened = await openSmokeProfile();
    if (reopened.partition !== profile.partition) {
      throw new Error('profile partition changed on reopen');
    }
    const again = session.fromPartition(reopened.partition);
    console.log('[smoke] reading cookie back');
    const cookies = await again.cookies.get({ url: 'https://example.test/' });
    const found = cookies.find((cookie) => cookie.name === 'proxme_session_check');
    if (!found || found.value !== 'kept') {
      throw new Error('profile session did not persist across window close');
    }
    profileWindows.close(reopened.id);
  });
}

function runPersistWrite() {
  smokeResult('PERSIST_WRITTEN', async () => {
    const profile = await openSmokeProfile();
    const ses = session.fromPartition(profile.partition);
    await ses.cookies.set({
      url: 'https://example.test/',
      name: 'proxme_restart_check',
      value: 'kept-across-restart',
      expirationDate: Math.floor(Date.now() / 1000) + 3600,
    });
    if (typeof ses.flushStorageData === 'function') ses.flushStorageData();
    await delay(600);
    profileWindows.close(profile.id);
  });
}

function runPersistCheck() {
  smokeResult('PERSIST_RESTORED', async () => {
    const profile = await openSmokeProfile();
    const ses = session.fromPartition(profile.partition);
    const cookies = await ses.cookies.get({ url: 'https://example.test/' });
    const found = cookies.find((cookie) => cookie.name === 'proxme_restart_check');
    if (!found || found.value !== 'kept-across-restart') {
      throw new Error('the profile session was not restored after an app restart');
    }
    profileWindows.close(profile.id);
  });
}

'use strict';

/**
 * Profile browser windows.
 *
 * Each profile owns a persistent Chromium partition:
 *     persist:proxme-<profileId>
 * stored in the database and reused every time the profile is opened. Cookies,
 * logins, localStorage, sessionStorage, IndexedDB and caches therefore survive
 * closing the window and restarting the whole application, while staying
 * completely separate from every other profile and from the ProxMe UI. Data is
 * only cleared when the user explicitly wipes a profile (or enables wipe on
 * close).
 *
 * Privacy measures applied to every profile window:
 *  - all traffic forced through the local relay to the selected proxy
 *    (loopback is proxied too, so there is no direct fallback);
 *  - WebRTC non-proxied UDP disabled here and process-wide, so ICE cannot
 *    expose a local or public address outside the proxy;
 *  - every permission request denied;
 *  - the window is closed when its relay declares the proxy dead, instead of
 *    sitting there trying to load pages through a broken proxy;
 *  - Chrome-like UA string and client hints, spoofed navigator data;
 *  - no spellcheck (which would otherwise call Google);
 *  - DNS prefetching disabled and remote DNS through the proxy.
 */

const path = require('node:path');
const { BaseWindow, WebContentsView, session } = require('electron');

const ua = require('./ua');
const { proxyLabel, proxyLocationLabel } = require('./proxy-parse');

const TOOLBAR_HEIGHT = 46;

const APP_ICON = path.join(
  __dirname,
  '..',
  'img',
  process.platform === 'win32' ? 'logo.ico' : 'icon.png'
);

const TOOLBAR_PAGE = path.join(__dirname, '..', 'renderer', 'toolbar.html');
const TOOLBAR_PRELOAD = path.join(__dirname, '..', 'preload', 'toolbar-preload.js');
const START_PAGE = path.join(__dirname, '..', 'renderer', 'start.html');

const SEARCH_URL = 'https://duckduckgo.com/?q=';

function contentSize(win) {
  if (typeof win.getContentSize === 'function') {
    const [width, height] = win.getContentSize();
    return { width, height };
  }
  const bounds = win.getBounds();
  return { width: bounds.width, height: bounds.height };
}

function navigationHistory(wc) {
  if (wc.navigationHistory) return wc.navigationHistory;
  return {
    canGoBack: () => (typeof wc.canGoBack === 'function' ? wc.canGoBack() : false),
    canGoForward: () => (typeof wc.canGoForward === 'function' ? wc.canGoForward() : false),
    goBack: () => wc.goBack(),
    goForward: () => wc.goForward(),
  };
}

function normalizeAddress(value) {
  const text = String(value || '').trim();
  if (!text) return null;
  let candidate = text;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(text)) {
    const looksLikeHost =
      /^([\w-]+\.)+[a-z]{2,}(:\d+)?(\/|$)/i.test(text) ||
      /^(localhost|127\.0\.0\.1|\[::1\]|\d{1,3}(\.\d{1,3}){3})(:\d+)?(\/|$)/i.test(text);
    const isLocal = /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/i.test(text);
    candidate = looksLikeHost
      ? `${isLocal ? 'http' : 'https'}://${text}`
      : `${SEARCH_URL}${encodeURIComponent(text)}`;
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  return parsed.toString();
}

function installNavigatorSpoof(wc) {
  if (process.env.PROXME_NO_SPOOF === '1') return;
  try {
    wc.debugger.attach('1.3');
  } catch {
    return;
  }
  const source = ua.navigatorSpoofSource();
  wc.debugger.sendCommand('Page.enable').catch(() => {});
  wc.debugger
    .sendCommand('Page.addScriptToEvaluateOnNewDocument', { source })
    .catch(() => {});
}

class ProfileWindows {
  constructor({ relayPool, store, onProxyFailure }) {
    this.relayPool = relayPool;
    this.store = store;
    this.onProxyFailure = onProxyFailure || null;
    this.windows = new Map();
    this.byToolbar = new Map();
    this.byContent = new Map();
  }

  isOpen(profileId) {
    return this.windows.has(profileId);
  }

  openProfileIds() {
    return [...this.windows.keys()];
  }

  /**
   * Open the browser window for a profile. Reopening focuses the existing
   * window and keeps its persistent session.
   */
  async open({ profile, proxy }) {
    if (this.windows.has(profile.id)) {
      const existing = this.windows.get(profile.id);
      existing.win.focus();
      return { focused: true };
    }

    const partition = profile.partition.startsWith('persist:')
      ? profile.partition
      : `persist:proxme-${profile.id}`;

    const debug = process.env.PROXME_SMOKE
      ? (message) => console.log(`[window] ${profile.id}: ${message}`)
      : () => {};
    debug('creating session');
    const ses = session.fromPartition(partition);
    const relayKey = `profile:${profile.id}`;
    debug('starting relay');
    const relay = await this.relayPool.acquire(relayKey, proxy);
    debug(`relay ready on 127.0.0.1:${relay.port}`);

    await ses.setProxy({
      mode: 'fixed_servers',
      proxyRules: `http://127.0.0.1:${relay.port}`,
      // `<-loopback>` removes Chromium's implicit localhost bypass, so even
      // loopback targets go through the proxy and nothing can connect directly.
      proxyBypassRules: '<-loopback>',
    });
    debug('proxy set on the persistent session');
    ses.setUserAgent(ua.userAgent, ua.acceptLanguages);
    ses.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
    ses.setPermissionCheckHandler(() => false);
    if (typeof ses.setDevicePermissionHandler === 'function') {
      ses.setDevicePermissionHandler(() => false);
    }
    if (typeof ses.setBluetoothPairingHandler === 'function') {
      ses.setBluetoothPairingHandler((_details, callback) => callback({ confirmed: false }));
    }
    if (typeof ses.setSpellCheckerEnabled === 'function') {
      ses.setSpellCheckerEnabled(false);
    }
    ses.setDisplayMediaRequestHandler((_request, callback) => callback({}));

    const platformHint = `"${ua.platform.uaPlatformLabel}"`;
    ses.webRequest.onBeforeSendHeaders((details, callback) => {
      const headers = { ...details.requestHeaders };
      headers['User-Agent'] = ua.userAgent;
      headers['Accept-Language'] = ua.acceptLanguages;
      headers['sec-ch-ua'] = ua.secChUa;
      headers['sec-ch-ua-mobile'] = '?0';
      headers['sec-ch-ua-platform'] = platformHint;
      if (headers['sec-ch-ua-full-version-list']) {
        headers['sec-ch-ua-full-version-list'] = ua.secChUaFullVersionList;
      }
      callback({ requestHeaders: headers });
    });

    const win = new BaseWindow({
      width: 1280,
      height: 820,
      minWidth: 640,
      minHeight: 400,
      show: true,
      backgroundColor: '#080d17',
      icon: APP_ICON,
      title: profile.name,
      autoHideMenuBar: true,
    });
    // macOS has one application-wide menu bar. Removing it would also remove
    // Cmd+C, Cmd+V and Cmd+Q, so only Windows and Linux drop the window menu.
    if (process.platform !== 'darwin') {
      if (typeof win.removeMenu === 'function') win.removeMenu();
      if (typeof win.setMenuBarVisibility === 'function') win.setMenuBarVisibility(false);
    }

    const toolbar = new WebContentsView({
      webPreferences: {
        preload: TOOLBAR_PRELOAD,
        contextIsolation: true,
        sandbox: true,
        nodeIntegration: false,
        spellcheck: false,
      },
    });

    const content = new WebContentsView({
      webPreferences: {
        partition,
        contextIsolation: true,
        sandbox: true,
        nodeIntegration: false,
        spellcheck: false,
        safeDialogs: true,
        webviewTag: false,
        backgroundThrottling: false,
      },
    });

    const record = {
      win,
      toolbar,
      content,
      profile,
      partition,
      relayKey,
      proxy,
      closed: false,
    };

    win.contentView.addChildView(content);
    win.contentView.addChildView(toolbar);

    const layout = () => {
      if (record.closed) return;
      const size = contentSize(win);
      const toolbarHeight = Math.min(TOOLBAR_HEIGHT, size.height);
      toolbar.setBounds({ x: 0, y: 0, width: size.width, height: toolbarHeight });
      content.setBounds({
        x: 0,
        y: toolbarHeight,
        width: Math.max(0, size.width),
        height: Math.max(0, size.height - toolbarHeight),
      });
    };

    // The proxy failing is not something to page around: close the window so
    // nothing keeps trying, and tell the main window why.
    relay.once('dead', () => {
      if (record.closed) return;
      if (this.onProxyFailure) this.onProxyFailure(profile);
      try {
        win.close();
      } catch {
        /* ignore */
      }
    });

    layout();
    win.on('resize', layout);
    win.on('maximize', layout);
    win.on('unmaximize', layout);
    win.on('enter-full-screen', layout);
    win.on('leave-full-screen', layout);

    // WebRTC must not leak the real address outside the proxy.
    try {
      content.webContents.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');
    } catch {
      /* ignore */
    }
    installNavigatorSpoof(content.webContents);

    content.webContents.setWindowOpenHandler(({ url }) =>
      /^https?:/i.test(url) ? { action: 'allow' } : { action: 'deny' }
    );
    content.webContents.on('did-create-window', (child) => {
      try {
        child.webContents.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');
      } catch {
        /* ignore */
      }
      installNavigatorSpoof(child.webContents);
    });
    content.webContents.on('will-attach-webview', (event) => event.preventDefault());
    content.webContents.on('will-navigate', (event, url) => {
      try {
        const parsed = new URL(url);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') event.preventDefault();
      } catch {
        event.preventDefault();
      }
    });
    content.webContents.on('will-redirect', (event, url) => {
      try {
        const parsed = new URL(url);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') event.preventDefault();
      } catch {
        event.preventDefault();
      }
    });

    const state = () => {
      const wc = content.webContents;
      const history = navigationHistory(wc);
      // The start page is a local file; never show its path or query in the
      // address bar.
      const rawUrl = wc.getURL();
      const local = rawUrl.startsWith('file:');
      return {
        url: local ? '' : rawUrl,
        title: wc.getTitle() || profile.name,
        canGoBack: Boolean(history.canGoBack()),
        canGoForward: Boolean(history.canGoForward()),
        loading: wc.isLoading(),
      };
    };

    const pushState = () => {
      if (record.closed || toolbar.webContents.isDestroyed()) return;
      const current = state();
      toolbar.webContents.send('toolbar:state', current);
      try {
        win.setTitle(current.title || profile.name);
      } catch {
        /* ignore */
      }
    };

    content.webContents.on('did-start-loading', pushState);
    content.webContents.on('did-stop-loading', pushState);
    content.webContents.on('did-navigate', pushState);
    content.webContents.on('did-navigate-in-page', pushState);
    content.webContents.on('page-title-updated', pushState);
    content.webContents.on('did-fail-load', pushState);

    // Address-bar / navigation keyboard shortcuts while the page has focus.
    content.webContents.on('before-input-event', (event, input) => {
      if (input.type !== 'keyDown') return;
      const key = String(input.key || '').toLowerCase();
      const ctrl = input.control || input.meta;
      const history = navigationHistory(content.webContents);
      if (ctrl && key === 'l') {
        event.preventDefault();
        toolbar.webContents.focus();
        toolbar.webContents.send('toolbar:focus-url');
        return;
      }
      if (key === 'f5' || (ctrl && key === 'r')) {
        event.preventDefault();
        content.webContents.reload();
        return;
      }
      if (input.alt && key === 'left') {
        event.preventDefault();
        if (history.canGoBack()) history.goBack();
        return;
      }
      if (input.alt && key === 'right') {
        event.preventDefault();
        if (history.canGoForward()) history.goForward();
        return;
      }
    });

    this.windows.set(profile.id, record);
    this.byToolbar.set(toolbar.webContents.id, record);
    this.byContent.set(content.webContents.id, record);

    win.on('closed', () => {
      record.closed = true;
      this.windows.delete(profile.id);
      this.byToolbar.delete(toolbar.webContents.id);
      this.byContent.delete(content.webContents.id);
      this.relayPool.release(relayKey).catch(() => {});
      if (profile.wipeOnClose) {
        wipeStorage(partition).catch(() => {});
      }
    });

    const query = {
      name: profile.name,
      proxy: proxyLabel(proxy),
      location: proxyLocationLabel(proxy) || proxy.country || 'Unknown',
      exitIp: proxy.exitIp || '',
      status: proxy.status || 'untested',
      persistent: 'yes',
      wipe: profile.wipeOnClose ? 'yes' : 'no',
      partition,
    };

    debug('loading toolbar');
    await toolbar.webContents.loadFile(TOOLBAR_PAGE, {
      query: { proxy: proxyLabel(proxy) },
    });
    debug('loading start page');
    await content.webContents.loadFile(START_PAGE, { query });
    debug('start page loaded');
    content.webContents.focus();
    this.store.touchProfile(profile.id);
    setTimeout(pushState, 250);

    return { opened: true };
  }

  recordForToolbar(sender) {
    return this.byToolbar.get(sender.id) || null;
  }

  close(profileId) {
    const record = this.windows.get(profileId);
    if (!record) return false;
    record.win.close();
    return true;
  }

  focus(profileId) {
    const record = this.windows.get(profileId);
    if (!record) return false;
    record.win.focus();
    return true;
  }

  contentFor(profileId) {
    const record = this.windows.get(profileId);
    return record ? record.content : null;
  }

  async closeAll() {
    const records = [...this.windows.values()];
    for (const record of records) {
      try {
        record.win.close();
      } catch {
        /* ignore */
      }
    }
  }

  registerIpc(ipcMain) {
    ipcMain.on('toolbar:hello', (event) => {
      const record = this.recordForToolbar(event.sender);
      if (!record) return;
      const history = navigationHistory(record.content.webContents);
      event.sender.send('toolbar:state', {
        url: record.content.webContents.getURL(),
        title: record.content.webContents.getTitle() || record.profile.name,
        canGoBack: Boolean(history.canGoBack()),
        canGoForward: Boolean(history.canGoForward()),
        loading: record.content.webContents.isLoading(),
      });
    });

    ipcMain.on('toolbar:navigate', (event, value) => {
      const record = this.recordForToolbar(event.sender);
      if (!record) return;
      const url = normalizeAddress(value);
      if (!url) return;
      record.content.webContents.loadURL(url).catch(() => {});
    });

    ipcMain.on('toolbar:back', (event) => {
      const record = this.recordForToolbar(event.sender);
      if (!record) return;
      const history = navigationHistory(record.content.webContents);
      if (history.canGoBack()) history.goBack();
    });

    ipcMain.on('toolbar:forward', (event) => {
      const record = this.recordForToolbar(event.sender);
      if (!record) return;
      const history = navigationHistory(record.content.webContents);
      if (history.canGoForward()) history.goForward();
    });

    ipcMain.on('toolbar:reload', (event) => {
      const record = this.recordForToolbar(event.sender);
      if (!record) return;
      record.content.webContents.reload();
    });

    ipcMain.on('toolbar:stop', (event) => {
      const record = this.recordForToolbar(event.sender);
      if (!record) return;
      record.content.webContents.stop();
    });

    ipcMain.on('toolbar:check-ip', (event) => {
      const record = this.recordForToolbar(event.sender);
      if (!record) return;
      record.content.webContents.loadURL('https://ipwho.is/').catch(() => {});
    });
  }
}

async function wipeStorage(partition) {
  const ses = session.fromPartition(partition);
  await ses.clearStorageData();
  await ses.clearCache();
  if (typeof ses.clearAuthCache === 'function') await ses.clearAuthCache();
  if (typeof ses.clearHostResolverCache === 'function') await ses.clearHostResolverCache();
}

module.exports = { ProfileWindows, wipeStorage };

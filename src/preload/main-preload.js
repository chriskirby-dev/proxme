'use strict';

const { contextBridge, ipcRenderer } = require('electron');

function invoke(channel, payload) {
  return ipcRenderer.invoke(channel, payload);
}

function subscribe(channel, callback) {
  const handler = (_event, payload) => callback(payload);
  ipcRenderer.on(channel, handler);
  return () => ipcRenderer.removeListener(channel, handler);
}

contextBridge.exposeInMainWorld('proxme', {
  info: () => invoke('app:info'),
  openDataFolder: () => invoke('app:open-data-folder'),
  listProxies: () => invoke('proxies:list'),
  importProxies: (payload) => invoke('proxies:import', payload),
  listImports: () => invoke('imports:list'),
  addImport: (payload) => invoke('imports:add', payload),
  updateImport: (payload) => invoke('imports:update', payload),
  deleteImport: (id) => invoke('imports:delete', { id }),
  runImport: (id) => invoke('imports:run', { id }),
  testProxies: (ids) => invoke('proxies:test', { ids }),
  checkBans: (ids) => invoke('proxies:check-bans', { ids }),
  banKeyStatus: () => invoke('settings:ban-key'),
  setBanKey: (key) => invoke('settings:set-ban-key', { key }),
  deleteProxies: (ids) => invoke('proxies:delete', { ids }),
  deleteFailedProxies: () => invoke('proxies:delete-failed'),
  deleteUntestedProxies: () => invoke('proxies:delete-untested'),
  archiveFailedProxies: () => invoke('proxies:archive-failed'),
  unarchiveProxy: (id) => invoke('proxies:unarchive', { id }),
  listProfiles: () => invoke('profiles:list'),
  createProfile: (payload) => invoke('profiles:create', payload),
  openProfile: (id) => invoke('profiles:open', { id }),
  closeProfile: (id) => invoke('profiles:close', { id }),
  wipeProfile: (id) => invoke('profiles:wipe', { id }),
  deleteProfile: (id) => invoke('profiles:delete', { id }),
  systemStatus: () => invoke('system:status'),
  systemApply: (proxyId) => invoke('system:apply', { proxyId }),
  systemClear: () => invoke('system:clear'),
  onImportsUpdate: (callback) => subscribe('imports:update', callback),
  onProxyUpdate: (callback) => subscribe('proxy:update', callback),
  onTesting: (callback) => subscribe('proxies:testing', callback),
  onTestComplete: (callback) => subscribe('proxies:test-complete', callback),
  onProfileProxyFailed: (callback) => subscribe('profile:proxy-failed', callback),
});

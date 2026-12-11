'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('browser', {
  hello: () => ipcRenderer.send('toolbar:hello'),
  navigate: (url) => ipcRenderer.send('toolbar:navigate', url),
  back: () => ipcRenderer.send('toolbar:back'),
  forward: () => ipcRenderer.send('toolbar:forward'),
  reload: () => ipcRenderer.send('toolbar:reload'),
  stop: () => ipcRenderer.send('toolbar:stop'),
  checkIp: () => ipcRenderer.send('toolbar:check-ip'),
  onState: (callback) => {
    ipcRenderer.on('toolbar:state', (_event, state) => callback(state));
  },
  onFocusUrl: (callback) => {
    ipcRenderer.on('toolbar:focus-url', () => callback());
  },
});

'use strict';

/**
 * Operating-system proxy settings.
 *
 * Windows: WinINet "Internet Settings" in HKCU, applied by a PowerShell script
 * that also notifies WinINet so running applications pick up the change.
 * macOS: networksetup, which normally requires administrator rights.
 * Linux: GNOME proxy settings through gsettings.
 *
 * Applying the OS proxy requires ProxMe to stay running, because it points the
 * system at the local relay. The previous settings are always saved so they can
 * be restored when the proxy is cleared or the app quits.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');

const isWindows = process.platform === 'win32';
const isMac = process.platform === 'darwin';
const isLinux = process.platform === 'linux';

// Desktops that read the org.gnome.system.proxy settings through gsettings.
const GNOME_DESKTOPS = [
  'gnome',
  'ubuntu',
  'unity',
  'cinnamon',
  'budgie',
  'pantheon',
  'elementary',
  'pop',
];

function desktopTokens() {
  return [process.env.XDG_CURRENT_DESKTOP, process.env.XDG_SESSION_DESKTOP, process.env.DESKTOP_SESSION]
    .filter(Boolean)
    .join(':')
    .toLowerCase()
    .split(/[:;]/)
    .map((token) => token.trim())
    .filter(Boolean);
}

const desktopLabel = isLinux
  ? String(
      process.env.XDG_CURRENT_DESKTOP ||
        process.env.XDG_SESSION_DESKTOP ||
        process.env.DESKTOP_SESSION ||
        'unknown desktop'
    )
  : '';
const isGnome = isLinux && desktopTokens().some((token) => GNOME_DESKTOPS.includes(token));

let windowsScriptPath = null;
let windowsScriptDir = null;

function cleanupTempScript() {
  if (!windowsScriptDir) return;
  try {
    fs.rmSync(windowsScriptDir, { recursive: true, force: true });
  } catch {
    /* ignore */
  }
  windowsScriptDir = null;
  windowsScriptPath = null;
}

function resolveWindowsScript() {
  if (windowsScriptPath) return windowsScriptPath;
  const source = path.join(__dirname, 'ps', 'system-proxy.ps1');
  const content = fs.readFileSync(source, 'utf8');
  windowsScriptDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxme-'));
  windowsScriptPath = path.join(windowsScriptDir, 'system-proxy.ps1');
  fs.writeFileSync(windowsScriptPath, content, 'utf8');
  return windowsScriptPath;
}

function run(command, args, timeout = 30000) {
  return new Promise((resolve, reject) => {
    execFile(
      command,
      args,
      { windowsHide: true, timeout, maxBuffer: 2 * 1024 * 1024 },
      (error, stdout, stderr) => {
        if (error) {
          const detail = String(stderr || '').trim() || error.message;
          return reject(new Error(detail.split(/\r?\n/).filter(Boolean).slice(-2).join(' ').slice(0, 400)));
        }
        resolve(String(stdout || '').trim());
      }
    );
  });
}

function lastJsonLine(output) {
  const lines = String(output || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (!lines.length) throw new Error('no response from system helper');
  return JSON.parse(lines[lines.length - 1]);
}

function runPowerShell(args) {
  return run('powershell.exe', [
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    resolveWindowsScript(),
    ...args,
  ], 60000);
}

/* -------------------------------------------------------------------- */
/* Windows                                                              */
/* -------------------------------------------------------------------- */

async function windowsStatus() {
  const value = lastJsonLine(await runPowerShell(['-Action', 'status']));
  return {
    platform: 'win32',
    supported: true,
    enabled: Number(value.enable) === 1,
    server: String(value.server || ''),
    override: String(value.override || ''),
    autoConfigUrl: String(value.autoConfigUrl || ''),
    detail: Number(value.enable) === 1
      ? String(value.server || '')
      : 'System proxy is disabled',
    requiresAdmin: false,
    note: 'Applied per user through WinINet settings.',
  };
}

async function windowsApply(host, port) {
  const server = `http=${host}:${port};https=${host}:${port}`;
  await runPowerShell(['-Action', 'apply', '-Server', server, '-Override', '']);
  return { platform: 'win32', applied: true, server };
}

async function windowsRestore(previous) {
  await runPowerShell([
    '-Action',
    'restore',
    '-RestoreEnable',
    String(previous.enabled ? 1 : 0),
    '-RestoreServer',
    String(previous.server || ''),
    '-RestoreOverride',
    String(previous.override || ''),
    '-RestoreAutoConfig',
    String(previous.autoConfigUrl || ''),
  ]);
  return { platform: 'win32', restored: true };
}

/* -------------------------------------------------------------------- */
/* macOS                                                                */
/* -------------------------------------------------------------------- */

const NETWORKSETUP = '/usr/sbin/networksetup';

/** Quote one value for /bin/sh. */
function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

async function macService() {
  const output = await run(NETWORKSETUP, ['-listallnetworkservices']);
  const services = output
    .split(/\r?\n/)
    .slice(1)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('*') && !/asterisk/i.test(line));
  if (!services.length) throw new Error('no network service found');
  return services.find((service) => /wi-?fi|ethernet/i.test(service)) || services[0];
}

function parseNetworksetupProxy(output) {
  const values = {};
  for (const line of String(output || '').split(/\r?\n/)) {
    const match = /^([^:]+):\s*(.*)$/.exec(line.trim());
    if (!match) continue;
    values[match[1].toLowerCase()] = match[2].trim();
  }
  return {
    enabled: /^yes$/i.test(values.enabled || ''),
    server: values.server || '',
    port: Number(values.port) || 0,
  };
}

async function macStatus() {
  const service = await macService();
  const web = parseNetworksetupProxy(await run(NETWORKSETUP, ['-getwebproxy', service]));
  const secure = parseNetworksetupProxy(await run(NETWORKSETUP, ['-getsecurewebproxy', service]));
  const enabled = web.enabled || secure.enabled;
  const active = web.enabled ? web : secure;
  return {
    platform: 'darwin',
    supported: true,
    enabled,
    server: active.server ? `${active.server}:${active.port}` : '',
    override: '',
    autoConfigUrl: '',
    service,
    detail: enabled
      ? `${service}: ${active.server}:${active.port}`
      : `System proxy is disabled (${service})`,
    requiresAdmin: true,
    note: 'macOS asks for administrator rights when the proxy is applied or restored.',
  };
}

/**
 * Run networksetup commands with administrator rights.
 *
 * networksetup needs root. The commands go into a temporary script and
 * osascript shows the usual macOS password prompt once. A refused prompt is
 * reported as such instead of as a failed command.
 */
async function macAdminCommands(commands) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxme-mac-'));
  const file = path.join(dir, 'system-proxy.sh');
  try {
    fs.writeFileSync(file, `#!/bin/sh\nset -e\n${commands.join('\n')}\n`, { mode: 0o700 });
    const script = `/bin/sh ${shellQuote(file)}`;
    const escaped = script.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    await run(
      'osascript',
      ['-e', `do shell script "${escaped}" with administrator privileges`],
      120000
    );
  } catch (error) {
    const text = String((error && error.message) || error);
    if (/cancel/i.test(text)) {
      throw new Error('administrator rights were not given, so the system proxy did not change');
    }
    throw error;
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  }
}

async function macApply(host, port) {
  const service = await macService();
  await macAdminCommands([
    `${NETWORKSETUP} -setwebproxy ${shellQuote(service)} ${shellQuote(host)} ${shellQuote(port)}`,
    `${NETWORKSETUP} -setsecurewebproxy ${shellQuote(service)} ${shellQuote(host)} ${shellQuote(port)}`,
  ]);
  return { platform: 'darwin', applied: true, service, server: `${host}:${port}` };
}

async function macRestore(previous) {
  const service = previous.service || (await macService());
  const commands = [];
  const saved = String(previous.server || '');
  const split = saved.lastIndexOf(':');
  const host = split > 0 ? saved.slice(0, split) : '';
  const port = split > 0 ? saved.slice(split + 1) : '';

  if (previous.enabled && host && port) {
    commands.push(
      `${NETWORKSETUP} -setwebproxy ${shellQuote(service)} ${shellQuote(host)} ${shellQuote(port)}`
    );
    commands.push(
      `${NETWORKSETUP} -setsecurewebproxy ${shellQuote(service)} ${shellQuote(host)} ${shellQuote(port)}`
    );
  } else {
    commands.push(`${NETWORKSETUP} -setwebproxystate ${shellQuote(service)} off`);
    commands.push(`${NETWORKSETUP} -setsecurewebproxystate ${shellQuote(service)} off`);
  }
  await macAdminCommands(commands);
  return { platform: 'darwin', restored: true, service };
}

/* -------------------------------------------------------------------- */
/* Linux (GNOME)                                                        */
/* -------------------------------------------------------------------- */

function unquote(value) {
  const text = String(value || '').trim();
  return text.replace(/^'(.*)'$/, '$1');
}

async function gsettingsGet(schema, key) {
  return unquote(await run('gsettings', ['get', schema, key]));
}

async function gsettingsSet(schema, key, value) {
  await run('gsettings', ['set', schema, key, value]);
}

async function linuxStatus() {
  const mode = await gsettingsGet('org.gnome.system.proxy', 'mode');
  const host = await gsettingsGet('org.gnome.system.proxy.http', 'host');
  const port = Number(await gsettingsGet('org.gnome.system.proxy.http', 'port'));
  const secureHost = await gsettingsGet('org.gnome.system.proxy.https', 'host');
  const securePort = Number(await gsettingsGet('org.gnome.system.proxy.https', 'port'));
  const sameProxy = (await gsettingsGet('org.gnome.system.proxy', 'use-same-proxy')) === 'true';
  const active = mode === 'manual' && Boolean(host);
  return {
    platform: 'linux',
    supported: true,
    enabled: active,
    server: active ? `${host}:${port}` : '',
    override: '',
    autoConfigUrl: mode === 'auto' ? await gsettingsGet('org.gnome.system.proxy', 'autoconfig-url') : '',
    mode,
    desktop: desktopLabel,
    sameProxy,
    secureServer: secureHost ? `${secureHost}:${securePort}` : '',
    detail: active ? `GNOME manual proxy ${host}:${port}` : `GNOME proxy mode "${mode}"`,
    requiresAdmin: false,
    note: `Applied to the GNOME proxy settings (${desktopLabel}).`,
  };
}

async function linuxApply(host, port) {
  await gsettingsSet('org.gnome.system.proxy', 'mode', 'manual');
  await gsettingsSet('org.gnome.system.proxy.http', 'host', host);
  await gsettingsSet('org.gnome.system.proxy.http', 'port', String(port));
  await gsettingsSet('org.gnome.system.proxy.https', 'host', host);
  await gsettingsSet('org.gnome.system.proxy.https', 'port', String(port));
  await gsettingsSet('org.gnome.system.proxy', 'use-same-proxy', 'true');
  return { platform: 'linux', applied: true, server: `${host}:${port}` };
}

async function linuxRestore(previous) {
  const split = (value) => {
    const text = String(value || '');
    const index = text.lastIndexOf(':');
    return index > 0 ? { host: text.slice(0, index), port: text.slice(index + 1) } : null;
  };

  if (previous.mode) await gsettingsSet('org.gnome.system.proxy', 'mode', previous.mode);
  if (previous.mode === 'manual') {
    const http = split(previous.server);
    const https = split(previous.secureServer);
    if (http) {
      await gsettingsSet('org.gnome.system.proxy.http', 'host', shellQuote(http.host));
      await gsettingsSet('org.gnome.system.proxy.http', 'port', http.port);
    }
    if (https) {
      await gsettingsSet('org.gnome.system.proxy.https', 'host', shellQuote(https.host));
      await gsettingsSet('org.gnome.system.proxy.https', 'port', https.port);
    }
    if (typeof previous.sameProxy === 'boolean') {
      await gsettingsSet(
        'org.gnome.system.proxy',
        'use-same-proxy',
        previous.sameProxy ? 'true' : 'false'
      );
    }
  }
  return { platform: 'linux', restored: true };
}

/* -------------------------------------------------------------------- */
/* Public API                                                            */
/* -------------------------------------------------------------------- */

function supported() {
  return isWindows || isMac || isGnome;
}

function unsupportedMessage() {
  if (isLinux) {
    return `System proxy control needs a GNOME desktop. This desktop is "${desktopLabel}", so set the proxy in each app instead.`;
  }
  return 'System proxy control is not supported on this platform.';
}

async function getStatus() {
  if (isWindows) return windowsStatus();
  if (isMac) return macStatus();
  if (isGnome) return linuxStatus();
  return {
    platform: process.platform,
    supported: false,
    enabled: false,
    server: '',
    detail: isLinux ? unsupportedMessage() : 'System proxy control is not supported on this platform.',
    desktop: isLinux ? desktopLabel : undefined,
    requiresAdmin: false,
  };
}

async function apply(host, port) {
  if (isWindows) return windowsApply(host, port);
  if (isMac) return macApply(host, port);
  if (isGnome) return linuxApply(host, port);
  throw new Error(unsupportedMessage());
}

async function restore(previous) {
  if (!previous) return { restored: false };
  if (isWindows) return windowsRestore(previous);
  if (isMac) return macRestore(previous);
  if (isGnome) return linuxRestore(previous);
  throw new Error(unsupportedMessage());
}

module.exports = {
  supported,
  getStatus,
  apply,
  restore,
  unsupportedMessage,
  cleanupTempScript,
};

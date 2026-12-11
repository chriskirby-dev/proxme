# ProxMe

ProxMe is a desktop app that manages, tests and uses proxies. It also runs browser profiles that each work through one proxy. All data stays on your computer.

ProxMe is built with Electron. It runs on Windows, macOS and Linux.

## Screenshots

**Proxies** shows every proxy with its status, exit IP, location, network type, fraud score and latency.

![Proxies tab: overview counts and the proxy list](src/img/screenshots/main.png)

**Import** takes a pasted list or a URL that ProxMe downloads again on a schedule.

![Import tab: paste a list and recurring imports](src/img/screenshots/import.png)

**Profiles** makes browser profiles. Each profile uses one proxy and keeps its own session.

![Profiles tab: new browser profile and the profile list](src/img/screenshots/profiles.png)

**System** sends the traffic of the computer through one proxy.

![System tab: system proxy state and the proxy for system traffic](src/img/screenshots/system.png)

## What it does

- **Import proxy lists.** Paste a list or add a URL that ProxMe downloads again on a schedule.
- **Test proxies.** ProxMe sends a request through each proxy and stores its exit IP, location, network type and latency. A test uses the proxy only. There is no direct fallback.
- **Check reputation.** ProxMe opens the Scamalytics page through each tested proxy and reads the fraud score and blacklist hits. An APIVoid key is optional.
- **Run browser profiles.** Each profile has its own persistent session and one proxy. Cookies, logins and storage are kept per profile and are not shared.
- **Send system traffic through a proxy.** ProxMe points the operating system proxy to its local relay. It saves the old settings and puts them back when you clear the proxy or quit the app.

## Requirements

- Node.js 18 or later and npm.
- A desktop system. Windows, macOS and Linux are supported.

Platform notes:

- **Windows:** no extra software.
- **macOS:** ProxMe asks for administrator rights when you apply or clear the system proxy. An unsigned build needs a right-click and **Open** on the first start.
- **Linux:** the system proxy needs a GNOME desktop. GNOME, Ubuntu, Cinnamon, Budgie, Unity, Pantheon and similar desktops use the same settings. On other desktops, the rest of ProxMe works, but the System tab is disabled. Install a keyring such as `gnome-keyring` or KWallet to encrypt proxy credentials. Without a keyring, ProxMe stores credentials obfuscated.

## Install and run

```bash
npm install
npm start
```

Some Linux systems do not set up the Chromium sandbox. If the app stops at start with a sandbox error, start it with `npx electron --no-sandbox .`. This lowers the protection of the app window. Use it only to test.

ProxMe uses its own data folder. Open the **About** tab and click **Open data folder** to see it.

## Build installers

```bash
npm run build:win     # NSIS installer
npm run build:mac     # DMG and ZIP
npm run build:linux   # AppImage and DEB
```

Build each package on its own operating system. The macOS DMG needs macOS. The files go to `dist/`. The build uses `electron-builder`. Windows uses `src/img/logo.ico`; macOS and Linux use `src/img/icon.png`; macOS apps use `src/img/icon.icns`.

An unsigned macOS `.app` can be packed on any system with `@electron/packager`, then zipped. Remove the quarantine flag before the first start:

```bash
xattr -dr com.apple.quarantine ProxMe.app
```

A signed and notarized DMG needs macOS.

## Use

### Proxies

Paste proxies in the **Import** tab first. The app accepts these line formats:

```text
host:port
host:port:user:pass
user:pass@host:port
scheme://host:port
scheme://user:pass@host:port
[2001:db8::1]:1080
```

`scheme` is `http`, `https`, `socks4` or `socks5` (`socks`, `socks5h`, `socks5a` and `socks4a` are aliases).

On the **Proxies** tab you can:

- Filter and search the list.
- Test a set of proxies: untested, failed, all working proxies (to refresh locations), or all archived proxies.
- Check bans for tested proxies.
- Archive failed proxies. An archived proxy stays hidden. If the same proxy appears on a new list within 24 hours of its failed test, ProxMe skips it. A later test can bring it back to the list.
- Delete failed proxies or untested proxies.

### Import

**Paste a list** adds proxies now. **Test after adding** starts a test at once.

**Recurring imports** take a URL and an interval from 15 minutes to one day. ProxMe downloads the file as plain text and imports it with the same parser as a pasted list. An HTML page is refused, because it is not a proxy list. The download uses a direct connection. The proxies from the file are then tested through themselves.

### Profiles

A profile is a browser window with its own session and one proxy. To create one, give it a name, choose a proxy, and set **Wipe session data when closed** if you want a clean start each time.

Each profile window has an address bar, back and forward buttons, a reload button and an **Exit IP** button. The start page shows the profile's proxy, its location and its last exit IP.

A profile window:

- sends all traffic through the proxy, including loopback traffic;
- blocks WebRTC non-proxied UDP, so a page cannot learn your real address;
- denies every permission request;
- reports a normal Chrome user agent, not Electron;
- closes when its proxy stops working.

### System

Choose a proxy and click **Apply to system**. System traffic then goes to a local relay on `127.0.0.1` and out through the proxy.

Keep ProxMe open while the system proxy is applied. If ProxMe closes without a clean exit, it restores the saved settings at the next start.

On macOS, ProxMe asks for administrator rights and shows the usual system password prompt. On Linux, it changes the GNOME proxy settings.

## Privacy

- ProxMe sends nothing to analytics, sync or update services.
- Proxy tests, location lookups and reputation checks go through the proxy. The services see the proxy, not your computer.
- Location comes from one service, `ipwho.is`. The Location tooltip in each row names the service.
- Proxy credentials are sealed with the operating system key store (DPAPI, Keychain or libsecret) when it is available. If it is not available, credentials are stored obfuscated, not encrypted, and the app shows a warning in the header.
- ProxMe UI windows cannot open child windows, use devices or request permissions.

## Data

ProxMe stores its data in an SQLite file. This file is `proxme.db` in the app data folder:

| System | Default folder |
| --- | --- |
| Windows | `%APPDATA%\ProxMe` |
| macOS | `~/Library/Application Support/ProxMe` |
| Linux | `~/.config/ProxMe` |

The folder holds the database and a temporary backup of the system proxy settings. To remove all ProxMe data, delete this folder.

## Keyboard shortcuts

These work in a profile window:

| Keys | Action |
| --- | --- |
| Ctrl+L or Cmd+L | Focus the address bar |
| F5 or Ctrl+R | Reload the page |
| Alt+Left | Back |
| Alt+Right | Forward |

## Self-test

The self-test does not need Electron. It uses local test servers only.

```bash
npm run selftest
```

It covers proxy parsing, the database, the local relay, import downloads, import rules and the ban list parsers.

You can also run smoke checks that start the app with a temporary data folder:

```bash
PROXME_SMOKE=1 npm start        # the window loads
PROXME_SMOKE=full npm start     # proxy, WebRTC, user agent and session checks
```

## Project layout

```text
src/main/       Electron main process, database, proxy test, relay, windows
src/preload/    Preload scripts for the app UI and the profile toolbar
src/renderer/   App UI, profile toolbar and start page
src/img/        Logo files, and the screenshots used in this README
scripts/        Self-test
```

## Limits

- ProxMe is not a VPN. It does not encrypt traffic. Its privacy depends on the proxy you choose.
- A proxy that fails is not replaced. ProxMe does not rotate proxies.
- The system proxy works on Windows, macOS and GNOME desktops. On KDE, XFCE and other Linux desktops, set the proxy in each app.
- Proxy tests use `ipwho.is`. If that service is down, the test shows a lookup error.
- The Scamalytics page can change. If it shows no fraud score, the check fails instead of reporting a clean result.

## License

MIT

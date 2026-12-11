'use strict';

/**
 * Chrome-like identity for private browsing windows.
 *
 * The user agent is derived from the Chromium version Electron actually ships,
 * so the version in the UA string matches the engine rendering the page. The
 * client hint headers and navigator.userAgentData are rewritten to the same
 * values so the window does not advertise that it is Electron.
 */

const chromeFullVersion = String(process.versions.chrome || '130.0.0.0');
const chromeMajorVersion = chromeFullVersion.split('.')[0];

function platformProfile() {
  switch (process.platform) {
    case 'win32':
      return {
        uaPlatform: 'Windows NT 10.0; Win64; x64',
        uaPlatformLabel: 'Windows',
        platformVersion: '10.0.0',
        architecture: 'x86',
        bitness: '64',
      };
    case 'darwin':
      return {
        uaPlatform: 'Macintosh; Intel Mac OS X 10_15_7',
        uaPlatformLabel: 'macOS',
        platformVersion: '15.0.0',
        architecture: 'arm',
        bitness: '64',
      };
    default:
      return {
        uaPlatform: 'X11; Linux x86_64',
        uaPlatformLabel: 'Linux',
        platformVersion: '6.0.0',
        architecture: 'x86',
        bitness: '64',
      };
  }
}

const platform = platformProfile();

const brandList = [
  { brand: 'Google Chrome', version: chromeMajorVersion },
  { brand: 'Chromium', version: chromeMajorVersion },
  { brand: 'Not?A_Brand', version: '99' },
];

const fullVersionList = [
  { brand: 'Google Chrome', version: chromeFullVersion },
  { brand: 'Chromium', version: chromeFullVersion },
  { brand: 'Not?A_Brand', version: '99.0.0.0' },
];

const userAgent = `Mozilla/5.0 (${platform.uaPlatform}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${chromeMajorVersion}.0.0.0 Safari/537.36`;

const acceptLanguages = 'en-US,en;q=0.9';

const secChUa = brandList.map((item) => `"${item.brand}";v="${item.version}"`).join(', ');
const secChUaFullVersionList = fullVersionList
  .map((item) => `"${item.brand}";v="${item.version}"`)
  .join(', ');

/**
 * Script evaluated in every frame before any page script runs. Kept defensive:
 * a failure here must never break the page.
 */
function navigatorSpoofSource() {
  const brands = JSON.stringify(brandList);
  const full = JSON.stringify(fullVersionList);
  const platformLabel = JSON.stringify(platform.uaPlatformLabel);
  const platformVersion = JSON.stringify(platform.platformVersion);
  const arch = JSON.stringify(platform.architecture);
  const bitness = JSON.stringify(platform.bitness);
  const fullVersion = JSON.stringify(chromeFullVersion);

  return `(() => {
  try {
    Object.defineProperty(navigator, 'webdriver', { get: () => false, configurable: true });
  } catch (e) {}
  try {
    const brands = ${brands};
    const fullVersionList = ${full};
    const platformLabel = ${platformLabel};
    const data = {
      brands: brands,
      mobile: false,
      platform: platformLabel,
      getHighEntropyValues: (hints) => {
        const out = { brands: brands, mobile: false, platform: platformLabel };
        if (!Array.isArray(hints)) return Promise.resolve(out);
        if (hints.includes('platformVersion')) out.platformVersion = ${platformVersion};
        if (hints.includes('architecture')) out.architecture = ${arch};
        if (hints.includes('bitness')) out.bitness = ${bitness};
        if (hints.includes('model')) out.model = '';
        if (hints.includes('uaFullVersion')) out.uaFullVersion = ${fullVersion};
        if (hints.includes('fullVersionList')) out.fullVersionList = fullVersionList;
        if (hints.includes('wow64')) out.wow64 = false;
        return Promise.resolve(out);
      },
      toJSON: () => ({ brands: brands, mobile: false, platform: platformLabel })
    };
    Object.defineProperty(Navigator.prototype, 'userAgentData', {
      get: () => data,
      configurable: true
    });
  } catch (e) {}
  try {
    if (!window.chrome) {
      Object.defineProperty(window, 'chrome', {
        value: { runtime: {}, app: { isInstalled: false } },
        configurable: true
      });
    }
  } catch (e) {}
})();`;
}

module.exports = {
  chromeFullVersion,
  chromeMajorVersion,
  platform,
  userAgent,
  acceptLanguages,
  secChUa,
  secChUaFullVersionList,
  navigatorSpoofSource,
};

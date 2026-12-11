'use strict';

/**
 * Local credential sealing for proxy authentication.
 *
 * Credentials are sealed with the OS key store (DPAPI on Windows, Keychain on
 * macOS, libsecret on Linux) through Electron's safeStorage. They never leave
 * this machine and are never written to the database in plaintext when
 * encryption is available.
 */

const crypto = require('node:crypto');
const { safeStorage } = require('electron');

const ENCRYPTED_PREFIX = 'enc:';
const RAW_PREFIX = 'raw:';

/** Name of the secret store Electron picked, e.g. gnome_libsecret or basic_text. */
function storageBackend() {
  try {
    if (typeof safeStorage.getSelectedStorageBackend === 'function') {
      return String(safeStorage.getSelectedStorageBackend() || '');
    }
  } catch {
    /* not available on this platform */
  }
  return '';
}

function encryptionAvailable() {
  try {
    if (!safeStorage.isEncryptionAvailable()) return false;
    // On Linux, Electron can fall back to basic_text when no keyring runs.
    // That stores the key next to the data, so it is not encryption.
    if (process.platform === 'linux' && storageBackend() === 'basic_text') return false;
    return true;
  } catch {
    return false;
  }
}

function seal(plain) {
  if (!plain) return null;
  if (encryptionAvailable()) {
    return ENCRYPTED_PREFIX + safeStorage.encryptString(String(plain)).toString('base64');
  }
  // Fallback: no OS key store available. The value is still local-only, but we
  // mark it so the UI can warn that it is obfuscated rather than encrypted.
  return RAW_PREFIX + Buffer.from(String(plain), 'utf8').toString('base64');
}

function unseal(sealed) {
  if (!sealed) return '';
  try {
    if (sealed.startsWith(ENCRYPTED_PREFIX)) {
      return safeStorage.decryptString(Buffer.from(sealed.slice(ENCRYPTED_PREFIX.length), 'base64'));
    }
    if (sealed.startsWith(RAW_PREFIX)) {
      return Buffer.from(sealed.slice(RAW_PREFIX.length), 'base64').toString('utf8');
    }
  } catch {
    return '';
  }
  return '';
}

function sealCredentials(username, password) {
  if (!username && !password) return null;
  return seal(JSON.stringify({ username: username || '', password: password || '' }));
}

function readCredentials(sealed) {
  if (!sealed) return { username: '', password: '' };
  const decoded = unseal(sealed);
  if (!decoded) return { username: '', password: '' };
  try {
    const value = JSON.parse(decoded);
    return { username: value.username || '', password: value.password || '' };
  } catch {
    return { username: '', password: '' };
  }
}

function credentialsHash(username, password) {
  return crypto
    .createHash('sha256')
    .update(`${username || ''}\0${password || ''}`, 'utf8')
    .digest('hex');
}

module.exports = {
  encryptionAvailable,
  storageBackend,
  seal,
  unseal,
  sealCredentials,
  readCredentials,
  credentialsHash,
};

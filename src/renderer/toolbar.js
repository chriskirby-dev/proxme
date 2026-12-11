'use strict';

const address = document.getElementById('address');
const form = document.getElementById('address-form');
const back = document.getElementById('back');
const forward = document.getElementById('forward');
const reload = document.getElementById('reload');
const security = document.getElementById('security');
const proxyChip = document.getElementById('proxy-chip');
const ipButton = document.getElementById('ip');

let loading = false;

function updateState(state) {
  if (!state) return;
  const url = String(state.url || '');
  const isLocal = url.startsWith('file:') || url === '';

  if (document.activeElement !== address) {
    address.value = isLocal ? '' : url;
  }

  security.textContent = isLocal || url.startsWith('https:') ? '🔒' : 'ⓘ';
  security.title = isLocal || url.startsWith('https:')
    ? 'This window uses the profile proxy only'
    : 'This page is proxied but not encrypted in transit';

  back.disabled = !state.canGoBack;
  forward.disabled = !state.canGoForward;
  loading = Boolean(state.loading);
  reload.textContent = loading ? '×' : '⟳';
  reload.title = loading ? 'Stop loading' : 'Reload (F5)';
  document.title = state.title || 'New tab';
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  const value = address.value.trim();
  if (!value) return;
  window.browser.navigate(value);
  address.blur();
});

address.addEventListener('focus', () => address.select());

back.addEventListener('click', () => window.browser.back());
forward.addEventListener('click', () => window.browser.forward());
reload.addEventListener('click', () => {
  if (loading) window.browser.stop();
  else window.browser.reload();
});
ipButton.addEventListener('click', () => window.browser.checkIp());

window.browser.onState(updateState);
window.browser.onFocusUrl(() => {
  address.focus();
  address.select();
});
window.browser.hello();

try {
  const params = new URLSearchParams(window.location.search);
  const label = params.get('proxy');
  if (label) proxyChip.textContent = label;
} catch {
  /* ignore */
}

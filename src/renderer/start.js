'use strict';

const params = new URLSearchParams(window.location.search);

function setText(id, value, fallback) {
  const node = document.getElementById(id);
  if (!node) return;
  node.textContent = value && value.trim() ? value : fallback;
}

setText('profile-name', params.get('name'), 'Profile');
setText('proxy-label', params.get('proxy'), '—');
setText('location', params.get('location'), 'Unknown');
setText('exit-ip', params.get('exitIp'), 'Unknown until a page loads');
setText('proxy-status', params.get('status'), '—');

const badge = document.getElementById('session-badge');
if (badge) {
  badge.textContent =
    params.get('wipe') === 'yes'
      ? 'session wiped when closed'
      : 'persistent session';
}

'use strict';

/**
 * ProxMe UI. Renders local data only; all privileged work goes through the
 * preload bridge. Text from proxy records is always set with textContent.
 */

const api = window.proxme;

const state = {
  tab: 'proxies',
  info: null,
  proxies: [],
  profiles: [],
  imports: [],
  system: null,
  filter: 'all',
  testScope: 'untested',
  search: '',
  page: 1,
  pageSize: 50,
  testing: new Set(),
  checkingBans: false,
  busyProfiles: new Set(),
  toastTimer: null,
};

const els = {};

function byId(id) {
  return document.getElementById(id);
}

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = String(value);
      else if (key === 'dataset') Object.assign(node.dataset, value);
      else if (key.startsWith('on') && typeof value === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else {
        node.setAttribute(key, value === true ? '' : String(value));
      }
    }
  }
  const list = Array.isArray(children) ? children : children === undefined ? [] : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function cleanError(error) {
  const raw = String((error && error.message) || error || 'Something went wrong');
  return raw
    .replace(/^Error invoking remote method '[^']+':\s*/i, '')
    .replace(/^Error:\s*/i, '')
    .slice(0, 400);
}

function toast(message, isError) {
  if (!els.toast) return;
  els.toast.textContent = message;
  els.toast.hidden = false;
  els.toast.classList.toggle('error', Boolean(isError));
  if (state.toastTimer) clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => {
    els.toast.hidden = true;
  }, isError ? 5200 : 3200);
}

function relativeTime(iso) {
  if (!iso) return '—';
  const then = Date.parse(iso);
  if (!Number.isFinite(then)) return '—';
  const seconds = Math.max(0, Math.round((Date.now() - then) / 1000));
  if (seconds < 5) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(then).toLocaleDateString();
}

function statusClass(proxy) {
  if (state.testing.has(proxy.id)) return 'status-testing';
  if (proxy.status === 'working') return 'status-working';
  if (proxy.status === 'failed') return 'status-failed';
  return 'status-untested';
}

function statusLabel(proxy) {
  if (state.testing.has(proxy.id)) return 'testing';
  return proxy.status || 'untested';
}

function protocolLabel(protocol) {
  return String(protocol || '').toUpperCase();
}

const TEST_FRESHNESS_MS = 2 * 60 * 60 * 1000;

/** A proxy tested within the last two hours is left alone by bulk runs. */
function recentlyTested(proxy) {
  if (!proxy.testedAt) return false;
  const tested = Date.parse(proxy.testedAt);
  return Number.isFinite(tested) && Date.now() - tested < TEST_FRESHNESS_MS;
}

function networkLabel(proxy) {
  if (proxy.networkType === 'datacenter') return 'Datacenter';
  if (proxy.networkType === 'mobile') return 'Mobile';
  if (proxy.networkType === 'residential') return 'Residential';
  return '—';
}

function banText(proxy) {
  if (proxy.banScore === null || proxy.banScore === undefined) {
    return proxy.banStatus === 'listed' ? 'listed' : 'clean';
  }
  const band = proxy.banBand ? ` · ${proxy.banBand}` : '';
  return `${proxy.banScore}/100${band}`;
}

/** Tooltip: when the check ran, plus the blacklists and flags it found. */
function banTooltip(proxy) {
  const parts = [];
  if (proxy.banCheckedAt) parts.push(`Checked ${relativeTime(proxy.banCheckedAt)}`);
  parts.push(...(proxy.banLists || []));
  return parts.join(' · ');
}

/* ------------------------------------------------------------------ */
/* Tabs                                                               */
/* ------------------------------------------------------------------ */

function setTab(tab) {
  state.tab = tab;
  for (const button of document.querySelectorAll('.tab-button')) {
    button.classList.toggle('active', button.dataset.tab === tab);
  }
  for (const panel of document.querySelectorAll('.tab-panel')) {
    panel.classList.toggle('active', panel.id === `tab-${tab}`);
  }
  if (tab === 'profiles') {
    refreshProfiles().catch((error) => toast(cleanError(error), true));
  }
  if (tab !== 'proxies') showStickyBar(false);
  if (tab === 'system') {
    refreshSystem().catch((error) => toast(cleanError(error), true));
  }
}

/* ------------------------------------------------------------------ */
/* Proxies                                                            */
/* ------------------------------------------------------------------ */

function filteredProxies() {
  const search = state.search.trim().toLowerCase();
  const archivedView = state.filter === 'archived';
  return state.proxies.filter((proxy) => {
    if (archivedView) {
      if (!proxy.archived) return false;
    } else {
      if (proxy.archived) return false;
      if (state.filter !== 'all' && proxy.status !== state.filter) return false;
    }
    if (!search) return true;
    const haystack = [
      proxy.label,
      proxy.protocol,
      proxy.host,
      proxy.port,
      proxy.location,
      proxy.country,
      proxy.region,
      proxy.city,
      proxy.isp,
      proxy.exitIp,
      ...(proxy.banLists || []),
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    return haystack.includes(search);
  });
}

/** The proxies the buttons act on: the archive view or the main list. */
function visibleProxies() {
  return state.proxies.filter((proxy) =>
    state.filter === 'archived' ? proxy.archived : !proxy.archived
  );
}

function pageCount(total) {
  return Math.max(1, Math.ceil(total / state.pageSize));
}

function pagedProxies(list) {
  const pages = pageCount(list.length);
  if (state.page > pages) state.page = pages;
  if (state.page < 1) state.page = 1;
  const start = (state.page - 1) * state.pageSize;
  return list.slice(start, start + state.pageSize);
}

function renderPager(list) {
  const pages = pageCount(list.length);
  els.pager.hidden = list.length === 0;
  const start = list.length === 0 ? 0 : (state.page - 1) * state.pageSize + 1;
  const end = Math.min(state.page * state.pageSize, list.length);
  els.pageInfo.textContent = `${start}–${end} of ${list.length}`;
  els.pageLabel.textContent = `Page ${state.page} of ${pages}`;
  els.pagePrev.disabled = state.page <= 1;
  els.pageNext.disabled = state.page >= pages;
  els.pageSize.value = String(state.pageSize);
}

function renderStats() {
  const proxies = state.proxies.filter((proxy) => !proxy.archived);
  const archived = state.proxies.length - proxies.length;
  const working = proxies.filter((proxy) => proxy.status === 'working');
  const failed = proxies.filter((proxy) => proxy.status === 'failed').length;
  const untested = proxies.filter((proxy) => proxy.status === 'untested').length;
  const countries = new Set(
    working.map((proxy) => proxy.countryCode || proxy.country).filter(Boolean)
  );
  const totals = {
    total: proxies.length,
    working: working.length,
    failed,
    untested,
    locations: countries.size,
  };

  els.statTotal.textContent = String(totals.total);
  els.statWorking.textContent = String(totals.working);
  els.statFailed.textContent = String(totals.failed);
  els.statUntested.textContent = String(totals.untested);
  els.statCountries.textContent = String(totals.locations);

  els.stickyTotal.textContent = String(totals.total);
  els.stickyWorking.textContent = String(totals.working);
  els.stickyFailed.textContent = String(totals.failed);
  els.stickyUntested.textContent = String(totals.untested);
  els.stickyCountries.textContent = String(totals.locations);

  const option = els.filterStatus.querySelector('option[value="archived"]');
  if (option) option.textContent = `Archived (${archived})`;
}

function actionButton(label, className, handler) {
  return el('button', { class: className, text: label, type: 'button', onclick: handler });
}

function renderProxies() {
  const tbody = els.proxiesBody;
  tbody.textContent = '';

  const list = filteredProxies();
  const rows = pagedProxies(list);
  const hasAny = state.proxies.length > 0;
  els.proxiesEmpty.hidden = rows.length > 0;
  if (rows.length === 0) {
    let message = 'No proxies yet. Open the Import tab to paste a list.';
    if (state.filter === 'archived') message = 'No archived proxies.';
    else if (hasAny) message = 'No proxies match the current filter or search.';
    els.proxiesEmpty.textContent = '';
    els.proxiesEmpty.append(el('p', { text: message }));
  }

  for (const proxy of rows) {
    const address = el('span', { class: 'mono', text: `${proxy.host}:${proxy.port}` });
    const proxyCell = el('div', {}, [
      el('span', { class: 'proto-chip', text: protocolLabel(proxy.protocol) }),
      address,
      proxy.hasAuth ? el('span', { class: 'lock-icon', title: 'Requires authentication', text: '🔒' }) : null,
    ]);

    const locationText = proxy.city && proxy.country
      ? `${proxy.city}, ${proxy.country}`
      : proxy.country || proxy.region || proxy.location || '—';
    // Name the service that answered, so a surprising location can only come
    // from that one lookup source and never from two answers disagreeing.
    const locationTitle = [
      proxy.region || '',
      proxy.geoSource ? `location from ${proxy.geoSource}` : '',
    ]
      .filter(Boolean)
      .join(' · ');

    const row = el('tr', {}, [
      el('td', {}, [
        el('span', { class: `status ${statusClass(proxy)}`, text: statusLabel(proxy) }),
      ]),
      el('td', {}, [proxyCell]),
      el('td', { class: 'mono', text: proxy.exitIp || '—' }),
      el(
        'td',
        { title: locationTitle },
        [el('span', { text: locationText }), proxy.countryCode
          ? el('span', { class: 'faint', text: ` · ${proxy.countryCode}` })
          : null]
      ),
      el('td', { class: 'dim nowrap', text: networkLabel(proxy) }),
      el('td', { class: 'nowrap', title: banTooltip(proxy) }, [
        proxy.banStatus
          ? el('span', {
              class: proxy.banStatus === 'listed' ? 'ban-listed' : 'ban-clean',
              text: banText(proxy),
            })
          : el('span', { class: 'faint', text: '—' }),
      ]),
      el('td', { class: 'dim', text: proxy.isp || '—' }),
      el('td', {
        class: 'mono nowrap',
        text: proxy.latencyMs === null || proxy.latencyMs === undefined ? '—' : `${proxy.latencyMs} ms`,
      }),
      el('td', {
        class: 'dim nowrap',
        title: proxy.testedAt || '',
        text: relativeTime(proxy.testedAt),
      }),
      el('td', {}, [
        el('div', { class: 'row-actions' }, [
          actionButton(
            state.testing.has(proxy.id) ? 'Testing…' : 'Test',
            'small',
            () => testOne(proxy)
          ),
          actionButton('Copy', 'small ghost', () => copyProxy(proxy)),
          proxy.archived
            ? actionButton('Restore', 'small ghost', () => unarchiveProxy(proxy))
            : null,
          actionButton('Delete', 'small ghost danger', () => deleteProxy(proxy)),
        ]),
      ]),
    ]);

    if (proxy.lastError) row.title = proxy.lastError;
    tbody.append(row);
  }

  renderPager(list);
  renderStats();
}

function renderProxyOptions() {
  const select = els.profileProxy;
  const previous = select.value;
  select.textContent = '';

  const available = state.proxies.filter((proxy) => !proxy.archived);
  if (!available.length) {
    select.append(el('option', { value: '', text: 'Add a proxy first' }));
    return;
  }

  const sorted = [...available].sort((a, b) => {
    const rank = (proxy) => (proxy.status === 'working' ? 0 : proxy.status === 'untested' ? 1 : 2);
    return rank(a) - rank(b) || a.label.localeCompare(b.label);
  });

  const seen = new Set();
  for (const proxy of sorted) {
    seen.add(proxy.id);
    const suffix = proxy.status === 'working' && proxy.location ? ` — ${proxy.location}` : '';
    const stateText = proxy.status === 'working' ? '' : ` (${proxy.status})`;
    select.append(
      el('option', {
        value: proxy.id,
        text: `${proxy.label}${stateSuffix(proxy)}${suffix}`,
      })
    );
  }

  if (previous && seen.has(previous)) select.value = previous;
}

function stateSuffix(proxy) {
  return proxy.status === 'working' ? '' : ` (${proxy.status})`;
}

async function testOne(proxy) {
  if (state.testing.has(proxy.id)) return;
  state.testing.add(proxy.id);
  renderProxies();
  try {
    await api.testProxies([proxy.id], true);
  } catch (error) {
    toast(cleanError(error), true);
  } finally {
    state.testing.delete(proxy.id);
    renderProxies();
  }
}

async function copyProxy(proxy) {
  const text = `${proxy.protocol}://${proxy.host}:${proxy.port}`;
  try {
    await navigator.clipboard.writeText(text);
    toast('Proxy address copied');
  } catch {
    toast('Could not copy to the clipboard', true);
  }
}

async function deleteProxy(proxy) {
  if (!window.confirm(`Delete ${proxy.label}?`)) return;
  try {
    const result = await api.deleteProxies([proxy.id]);
    state.proxies = result.proxies;
    renderProxies();
    renderProxyOptions();
  } catch (error) {
    toast(cleanError(error), true);
  }
}

async function archiveFailed() {
  const failed = state.proxies.filter(
    (proxy) => proxy.status === 'failed' && !proxy.archived
  ).length;
  if (!failed) {
    toast('No failed proxies to archive');
    return;
  }
  try {
    const result = await api.archiveFailedProxies();
    state.proxies = result.proxies;
    state.page = 1;
    renderProxies();
    renderProxyOptions();
    toast(
      `Archived ${result.archived} failed ${result.archived === 1 ? 'proxy' : 'proxies'}`
    );
  } catch (error) {
    toast(cleanError(error), true);
  }
}

async function unarchiveProxy(proxy) {
  try {
    const result = await api.unarchiveProxy(proxy.id);
    state.proxies = result.proxies;
    renderProxies();
    renderProxyOptions();
    toast('Proxy restored from the archive');
  } catch (error) {
    toast(cleanError(error), true);
  }
}

async function importProxies() {
  const text = els.importText.value;
  if (!text.trim()) {
    toast('Paste at least one proxy line', true);
    return;
  }
  els.importButton.disabled = true;
  els.importButton.textContent = 'Adding…';
  try {
    const result = await api.importProxies({
      text,
      protocol: els.importProtocol.value,
    });
    state.proxies = result.proxies;
    state.page = 1;
    renderProxies();
    renderProxyOptions();

    const parts = [];
    if (result.added) parts.push(`${result.added} added`);
    if (result.duplicates) parts.push(`${result.duplicates} already known`);
    if (result.invalid.length) parts.push(`${result.invalid.length} invalid`);
    if (result.archivedSkipped) {
      parts.push(`${result.archivedSkipped} archived, not retested`);
    }
    toast(parts.join(' · ') || 'Nothing was added');

    if (result.invalid.length) {
      const first = result.invalid.slice(0, 4).map((item) => `line ${item.line}: ${item.error}`);
      console.warn('[ProxMe] Rejected proxy lines:', result.invalid);
      if (!result.added) toast(`${first.join('; ')}`, true);
    }

    if (els.importTest.checked && result.untestedIds.length) {
      await api.testProxies(result.untestedIds);
    }

    els.importText.value = '';
  } catch (error) {
    toast(cleanError(error), true);
  } finally {
    els.importButton.disabled = false;
    els.importButton.textContent = 'Add & test';
  }
}

/* ------------------------------------------------------------------ */
/* Recurring imports                                                   */
/* ------------------------------------------------------------------ */

function intervalText(minutes) {
  const value = Number(minutes) || 60;
  if (value % 1440 === 0) return value === 1440 ? 'every day' : `every ${value / 1440} days`;
  if (value % 60 === 0) return value === 60 ? 'every hour' : `every ${value / 60} hours`;
  return `every ${value} minutes`;
}

function applyImportState(payload) {
  if (Array.isArray(payload.sources)) state.imports = payload.sources;
  if (Array.isArray(payload.proxies)) {
    state.proxies = payload.proxies;
    renderProxies();
    renderProxyOptions();
  }
  renderImports();
}

function renderImports() {
  if (!els.importList) return;
  els.importList.textContent = '';
  if (!state.imports.length) {
    els.importList.append(el('li', { class: 'import-empty faint' }, 'No recurring imports yet.'));
    return;
  }

  for (const source of state.imports) {
    const meta = [intervalText(source.intervalMinutes)];
    if (source.lastRunAt) {
      meta.push(`last fetched ${relativeTime(source.lastRunAt)}`);
      if (source.lastStatus === 'ok') {
        meta.push(`${source.lastAdded ?? 0} added`);
        if (source.lastDuplicates) meta.push(`${source.lastDuplicates} already known`);
        if (source.lastInvalid) meta.push(`${source.lastInvalid} invalid`);
      } else {
        meta.push('fetch failed');
      }
    } else {
      meta.push('not fetched yet');
    }
    if (!source.enabled) meta.push('paused');

    const detail = el('div', { class: 'import-meta faint' }, meta.join(' · '));
    if (source.lastStatus === 'error' && source.lastError) {
      detail.append(el('div', { class: 'import-error' }, source.lastError));
    }

    const main = el('div', { class: 'import-main' }, [
      el('div', { class: 'import-url mono' }, source.url),
      detail,
    ]);
    const actions = el('div', { class: 'import-actions' }, [
      el('button', { class: 'ghost tiny', onclick: () => runImportNow(source) }, 'Fetch now'),
      el(
        'button',
        { class: 'ghost tiny', onclick: () => toggleImport(source) },
        source.enabled ? 'Pause' : 'Resume'
      ),
      el('button', { class: 'ghost tiny danger', onclick: () => removeImport(source) }, 'Remove'),
    ]);

    els.importList.append(
      el('li', { class: source.enabled ? '' : 'is-paused' }, [main, actions])
    );
  }
}

function importResultText(result, created) {
  if (!result || !result.ok) return null;
  const parts = [created ? 'Recurring import added' : 'Recurring import updated'];
  parts.push(`${result.added} added`);
  if (result.duplicates) parts.push(`${result.duplicates} already known`);
  if (result.invalid) parts.push(`${result.invalid} invalid lines`);
  return parts.join(' · ');
}

async function addImportSource() {
  const url = els.importUrl.value.trim();
  if (!url) {
    toast('Paste the list URL first', true);
    els.importUrl.focus();
    return;
  }
  els.importUrlAdd.disabled = true;
  els.importUrlAdd.textContent = 'Fetching…';
  try {
    const response = await api.addImport({
      url,
      protocol: els.importUrlProtocol.value,
      intervalMinutes: Number(els.importUrlInterval.value),
      testAfterImport: els.importUrlTest.checked,
    });
    applyImportState(response);
    const message = importResultText(response.result, response.created);
    if (message) toast(message);
    else toast(`Added, but the first fetch failed: ${response.result?.error || 'unknown error'}`, true);
    if (response.created) els.importUrl.value = '';
  } catch (error) {
    toast(cleanError(error), true);
  } finally {
    els.importUrlAdd.disabled = false;
    els.importUrlAdd.textContent = 'Add recurring import';
  }
}

async function runImportNow(source) {
  toast(`Fetching ${source.url}…`);
  try {
    const response = await api.runImport(source.id);
    applyImportState(response);
    const result = response.result || {};
    if (result.ok) {
      const parts = [`${result.added} added`];
      if (result.duplicates) parts.push(`${result.duplicates} already known`);
      if (result.invalid) parts.push(`${result.invalid} invalid lines`);
      toast(parts.join(' · '));
    } else {
      toast(`Fetch failed: ${result.error || 'unknown error'}`, true);
    }
  } catch (error) {
    toast(cleanError(error), true);
  }
}

async function toggleImport(source) {
  try {
    const response = await api.updateImport({ id: source.id, enabled: !source.enabled });
    applyImportState(response);
    toast(source.enabled ? 'Recurring import paused' : 'Recurring import resumed');
  } catch (error) {
    toast(cleanError(error), true);
  }
}

async function removeImport(source) {
  if (!window.confirm(`Remove the recurring import from ${source.url}?`)) return;
  try {
    const response = await api.deleteImport(source.id);
    applyImportState(response);
    toast('Recurring import removed');
  } catch (error) {
    toast(cleanError(error), true);
  }
}

/**
 * Run the test action picked in the scope selector.
 *
 * The scopes keep the rules of the buttons they replaced: untested rows are
 * always tested; failed rows are skipped when they were tested in the last two
 * hours; working rows are always re-tested so their stored location is
 * replaced with a fresh lookup; archived rows are all re-tested, and each one
 * returns to the list only if it tests working.
 */
async function runTestScope() {
  const scope = state.testScope;
  // Working and archived act on the whole database; untested and failed act on
  // what the list is showing, as their buttons did.
  const pool = scope === 'working' || scope === 'archived' ? state.proxies : visibleProxies();
  const candidates = pool.filter((proxy) => {
    if (state.testing.has(proxy.id)) return false;
    if (scope === 'archived') return Boolean(proxy.archived);
    if (scope === 'working') return proxy.status === 'working' && !proxy.archived;
    return proxy.status === scope;
  });
  const target = scope === 'failed'
    ? candidates.filter((proxy) => !recentlyTested(proxy))
    : candidates;
  const fresh = candidates.length - target.length;
  if (!target.length) {
    toast(
      fresh
        ? `${fresh} tested in the last 2h, nothing to retry`
        : scope === 'untested'
          ? 'No untested proxies'
          : `No ${scope} proxies to test`
    );
    return;
  }
  try {
    const result = await api.testProxies(target.map((proxy) => proxy.id));
    const started = Math.min(target.length, Number(result && result.started) || target.length);
    const parts = [`Testing ${started} ${scope} ${started === 1 ? 'proxy' : 'proxies'}…`];
    if (started < target.length) parts.push(`${target.length - started} queued behind a run limit`);
    if (fresh) parts.push(`${fresh} tested in the last 2h, skipped`);
    toast(parts.join(' · '));
  } catch (error) {
    toast(cleanError(error), true);
  }
}

async function deleteFailed() {
  const failed = state.proxies.filter((proxy) => proxy.status === 'failed').length;
  if (!failed) {
    toast('No failed proxies');
    return;
  }
  if (!window.confirm(`Delete ${failed} failed ${failed === 1 ? 'proxy' : 'proxies'}?`)) return;
  try {
    const result = await api.deleteFailedProxies();
    state.proxies = result.proxies;
    renderProxies();
    renderProxyOptions();
    toast(`Deleted ${result.deleted} ${result.deleted === 1 ? 'proxy' : 'proxies'}`);
  } catch (error) {
    toast(cleanError(error), true);
  }
}

async function deleteUntested() {
  const untested = state.proxies.filter((proxy) => proxy.status === 'untested').length;
  if (!untested) {
    toast('No untested proxies');
    return;
  }
  if (!window.confirm(`Delete ${untested} untested ${untested === 1 ? 'proxy' : 'proxies'}?`)) {
    return;
  }
  try {
    const result = await api.deleteUntestedProxies();
    state.proxies = result.proxies;
    renderProxies();
    renderProxyOptions();
    toast(`Deleted ${result.deleted} ${result.deleted === 1 ? 'proxy' : 'proxies'}`);
  } catch (error) {
    toast(cleanError(error), true);
  }
}

/* ------------------------------------------------------------------ */
/* Ban list                                                            */
/* ------------------------------------------------------------------ */

async function checkBans() {
  if (state.checkingBans) return;
  const candidates = visibleProxies().filter(
    (proxy) => proxy.status === 'working' && proxy.exitIp
  );
  if (!candidates.length) {
    toast('Test the proxies first: there is no exit IP to check');
    return;
  }

  state.checkingBans = true;
  setBanButtonsDisabled(true);
  try {
    const result = await api.checkBans(candidates.map((proxy) => proxy.id));
    const parts = [
      `Checked ${result.checked}`,
      `${result.listed} listed`,
      `${result.checked - result.listed} clean`,
    ];
    if (result.skipped) parts.push(`${result.skipped} skipped`);
    if (result.failed) parts.push(`${result.failed} failed`);
    toast(parts.join(' · '), Boolean(result.failed));
  } catch (error) {
    toast(cleanError(error), true);
  } finally {
    state.checkingBans = false;
    setBanButtonsDisabled(false);
    renderProxies();
  }
}

function setBanButtonsDisabled(disabled) {
  for (const button of [els.checkBans, els.stickyCheckBans]) {
    if (button) button.disabled = disabled;
  }
}

async function openBanKey() {
  const dialog = els.banKeyDialog;
  if (!dialog) return;
  els.banKeyInput.value = '';
  let status = { configured: false };
  try {
    status = await api.banKeyStatus();
  } catch {
    /* the dialog still works without the status */
  }
  els.banKeyStatus.textContent = status.configured
    ? 'A key is already saved. Paste a new one to replace it.'
    : 'No key saved yet.';
  if (!dialog.open) {
    if (typeof dialog.showModal === 'function') dialog.showModal();
    else dialog.setAttribute('open', '');
  }
  els.banKeyInput.focus();
}

function closeBanKey() {
  const dialog = els.banKeyDialog;
  if (!dialog) return;
  if (typeof dialog.close === 'function') dialog.close();
  else dialog.removeAttribute('open');
}

async function saveBanKey() {
  const key = els.banKeyInput.value.trim();
  try {
    const status = await api.setBanKey(key);
    els.banKeyInput.value = '';
    closeBanKey();
    toast(status.configured ? 'APIVoid key saved' : 'APIVoid key removed');
  } catch (error) {
    toast(cleanError(error), true);
  }
}

async function removeBanKey() {
  try {
    await api.setBanKey('');
    els.banKeyInput.value = '';
    closeBanKey();
    toast('APIVoid key removed');
  } catch (error) {
    toast(cleanError(error), true);
  }
}

/* ------------------------------------------------------------------ */
/* Profiles                                                            */
/* ------------------------------------------------------------------ */

function renderProfiles() {
  const tbody = els.profilesBody;
  tbody.textContent = '';
  const profiles = state.profiles;
  els.profilesEmpty.hidden = profiles.length > 0;

  for (const profile of profiles) {
    const busy = state.busyProfiles.has(profile.id);
    const sessionCell = el('div', {}, [
      el('span', { class: 'persist-chip', title: profile.partition, text: 'persistent' }),
      profile.wipeOnClose
        ? el('span', { class: 'faint', text: ' · wipe on close' })
        : null,
    ]);

    tbody.append(
      el('tr', {}, [
        el('td', {}, [
          el('strong', { text: profile.name }),
          profile.notes ? el('div', { class: 'faint', text: profile.notes }) : null,
        ]),
        el('td', {}, [
          profile.proxy
            ? el('span', { class: 'mono', text: `${profile.proxy.host}:${profile.proxy.port}` })
            : el('span', { class: 'faint', text: 'missing proxy' }),
        ]),
        el('td', {
          class: 'dim',
          text: profile.location || (profile.proxy && profile.proxy.city) || '—',
        }),
        el('td', {}, [sessionCell]),
        el('td', { class: 'dim nowrap', text: relativeTime(profile.lastOpenedAt) }),
        el('td', { class: 'mono', text: String(profile.openCount) }),
        el('td', {}, [
          el('div', { class: 'row-actions' }, [
            actionButton(
              profile.open ? 'Focus' : busy ? 'Opening…' : 'Open',
              'small primary',
              () => openProfile(profile)
            ),
            actionButton('Wipe', 'small ghost', () => wipeProfile(profile)),
            actionButton('Delete', 'small ghost danger', () => deleteProfile(profile)),
          ]),
        ]),
      ])
    );
  }
}

async function refreshProfiles() {
  state.profiles = await api.listProfiles();
  renderProfiles();
}

async function openProfile(profile) {
  if (state.busyProfiles.has(profile.id)) return;
  state.busyProfiles.add(profile.id);
  renderProfiles();
  try {
    await api.openProfile(profile.id);
    await refreshProfiles();
  } catch (error) {
    toast(cleanError(error), true);
    await refreshProfiles().catch(() => {});
  } finally {
    state.busyProfiles.delete(profile.id);
    renderProfiles();
  }
}

async function wipeProfile(profile) {
  if (!window.confirm(`Wipe all saved session data for “${profile.name}”?`)) return;
  try {
    await api.wipeProfile(profile.id);
    toast('Profile session data wiped');
    await refreshProfiles();
  } catch (error) {
    toast(cleanError(error), true);
  }
}

async function deleteProfile(profile) {
  if (!window.confirm(`Delete the profile “${profile.name}” and its session data?`)) return;
  try {
    await api.deleteProfile(profile.id);
    toast('Profile deleted');
    await refreshProfiles();
  } catch (error) {
    toast(cleanError(error), true);
  }
}

async function createProfile() {
  const name = els.profileName.value.trim();
  if (!name) {
    toast('Give the profile a name', true);
    return;
  }
  els.profileCreate.disabled = true;
  try {
    const result = await api.createProfile({
      name,
      proxyId: els.profileProxy.value,
      wipeOnClose: els.profileWipe.checked,
    });
    state.profiles = result.profiles;
    renderProfiles();
    els.profileName.value = '';
    els.profileWipe.checked = false;
    await api.openProfile(result.profile.id);
    await refreshProfiles();
  } catch (error) {
    toast(cleanError(error), true);
  } finally {
    els.profileCreate.disabled = false;
  }
}

/* ------------------------------------------------------------------ */
/* System                                                              */
/* ------------------------------------------------------------------ */

function renderSystemOptions() {
  const select = els.systemProxy;
  const previous = select.value;
  select.textContent = '';

  const active = state.proxies.filter((proxy) => !proxy.archived);
  const working = active.filter((proxy) => proxy.status === 'working');
  const candidates = working.length ? working : active;

  if (!candidates.length) {
    select.append(el('option', { value: '', text: 'Add a proxy first' }));
    els.systemApply.disabled = true;
    return;
  }

  for (const proxy of candidates) {
    select.append(
      el('option', { value: proxy.id, text: `${proxy.label}${proxy.location ? ` — ${proxy.location}` : ''}` })
    );
  }
  if (previous && candidates.some((proxy) => proxy.id === previous)) select.value = previous;
  els.systemApply.disabled = !state.system || !state.system.supported;
}

function renderSystem() {
  const system = state.system;
  if (!system) return;

  els.systemSupportHint.textContent = system.supported
    ? 'Changes apply to this computer through the local relay and are restored automatically when ProxMe quits.'
    : system.supportedMessage || 'System proxy control is not supported on this platform.';

  const status = system.os || {};
  const container = els.systemStatus;
  container.textContent = '';

  const lines = [
    ['Platform', platformName(status.platform)],
    ['Supported', system.supported ? 'yes' : 'no'],
    ['OS proxy', status.enabled ? 'enabled' : 'disabled'],
    ['OS server', status.server || '—'],
    ['Detail', status.detail || '—'],
    ['ProxMe relay', system.active ? `${system.server} · proxy #${String(system.proxyId).slice(0, 8)}` : 'not active'],
  ];
  if (status.requiresAdmin) lines.push(['Admin', 'required to change macOS proxy settings']);

  for (const [label, value] of lines) {
    container.append(
      el('div', { class: 'line' }, [
        el('span', { text: label }),
        el('span', { class: label === 'Detail' ? 'dim' : '', text: String(value) }),
      ])
    );
  }

  renderRelays(system.relays || []);
  renderSystemOptions();

  if (system.active) {
    els.systemApply.disabled = true;
    els.systemClear.disabled = false;
  } else {
    els.systemClear.disabled = !system.supported;
  }
}

function renderRelays(relays) {
  els.relayList.textContent = '';
  if (!relays.length) {
    els.relayList.append(el('li', { class: 'faint', text: 'No active relays.' }));
    return;
  }
  for (const relay of relays) {
    els.relayList.append(
      el('li', {}, [
        el('span', { text: relay.key }),
        el('span', { class: 'refs', text: `127.0.0.1:${relay.port} · ${relay.refs} ref${relay.refs === 1 ? '' : 's'}` }),
      ])
    );
  }
}

function platformName(platform) {
  if (platform === 'win32') return 'Windows (WinINet)';
  if (platform === 'darwin') return 'macOS (networksetup)';
  if (platform === 'linux') return 'Linux (desktop proxy)';
  return String(platform || 'unknown');
}

async function refreshSystem() {
  state.system = await api.systemStatus();
  renderSystem();
}

async function applySystemProxy() {
  const proxyId = els.systemProxy.value;
  if (!proxyId) {
    toast('Choose a proxy first', true);
    return;
  }
  els.systemApply.disabled = true;
  try {
    state.system = await api.systemApply(proxyId);
    renderSystem();
    toast('System proxy applied');
  } catch (error) {
    toast(cleanError(error), true);
    await refreshSystem().catch(() => {});
  }
}

async function clearSystemProxy() {
  els.systemClear.disabled = true;
  try {
    state.system = await api.systemClear();
    renderSystem();
    toast('System proxy restored');
  } catch (error) {
    toast(cleanError(error), true);
    await refreshSystem().catch(() => {});
  }
}

/* ------------------------------------------------------------------ */
/* Info / About                                                        */
/* ------------------------------------------------------------------ */

function renderInfo() {
  const info = state.info;
  if (!info) return;
  els.infoVersion.textContent = info.version;
  els.infoElectron.textContent = info.electron;
  els.infoChrome.textContent = info.chrome;
  els.infoPlatform.textContent = `${info.platform} ${info.arch}`;
  const backend = info.credentialBackend ? ` (${info.credentialBackend})` : '';
  els.infoEncryption.textContent = info.encryptionAvailable
    ? `sealed with the OS key store${backend}`
    : 'OS key store unavailable — credentials stored obfuscated';
  els.infoDatabase.textContent = info.databaseFile;
  els.infoUa.textContent = info.userAgent;

  els.encryptionBadge.textContent = info.encryptionAvailable
    ? 'credentials sealed'
    : 'credentials unsealed';
  els.encryptionBadge.classList.remove('badge-neutral', 'badge-good', 'badge-warn');
  els.encryptionBadge.classList.add(info.encryptionAvailable ? 'badge-good' : 'badge-warn');
}

/* ------------------------------------------------------------------ */
/* Events                                                              */
/* ------------------------------------------------------------------ */

function subscribeEvents() {
  api.onProxyUpdate((proxy) => {
    if (!proxy) return;
    const index = state.proxies.findIndex((candidate) => candidate.id === proxy.id);
    if (index === -1) state.proxies.unshift(proxy);
    else state.proxies[index] = proxy;
    state.testing.delete(proxy.id);
    renderProxies();
    renderProxyOptions();
    renderSystemOptions();
  });

  api.onTesting(({ ids }) => {
    for (const id of ids || []) state.testing.add(id);
    renderProxies();
  });

  api.onImportsUpdate((payload) => {
    if (payload) applyImportState(payload);
  });

  api.onTestComplete(() => {
    renderProxies();
  });

  api.onProfileProxyFailed(({ name }) => {
    toast(`Proxy stopped working; closed the “${name}” window`, true);
    refreshProfiles().catch(() => {});
  });
}

/* ------------------------------------------------------------------ */
/* Sticky bar                                                          */
/* ------------------------------------------------------------------ */

function showStickyBar(visible) {
  els.stickyBar.hidden = !visible || state.tab !== 'proxies';
}

/**
 * Show the sticky bar only once the real controls have scrolled away, so the
 * buttons and totals are never duplicated on screen at the same time.
 */
function watchStickyBar() {
  const scroller = document.querySelector('main');
  const tools = els.proxiesTools;
  if (!scroller || !tools || !window.IntersectionObserver) return;

  const observer = new IntersectionObserver(
    (entries) => {
      const entry = entries[entries.length - 1];
      showStickyBar(!entry.isIntersecting);
    },
    { root: scroller, rootMargin: '-6px 0px 0px 0px' }
  );
  observer.observe(tools);
}

/* ------------------------------------------------------------------ */
/* Boot                                                                */
/* ------------------------------------------------------------------ */

async function boot() {
  els.toast = byId('toast');
  for (const id of [
    'import-text',
    'import-protocol',
    'import-test',
    'import-button',
    'import-url',
    'import-url-protocol',
    'import-url-interval',
    'import-url-test',
    'import-url-add',
    'import-list',
    'stat-total',
    'stat-working',
    'stat-failed',
    'stat-untested',
    'stat-countries',
    'filter-status',
    'search',
    'test-scope',
    'test-run',
    'check-bans',
    'archive-failed',
    'delete-failed',
    'delete-untested',
    'proxies-tools',
    'sticky-bar',
    'sticky-total',
    'sticky-working',
    'sticky-failed',
    'sticky-untested',
    'sticky-countries',
    'sticky-test-scope',
    'sticky-test-run',
    'sticky-check-bans',
    'sticky-archive-failed',
    'sticky-delete-failed',
    'sticky-delete-untested',
    'ban-key-open',
    'ban-key-dialog',
    'ban-key-input',
    'ban-key-status',
    'ban-key-save',
    'ban-key-remove',
    'ban-key-close',
    'pager',
    'page-size',
    'page-info',
    'page-prev',
    'page-next',
    'page-label',
    'proxies-body',
    'proxies-empty',
    'profile-name',
    'profile-proxy',
    'profile-wipe',
    'profile-create',
    'profiles-body',
    'profiles-empty',
    'profiles-refresh',
    'system-support-hint',
    'system-status',
    'system-proxy',
    'system-apply',
    'system-clear',
    'relay-list',
    'info-version',
    'info-electron',
    'info-chrome',
    'info-platform',
    'info-encryption',
    'info-database',
    'info-ua',
    'encryption-badge',
    'open-data-folder',
  ]) {
    els[id.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())] = byId(id);
  }

  for (const button of document.querySelectorAll('.tab-button')) {
    button.addEventListener('click', () => setTab(button.dataset.tab));
  }

  els.importButton.addEventListener('click', importProxies);
  els.importUrlAdd.addEventListener('click', addImportSource);
  els.importUrl.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') addImportSource();
  });
  // Both toolbars share one scope, so changing either selector updates both.
  const syncTestScope = (event) => {
    state.testScope = event.target.value;
    els.testScope.value = state.testScope;
    els.stickyTestScope.value = state.testScope;
  };
  els.testScope.addEventListener('change', syncTestScope);
  els.stickyTestScope.addEventListener('change', syncTestScope);
  els.testRun.addEventListener('click', runTestScope);
  els.stickyTestRun.addEventListener('click', runTestScope);
  els.checkBans.addEventListener('click', checkBans);
  els.banKeyOpen.addEventListener('click', () => openBanKey());
  els.archiveFailed.addEventListener('click', archiveFailed);
  els.deleteFailed.addEventListener('click', deleteFailed);
  els.deleteUntested.addEventListener('click', deleteUntested);
  els.stickyCheckBans.addEventListener('click', checkBans);
  els.stickyArchiveFailed.addEventListener('click', archiveFailed);
  els.stickyDeleteFailed.addEventListener('click', deleteFailed);
  els.stickyDeleteUntested.addEventListener('click', deleteUntested);
  els.banKeySave.addEventListener('click', saveBanKey);
  els.banKeyRemove.addEventListener('click', removeBanKey);
  els.banKeyClose.addEventListener('click', closeBanKey);
  els.profileCreate.addEventListener('click', createProfile);
  els.profilesRefresh.addEventListener('click', () => {
    refreshProfiles().catch((error) => toast(cleanError(error), true));
  });
  els.systemApply.addEventListener('click', applySystemProxy);
  els.systemClear.addEventListener('click', clearSystemProxy);
  els.openDataFolder.addEventListener('click', () => {
    api.openDataFolder().catch((error) => toast(cleanError(error), true));
  });

  els.filterStatus.addEventListener('change', () => {
    state.filter = els.filterStatus.value;
    state.page = 1;
    renderProxies();
  });
  els.search.addEventListener('input', () => {
    state.search = els.search.value;
    state.page = 1;
    renderProxies();
  });
  els.pageSize.addEventListener('change', () => {
    const size = Number(els.pageSize.value);
    state.pageSize = Number.isFinite(size) && size > 0 ? size : 50;
    state.page = 1;
    renderProxies();
  });
  els.pagePrev.addEventListener('click', () => {
    state.page = Math.max(1, state.page - 1);
    renderProxies();
  });
  els.pageNext.addEventListener('click', () => {
    state.page += 1;
    renderProxies();
  });

  subscribeEvents();
  watchStickyBar();

  try {
    state.info = await api.info();
    renderInfo();

    if (!state.info.systemSupported) {
      els.systemApply.disabled = true;
      els.systemClear.disabled = true;
    }

    state.proxies = await api.listProxies();
    state.profiles = await api.listProfiles();
    state.imports = await api.listImports();
    state.system = await api.systemStatus();

    renderProxies();
    renderImports();
    renderProxyOptions();
    renderProfiles();
    renderSystem();
  } catch (error) {
    toast(cleanError(error), true);
  }

  setInterval(() => {
    if (state.tab !== 'profiles') return;
    api
      .listProfiles()
      .then((profiles) => {
        state.profiles = profiles;
        renderProfiles();
      })
      .catch(() => {});
  }, 15000);
}

document.addEventListener('DOMContentLoaded', boot);

/* Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE. */
/* The admin page: four grids (Drishti Elements, vendored) over the admin API, a rules tester and the redacted live tail. */
(function () {
  'use strict';
  const API = 'api/v1';
  const $ = (id) => document.getElementById(id);
  const grids = {};
  let tab = 'connections';
  let tailAfter = 0;
  let tailRows = [];
  let paused = false;
  let picked = { connection: null, topic: null };

  const time = (ms) => (ms ? new Date(ms).toLocaleTimeString() : '');
  const age = (ms) => (ms == null ? '' : ms < 60000 ? Math.round(ms / 1000) + ' s' : Math.round(ms / 60000) + ' min');

  async function call(method, path, body) {
    const o = { method: method, credentials: 'same-origin', headers: {} };
    if (body !== undefined) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(body); }
    const r = await fetch(API + path, o);
    if (r.status === 401) { showSignIn(); throw new Error('not signed in'); }
    if (r.status === 204) { return null; }
    return r.json();
  }

  function grid(name, columns, getRowId, onPick) {
    if (!grids[name]) {
      const G = Drishti.elements.grid_view.Grid;
      grids[name] = new G($('dea-grid-' + name), { columns: columns, rows: [], getRowId: getRowId });
      if (onPick) { grids[name].on('cellClicked', (ctx) => { if (ctx && ctx.data) { onPick(ctx.data); } }); }
    }
    return grids[name];
  }

  const COLS = {
    connections: [
      { field: 'person', header: 'Person' }, { field: 'app', header: 'Application' }, { field: 'origin', header: 'Origin' }, { field: 'address', header: 'Address' },
      { field: 'via', header: 'Signed in by' }, { field: 'transport', header: 'Transport' }, { field: 'sinceText', header: 'Since' }, { field: 'subscriptions', header: 'Subscriptions', type: 'number' },
      { field: 'sent', header: 'Sent', type: 'number' }, { field: 'queued', header: 'Queued', type: 'number' }, { field: 'dropped', header: 'Dropped', type: 'number' },
      { field: 'switchesText', header: 'Share / receive' }, { field: 'expiresText', header: 'Token expires' }],
    topics: [
      { field: 'channel', header: 'Channel' }, { field: 'topic', header: 'Topic' }, { field: 'key', header: 'Key' }, { field: 'ageText', header: 'Retained for' },
      { field: 'bytes', header: 'Bytes', type: 'number' }, { field: 'source', header: 'Source' }, { field: 'published', header: 'Published (channel)', type: 'number' },
      { field: 'subscribers', header: 'Subscribers (channel)', type: 'number' }],
    rules: [
      { field: 'n', header: '#', type: 'number' }, { field: 'topics', header: 'Topics' }, { field: 'publish', header: 'Publish' },
      { field: 'subscribe', header: 'Subscribe' }, { field: 'not', header: 'Not' }, { field: 'retain', header: 'Retain' }, { field: 'maxBytes', header: 'Max bytes', type: 'number' }],
    tail: [
      { field: 'timeText', header: 'Time' }, { field: 'channel', header: 'Channel' }, { field: 'topic', header: 'Topic' }, { field: 'kind', header: 'Kind' },
      { field: 'source', header: 'Source' }, { field: 'bytes', header: 'Bytes', type: 'number' }, { field: 'receivers', header: 'Receivers', type: 'number' },
      { field: 'dataText', header: 'Data' }],
    health: [{ field: 'component', header: 'Component' }, { field: 'status', header: 'Status' }, { field: 'words', header: 'In words' }, { field: 'checkedText', header: 'Checked' }],
  };

  async function overview() {
    const o = await call('GET', '/overview');
    $('dea-version').textContent = 'version ' + o.version;
    $('dea-status').textContent = o.status;
    $('dea-status').dataset.status = o.status;
    $('dea-counts').textContent = o.connections + ' connections · ' + o.channels + ' channels · ' + o.retained + ' retained values' + (o.trustedProxies && o.trustedProxies.length ? ' · forwarded addresses from ' + o.trustedProxies.join(', ') : '');
  }

  const loaders = {
    async connections() {
      const rows = await call('GET', '/connections');
      rows.forEach((r) => { r.sinceText = time(r.since); r.expiresText = time(r.tokenExpiresAt); r.switchesText = (r.share ? 'share' : '—') + ' / ' + (r.receive ? 'receive' : '—'); });
      grid('connections', COLS.connections, (r) => r.id, (r) => {
        picked.connection = r;
        $('dea-conn-selected').textContent = 'Picked: ' + r.person + ' in ' + r.app;
        $('dea-close-one').disabled = false;
        $('dea-close-person').disabled = !r.personHash;
      }).setRows(rows);
    },
    async topics() {
      const rows = await call('GET', '/topics');
      rows.forEach((r, i) => { r.id = r.channel + '|' + r.topic + '|' + r.key + '|' + i; r.ageText = age(r.retainedAgeMs); });
      grid('topics', COLS.topics, (r) => r.id, (r) => {
        picked.topic = r;
        $('dea-topic-selected').textContent = r.topic ? 'Picked: ' + r.topic + (r.key ? ' (' + r.key + ')' : '') : 'This channel has no retained value.';
        $('dea-clear').disabled = !r.topic;
      }).setRows(rows);
    },
    async rules() {
      const r = await call('GET', '/rules');
      $('dea-rules-file').textContent = (r.file || '(no file)') + (r.loadedAt ? ' · loaded ' + time(r.loadedAt) : '');
      $('dea-rules-error').textContent = r.error || '';
      grid('rules', COLS.rules, (x) => String(x.n)).setRows(r.rules);
    },
    async tail() {
      if (paused) { return; }
      const pattern = $('dea-tail-pattern').value.trim();
      const rows = await call('GET', '/tail?after=' + tailAfter + '&pattern=' + encodeURIComponent(pattern));
      if (rows.length) { tailAfter = rows[0].n; }
      rows.forEach((r) => { r.timeText = time(r.time); r.dataText = r.data && r.data.$masked ? 'masked' : JSON.stringify(r.data); });
      tailRows = rows.concat(tailRows).slice(0, 500);
      grid('tail', COLS.tail, (x) => String(x.n)).setRows(tailRows);
    },
    async health() {
      const h = await call('GET', '/health');
      h.components.forEach((c) => { c.checkedText = time(c.checkedAt); });
      grid('health', COLS.health, (x) => x.component).setRows(h.components);
    },
  };

  async function refresh() {
    try { await overview(); await loaders[tab](); } catch (e) { /* shown by the sign-in panel or the next refresh */ }
  }

  function showSignIn() { $('dea-main').hidden = true; $('dea-signin').hidden = false; $('dea-signout').hidden = true; }
  function showMain() { $('dea-signin').hidden = true; $('dea-main').hidden = false; $('dea-signout').hidden = false; refresh(); }

  function wire() {
    document.querySelectorAll('[role="tab"]').forEach((b) => b.addEventListener('click', () => {
      tab = b.dataset.tab;
      document.querySelectorAll('[role="tab"]').forEach((x) => x.setAttribute('aria-selected', String(x === b)));
      document.querySelectorAll('[data-panel]').forEach((p) => { p.hidden = p.dataset.panel !== tab; });
      refresh();
    }));
    $('dea-signin-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await fetch(API + '/session', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: $('dea-key').value }) });
      $('dea-key').value = '';
      if (r.status === 204) { $('dea-signin-error').textContent = ''; showMain(); } else { $('dea-signin-error').textContent = (await r.json()).error || 'refused'; }
    });
    $('dea-signout').addEventListener('click', async () => { await fetch(API + '/session', { method: 'DELETE', credentials: 'same-origin' }); showSignIn(); });
    $('dea-close-one').addEventListener('click', async () => { if (picked.connection) { await call('POST', '/connections/close', { id: picked.connection.id }); refresh(); } });
    $('dea-close-person').addEventListener('click', async () => { if (picked.connection) { await call('POST', '/connections/close', { person: picked.connection.personHash }); refresh(); } });
    $('dea-clear').addEventListener('click', async () => { const t = picked.topic; if (t && t.topic) { await call('POST', '/topics/clear', { channel: t.channel, topic: t.topic, key: t.key }); refresh(); } });
    $('dea-reload').addEventListener('click', async () => { const r = await call('POST', '/rules/reload'); $('dea-rules-error').textContent = r.error || ''; refresh(); });
    $('dea-tail-pause').addEventListener('click', () => { paused = !paused; $('dea-tail-pause').setAttribute('aria-pressed', String(paused)); $('dea-tail-pause').textContent = paused ? 'Resume' : 'Pause'; });
    $('dea-tail-pattern').addEventListener('change', () => { tailAfter = 0; tailRows = []; refresh(); });
    $('dea-test').addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await call('POST', '/rules/test', { kind: $('dea-t-kind').value, subject: $('dea-t-subject').value, roles: $('dea-t-roles').value,
        groups: $('dea-t-groups').value, app: $('dea-t-app').value || null, action: $('dea-t-action').value, topic: $('dea-t-topic').value });
      $('dea-t-answer').textContent = (r.allowed ? 'Yes: ' : 'No: ') + r.reason;
    });
  }

  document.addEventListener('DOMContentLoaded', async () => {
    wire();
    const r = await fetch(API + '/overview', { credentials: 'same-origin' });
    if (r.status === 200) { showMain(); } else { showSignIn(); }
    setInterval(() => { if (!$('dea-main').hidden) { refresh(); } }, 2000);
  });
}());

(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const ICONS = {
    ok: 'M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4L9 16.2Z',
    bad: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm0 2a8 8 0 0 1 6.3 12.9L7.1 5.7A8 8 0 0 1 12 4ZM5.7 7.1l11.2 11.2A8 8 0 0 1 5.7 7.1Z',
    dup: 'M16 1H4a2 2 0 0 0-2 2v14h2V3h12V1Zm3 4H8a2 2 0 0 0-2 2v14c0 1.1.9 2 2 2h11a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2Zm0 16H8V7h11v14Z',
    caret: 'M7 10l5 5 5-5H7Z',
  };

  let policy = null;
  let validator = null;
  let state = { accepted: [], rejected: 0, dup: 0 };

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function icon(path) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', path);
    svg.appendChild(p);
    return svg;
  }

  let snackTimer;
  function snack(msg) {
    const s = $('snackbar');
    s.textContent = msg;
    s.classList.add('is-shown');
    clearTimeout(snackTimer);
    snackTimer = setTimeout(() => s.classList.remove('is-shown'), 3800);
  }

  /* ---------- Material dropdown built over a native <select> ---------- */
  function enhanceSelect(select, options) {
    select.hidden = true;
    const wrap = el('div', 'select');
    const btn = el('button', 'select__btn');
    btn.type = 'button';
    btn.setAttribute('aria-haspopup', 'listbox');
    btn.setAttribute('aria-expanded', 'false');
    const label = el('span', 'field__label', select.dataset.label);
    label.id = select.id + '-label';
    btn.setAttribute('aria-labelledby', label.id + ' ' + select.id + '-value');
    const value = el('span');
    value.id = select.id + '-value';
    btn.appendChild(value);
    const menu = el('ul', 'select__menu');
    menu.setAttribute('role', 'listbox');
    menu.setAttribute('aria-labelledby', label.id);
    menu.tabIndex = -1;
    const caret = icon(ICONS.caret);
    caret.setAttribute('class', 'select__caret');

    let active = 0;
    const items = options.map((o, i) => {
      const opt = document.createElement('option');
      opt.value = o.value;
      opt.textContent = o.label;
      select.appendChild(opt);
      const li = el('li', 'select__opt');
      li.setAttribute('role', 'option');
      li.id = select.id + '-opt-' + i;
      li.appendChild(el('span', null, o.label));
      if (o.hint) li.appendChild(el('small', null, o.hint));
      li.addEventListener('mousedown', (e) => { e.preventDefault(); choose(i); close(); });
      li.addEventListener('mousemove', () => setActive(i));
      menu.appendChild(li);
      return li;
    });

    function setActive(i) {
      active = (i + items.length) % items.length;
      items.forEach((li, j) => li.classList.toggle('is-active', j === active));
      btn.setAttribute('aria-activedescendant', items[active].id);
      if (wrap.classList.contains('is-open')) items[active].scrollIntoView({ block: 'nearest' });
    }
    function choose(i, silent) {
      select.selectedIndex = i;
      value.textContent = options[i].label;
      items.forEach((li, j) => li.setAttribute('aria-selected', String(j === i)));
      if (!silent) select.dispatchEvent(new Event('change'));
    }
    function open() {
      wrap.classList.add('is-open');
      btn.setAttribute('aria-expanded', 'true');
      setActive(select.selectedIndex);
    }
    function close() {
      wrap.classList.remove('is-open');
      btn.setAttribute('aria-expanded', 'false');
    }
    const isOpen = () => wrap.classList.contains('is-open');

    btn.addEventListener('click', () => (isOpen() ? close() : open()));
    btn.addEventListener('blur', close);
    btn.addEventListener('keydown', (e) => {
      const k = e.key;
      if (k === 'ArrowDown' || k === 'ArrowUp') {
        e.preventDefault();
        if (!isOpen()) open(); else setActive(active + (k === 'ArrowDown' ? 1 : -1));
      } else if (k === 'Home' && isOpen()) { e.preventDefault(); setActive(0); }
      else if (k === 'End' && isOpen()) { e.preventDefault(); setActive(items.length - 1); }
      else if ((k === 'Enter' || k === ' ') && isOpen()) { e.preventDefault(); choose(active); close(); }
      else if (k === 'Escape' && isOpen()) { e.preventDefault(); close(); }
      else if (k.length === 1 && /\S/.test(k)) {
        const i = options.findIndex((o) => o.label.toLowerCase().startsWith(k.toLowerCase()));
        if (i !== -1) { if (isOpen()) setActive(i); else choose(i); }
      }
    });

    wrap.append(btn, label, caret, menu);
    select.after(wrap);
    choose(0, true);
    return { choose: (v) => choose(Math.max(0, options.findIndex((o) => o.value === String(v))), true) };
  }

  /* ---------- Validation ---------- */
  function runValidation() {
    const tokens = EDLValidate.tokenize($('ips').value);
    const list = $('results');
    list.textContent = '';
    const seen = new Set();
    const accepted = [];
    const hits = new Set();   // never-block entries that an entered indicator ran into
    let rejected = 0, dup = 0;
    const frag = document.createDocumentFragment();

    tokens.forEach((t) => {
      const r = validator.validate(t, $('feed').value);
      let kind, shown, msg;
      if (!r.ok) { kind = 'bad'; shown = t; msg = r.message; rejected++; if (r.match) hits.add(r.match); }
      else if (seen.has(r.value)) { kind = 'dup'; shown = r.value; msg = 'Duplicate, sent once'; dup++; }
      else { seen.add(r.value); accepted.push(r.value); kind = 'ok'; shown = r.value; msg = r.value.includes('/') ? 'Range' : 'Host'; }
      const li = el('li', 'result result--' + kind);
      li.append(icon(ICONS[kind]), el('span', 'result__ip', shown.slice(0, 80)), el('span', 'result__msg', msg));
      frag.appendChild(li);
    });
    list.appendChild(frag);
    // Light up the never-block entries that caused a rejection.
    $('policy').querySelectorAll('.chip').forEach((c) => c.classList.toggle('chip--hit', hits.has(c.dataset.cidr)));

    state = { accepted, rejected, dup };
    $('nOk').textContent = accepted.length;
    $('nBad').textContent = rejected;
    $('nDup').textContent = dup;
    $('empty').hidden = tokens.length > 0;
    $('stripBtn').hidden = rejected === 0;
    updateSubmit();
  }

  function stripRejected() {
    $('ips').value = state.accepted.join('\n') + (state.accepted.length ? '\n' : '');
    runValidation();
    $('ips').focus();
  }

  /* ---------- Form state ---------- */
  const currentFeed = () => policy.feeds.find((f) => f.id === $('feed').value);

  function problems() {
    const out = [];
    const reason = $('reason').value.trim();
    if (!state.accepted.length) out.push('Add at least one valid indicator');
    if (state.rejected) out.push('Remove the rejected entries');
    if (state.accepted.length > policy.max_entries) out.push('At most ' + policy.max_entries + ' entries per request');
    if (!reason) out.push('Give a reason');
    if (reason.length > policy.max_reason_length) out.push('Reason is too long');
    if (!currentFeed().ttl && !$('permConfirm').checked) out.push('Confirm the permanent block');
    const targets = currentFeed().targets || [];
    if (targets.length && !chosenTargets().length) out.push('Choose ' + targets.map((t) => t.label).join(' or '));
    return out;
  }

  function updateSubmit() {
    if (!policy) return;
    const p = problems();
    $('reviewBtn').disabled = p.length > 0;
    $('reviewBtn').title = p.join(' · ');
    const len = $('reason').value.trim().length;
    $('reasonCount').textContent = len ? len + '/' + policy.max_reason_length : '';
    $('reasonCount').classList.toggle('is-over', len > policy.max_reason_length);
  }

  function onFeedChange() {
    const feed = currentFeed();
    $('ttlField').classList.toggle('is-disabled', !feed.ttl);
    $('permConfirmRow').hidden = feed.ttl;
    if (feed.ttl) $('permConfirm').checked = false;
    renderTargets(feed);
    $('feedTag').textContent = feed.id.toUpperCase();
    $('feedTag').classList.toggle('is-perm', !feed.ttl);
    $('feedTag').classList.toggle('is-isolation', (feed.exempt || []).length > 0);
    markExempt(feed);
    runValidation();
  }

  // Optional extra lists a feed offers (Isolation: inbound / outbound), as checkboxes.
  function renderTargets(feed) {
    const targets = feed.targets || [];
    const box = $('targets');
    $('targetsRow').hidden = targets.length === 0;
    if (box.dataset.feed === feed.id) return;
    box.dataset.feed = feed.id;
    box.textContent = '';
    targets.forEach((t) => {
      const label = el('label', 'check check--opt');
      const input = document.createElement('input');
      input.type = 'checkbox';
      input.value = t.id;
      input.addEventListener('change', updateSubmit);
      const mark = el('span', 'check__box');
      mark.setAttribute('aria-hidden', 'true');
      label.append(input, mark, el('span', null, t.label));
      box.appendChild(label);
    });
    $('targetsHelp').textContent = targets.length
      ? 'Required. Tick one or both; the entries are written to each list you tick.'
      : '';
  }

  function chosenTargets() {
    return Array.from($('targets').querySelectorAll('input:checked')).map((i) => i.value);
  }

  /* ---------- Request ---------- */
  function buildRequest() {
    const feed = currentFeed();
    const req = {
      v: 1,
      feed: feed.id,
      ttl_hours: feed.ttl ? Number($('ttl').value) : null,
      category: $('category').value,
      source: $('source').value,
      ticket: $('ticket').value.trim(),
      reason: $('reason').value.trim(),
      entries: state.accepted,
    };
    const targets = feed.targets || [];
    if (targets.length) req.directions = chosenTargets();
    const targetLabels = targets.filter((t) => (req.directions || []).includes(t.id)).map((t) => t.label);
    const ttlLabel = feed.ttl ? policy.ttl_hours.find((t) => t.hours === req.ttl_hours).label : 'Permanent';
    const n = req.entries.length;
    const title = feed.label + ' · ' + n + (n === 1 ? ' entry' : ' entries') + ' · ' + ttlLabel;
    return { req, title, ttlLabel, feed, targetLabels };
  }

  let pending = null;
  function review() {
    if (problems().length) return;
    pending = buildRequest();
    const label = (list, id) => (list.find((x) => x.id === id) || {}).label || id;
    const rows = [
      ['Feed', pending.feed.label],
      ['Duration', pending.ttlLabel],
      ...((pending.feed.targets || []).length ? [['Listed in', pending.targetLabels.join(', ')]] : []),
      ['Category', label(policy.categories, pending.req.category)],
      ['Source', label(policy.sources, pending.req.source)],
      ['Ticket', pending.req.ticket || 'None'],
      ['Reason', pending.req.reason],
      ['Entries', String(pending.req.entries.length)],
    ];
    const dl = $('summary');
    dl.textContent = '';
    rows.forEach(([k, v]) => dl.append(el('dt', null, k), el('dd', null, v)));
    $('preview').textContent = pending.req.entries.join('\n');
    $('reviewDialog').showModal();
  }

  function submit() {
    if (!pending) return;
    const req = pending;
    $('reviewDialog').close();
    sendRequest(req.title, req.req, clearAll);
  }

  function clearAll() {
    ['ips', 'reason', 'ticket'].forEach((id) => { $(id).value = ''; });
    $('permConfirm').checked = false;
    $('targets').querySelectorAll('input').forEach((i) => { i.checked = false; });
    runValidation();
  }

  /* ---------- Purge stale ---------- */
  function purge() {
    $('purgeDialog').close();
    sendRequest('Purge stale entries', { v: 1, action: 'purge' });
  }

  // Highlight protected ranges that the selected feed is allowed to contain.
  function markExempt(feed) {
    const exempt = new Set(feed.exempt || []);
    document.querySelectorAll('#policy .chip').forEach((c) => {
      c.classList.toggle('chip--exempt', exempt.has(c.dataset.cidr));
    });
    $('exemptNote').hidden = exempt.size === 0;
  }

  /* ---------- Policy panel ---------- */
  function renderPolicy() {
    const groups = new Map();
    policy.protected.forEach((p) => {
      if (!groups.has(p.group)) groups.set(p.group, []);
      groups.get(p.group).push(p);
    });
    const root = $('policy');
    groups.forEach((items, name) => {
      const box = el('div');
      box.appendChild(el('h3', null, name));
      const chips = el('div', 'chips');
      items.forEach((p) => {
        const c = el('span', 'chip', p.cidr.replace(p.cidr.includes(':') ? /\/128$/ : /\/32$/, ''));
        c.title = p.label;
        c.dataset.cidr = p.cidr;
        chips.appendChild(c);
      });
      box.appendChild(chips);
      root.appendChild(box);
    });
    $('polMeta').textContent = policy.protected.length + ' ranges · widest block /' +
      policy.min_prefix.v4 + ' (IPv4), /' + policy.min_prefix.v6 + ' (IPv6)';
  }

  /* ---------- API ---------- */
  // Calls go to the local console server only. There is no sign-in: the server records
  // every request under the operator name it was started with.
  let me = { user: '', name: '', role: '', can: {}, auth: {} };

  async function api(path, payload) {
    const opts = { credentials: 'same-origin', redirect: 'manual', cache: 'no-store', headers: {} };
    if (payload !== undefined) {
      opts.method = 'POST';
      opts.headers = { 'Content-Type': 'application/json', 'X-EDL-Console': '1' };
      opts.body = JSON.stringify(payload);
    }
    let res;
    try { res = await fetch(path, opts); } catch (e) { return { ok: false, status: 0, data: { message: 'Could not reach the console server. Is it still running?' } }; }
    let data = {};
    try { data = await res.json(); } catch (e) { data = { message: 'Unexpected answer from the console server (HTTP ' + res.status + ').' }; }
    // The session ended (or sign-in was switched on): back to the sign-in page.
    if (res.status === 401 && (data.code === 'unauthenticated' || data.code === 'setup_required')) { location.replace('/login'); }
    return { ok: res.ok, status: res.status, data };
  }

  async function loadMe() {
    const res = await api('/api/me');
    if (!res.ok) { snack(res.data.message || 'Could not reach the console server.'); return; }
    me = res.data;
    $('whoName').textContent = me.name || me.user;
    $('whoName').title = 'Requests are recorded under this name';
    $('who').hidden = false;
    const mode = (me.auth || {}).mode;
    $('signOutWrap').hidden = mode !== 'local';
    $('setupWrap').hidden = !(mode === 'none' && me.auth.local_client);
    $('ssoBtn').hidden = !(mode === 'local' && me.role === 'admin');
    let openSso = false;
    try { openSso = sessionStorage.getItem('edl.openSso') === '1'; sessionStorage.removeItem('edl.openSso'); } catch (e) { /* storage blocked */ }
    if (openSso && !$('ssoBtn').hidden) openSsoSettings();
    $('viewerBtn').disabled = !me.can.view;
    $('logBtn').disabled = !me.can.view;
    $('aggBtn').disabled = !me.can.view;
    $('asnBtn').disabled = !me.can.view;
    $('purgeBtn').disabled = !me.can.purge;
  }

  /* ---------- Submitting a request ---------- */
  function progress(steps, active, failed) {
    const ol = $('progressSteps');
    ol.textContent = '';
    steps.forEach((text, i) => {
      const li = el('li', i < active ? 'is-done' : i === active ? (failed ? 'is-failed' : 'is-active') : '', text);
      ol.appendChild(li);
    });
  }

  const feedLabel = (id) => (policy.feeds.find((f) => f.id === id) || { label: id }).label;
  const fmtWhen = (iso) => (iso ? iso.slice(0, 16).replace('T', ' ') + ' UTC' : '');

  /* ---------- Sign-out and single sign-on settings (local administrator) ---------- */
  async function signOut(e) {
    e.preventDefault();
    await api('/api/auth/logout', {});
    location.replace('/login');
  }

  function fillSso(d) {
    $('ssoMissing').hidden = d.available;
    $('ssoForm').hidden = !d.available;
    $('ssoSave').hidden = !d.available;
    $('ssoBase').value = d.sp_base_url || d.suggested_base_url || location.origin;
    $('ssoIdpEntity').value = d.idp_entity_id || '';
    $('ssoIdpUrl').value = d.idp_sso_url || '';
    $('ssoAttr').value = d.user_attribute || '';
    $('ssoEnabled').checked = !!d.enabled;
    $('ssoMetadata').value = '';
    $('ssoCert').value = '';
    $('ssoMeta').hidden = !d.sp;
    $('ssoMetaNone').hidden = !!d.sp;
    showSpAddresses();
    const list = $('ssoCerts');
    list.textContent = '';
    (d.certs || []).forEach((c) => {
      list.appendChild(el('li', null, 'Saved certificate: ' + c.subject + ', expires ' + c.expires + ', SHA-256 ' + c.sha256.slice(0, 16) + '…'));
    });
  }

  // What to register at the identity provider; both follow the console address.
  function showSpAddresses() {
    const base = $('ssoBase').value.trim().replace(/\/+$/, '');
    $('ssoEntity').textContent = base ? base + '/saml/metadata' : '';
    $('ssoAcs').textContent = base ? base + '/saml/acs' : '';
  }

  async function openSsoSettings() {
    $('ssoError').hidden = true;
    const res = await api('/api/auth/saml');
    if (!res.ok) { snack(res.data.message || 'Could not read the single sign-on settings.'); return; }
    fillSso(res.data);
    if (!$('ssoDialog').open) $('ssoDialog').showModal();
  }

  async function saveSso() {
    $('ssoError').hidden = true;
    const payload = {
      enabled: $('ssoEnabled').checked, sp_base_url: $('ssoBase').value, idp_metadata: $('ssoMetadata').value,
      idp_entity_id: $('ssoIdpEntity').value, idp_sso_url: $('ssoIdpUrl').value, user_attribute: $('ssoAttr').value,
    };
    // An empty certificate box means "keep what is saved": the server is asked for the current ones first.
    if ($('ssoCert').value.trim()) payload.idp_certs = [$('ssoCert').value];
    else if (!$('ssoMetadata').value.trim()) payload.keep_certs = true;
    $('ssoSave').disabled = true;
    const res = await api('/api/auth/saml', payload);
    $('ssoSave').disabled = false;
    if (!res.ok) { $('ssoError').textContent = res.data.message || 'Could not save.'; $('ssoError').hidden = false; return; }
    fillSso(res.data);
    snack(res.data.enabled ? 'Saved. Single sign-on is offered on the sign-in page.' : 'Saved. Single sign-on is switched off.');
  }

  // The server's summary of an applied request, as plain text.
  function describe(id, s) {
    const lines = [];
    if (s.action === 'add') {
      lines.push('Applied to the ' + feedLabel(s.feed) + ' feed', '');
      if (s.listed_in) lines.push('Listed in: ' + s.listed_in.join(', '), 'Entries: ' + s.entries.length);
      else {
        lines.push('Added: ' + s.added);
        if (s.already) lines.push('Already present: ' + s.already + (s.expires_at ? ' (expiry extended)' : ''));
      }
      lines.push('Expires: ' + (s.expires_at ? fmtWhen(s.expires_at) : 'never (permanent)'), '', ...s.entries);
    } else if (s.action === 'edit') {
      lines.push(feedLabel(s.feed) + ' feed edited', '', 'Removed: ' + s.removed.length, 'Added: ' + s.added.length,
        'Reasons changed: ' + s.reasons_changed);
      if (s.already) lines.push('Already present: ' + s.already);
      if (s.new_rows_expire_at) lines.push('New rows expire: ' + fmtWhen(s.new_rows_expire_at));
      if (s.removed.length) lines.push('', 'Removed', ...s.removed);
      if (s.added.length) lines.push('', 'Added', ...s.added);
    } else {
      const feeds = Object.keys(s.removed);
      lines.push('Stale entries purged', '');
      if (!feeds.length) lines.push('Nothing had expired, so no feed was changed.');
      feeds.forEach((f) => lines.push(feedLabel(f) + ': ' + s.removed[f].length + ' removed', ...s.removed[f], ''));
    }
    lines.push('', 'Request ' + id);
    return lines.join('\n').replace(/\n{3,}/g, '\n\n').trim();
  }

  // Sends one request to the server, which validates and writes it, and shows the outcome.
  async function sendRequest(title, payload, onApplied) {
    const steps = ['Authorizing and validating', 'Writing to storage', 'Done'];
    const result = $('progressResult');
    result.hidden = true; result.classList.remove('is-bad');
    $('progressTitle').textContent = title;
    progress(steps, 0);
    $('progressDialog').showModal();
    const res = await api('/api/requests', payload);
    if (res.ok && res.data.ok) {
      progress(steps, steps.length);
      result.textContent = describe(res.data.id, res.data.summary);
      result.hidden = false;
      if (onApplied) onApplied();
      return;
    }
    progress(steps, res.status === 502 ? 1 : 0, true);
    result.textContent = (res.data.message || 'The request was refused.').replace(/[`*]/g, '');
    result.classList.add('is-bad');
    result.hidden = false;
  }

  /* ---------- Request log ---------- */
  async function loadLog() {
    $('logMeta').textContent = 'Loading…';
    const body = $('logBody');
    body.textContent = '';
    const res = await api('/api/log');
    if (!res.ok) { $('logMeta').textContent = res.data.message || 'Could not load'; $('logEmpty').hidden = true; return; }
    const records = res.data.records || [];
    $('logMeta').textContent = records.length + (records.length === 1 ? ' request' : ' requests');
    $('logEmpty').hidden = records.length > 0;
    records.forEach((r) => {
      const s = r.summary || {};
      let detail = r.message || '';
      if (r.outcome === 'applied') {
        if (s.action === 'add') detail = (s.entries || []).length + ' entr' + ((s.entries || []).length === 1 ? 'y' : 'ies') +
          (s.listed_in ? ' · ' + s.listed_in.join(', ') : '') + (s.expires_at ? ' · until ' + fmtWhen(s.expires_at) : ' · permanent');
        else if (s.action === 'edit') detail = s.removed.length + ' removed · ' + s.added.length + ' added · ' + s.reasons_changed + ' reasons changed';
        else if (/^(import|asn)-/.test(s.action || '')) detail = [s.file, s.url, s.interval ? 'every ' + fmtEvery(s.interval) : '', s.time].filter(Boolean).join(' · ');
        else detail = Object.values(s.removed || {}).reduce((n, v) => n + v.length, 0) + ' expired entries removed';
      }
      const tr = document.createElement('tr');
      const outcome = el('td', 'nowrap ' + (r.outcome === 'applied' ? 'is-ok' : 'is-bad'), r.outcome);
      tr.append(el('td', 'nowrap', (r.at || '').slice(0, 16).replace('T', ' ')), el('td', 'nowrap', r.user || ''),
        el('td', 'nowrap', r.action || ''), el('td', 'nowrap', r.feed ? feedLabel(r.feed) : ''), outcome,
        el('td', null, detail.replace(/[`*]/g, '')), el('td', 'nowrap', r.id || ''));
      body.appendChild(tr);
    });
  }

  function openLog() {
    $('logDialog').showModal();
    loadLog();
  }

  /* ---------- IOC viewer ---------- */
  const viewer = { feed: null, state: null, rows: {}, filter: '' };

  const fmtDate = (iso) => (iso ? iso.slice(0, 16).replace('T', ' ') : '');
  function fmtExpiry(row, feed) {
    if (!feed.ttl) return 'never';
    if (!row.orig) return 'default (' + policy.ttl_hours.find((t) => t.hours === policy.default_ttl_hours).label + ')';
    if (!row.orig.expires_at) return row.orig.tracked ? 'never' : 'untracked';
    const ms = new Date(row.orig.expires_at) - Date.now();
    if (ms <= 0) return 'expired';
    const h = ms / 3600000;
    return 'in ' + (h < 1 ? Math.max(1, Math.round(h * 60)) + ' min' : h < 48 ? Math.round(h) + ' h' : Math.round(h / 24) + ' d');
  }

  function loadRows() {
    viewer.rows = {};
    policy.feeds.forEach((f) => {
      viewer.rows[f.id] = ((viewer.state && viewer.state.feeds[f.id]) || [])
        .map((o) => ({ orig: o, ip: o.ip, reason: o.reason || '', deleted: false }));
    });
  }

  // What Save would send for one feed, plus anything that blocks saving.
  function diffFeed(feedId) {
    const remove = [], add = [], reasons = [], errors = new Map();
    const seen = new Set();
    viewer.rows[feedId].forEach((row) => {
      const o = row.orig;
      if (row.deleted) { if (o) remove.push(o.ip); return; }
      const ip = row.ip.trim(), reason = row.reason.trim();
      if (o && ip === o.ip) {
        seen.add(o.ip);
        if (reason !== (o.reason || '')) {
          if (reason.length > policy.max_reason_length) errors.set(row, { reason: 'Reason is too long' });
          else reasons.push({ ip: o.ip, reason });
        }
        return;
      }
      if (!o && !ip && !reason) return; // untouched blank row
      const r = validator.validate(ip, feedId);
      const err = {};
      if (!r.ok) err.ip = r.message;
      else if (seen.has(r.value)) err.ip = 'Already in this feed';
      if (!reason) err.reason = 'A reason is required';
      else if (reason.length > policy.max_reason_length) err.reason = 'Reason is too long';
      if (err.ip || err.reason) { errors.set(row, err); return; }
      seen.add(r.value);
      if (o) remove.push(o.ip);
      add.push({ ip: r.value, reason });
    });
    return { remove, add, reasons, errors, count: remove.length + add.length + reasons.length };
  }

  function renderViewerChrome() {
    const tabs = $('viewerTabs');
    tabs.textContent = '';
    policy.feeds.forEach((f) => {
      const d = diffFeed(f.id);
      const b = el('button', 'tab' + (d.count || d.errors.size ? ' is-dirty' : ''), f.label);
      b.type = 'button';
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-selected', String(f.id === viewer.feed));
      b.appendChild(el('small', null, String(viewer.rows[f.id].filter((r) => r.orig).length)));
      b.addEventListener('click', () => { viewer.feed = f.id; renderViewer(); });
      tabs.appendChild(b);
    });
    const d = diffFeed(viewer.feed);
    const parts = [];
    if (d.remove.length) parts.push(d.remove.length + ' removed');
    if (d.add.length) parts.push(d.add.length + ' added');
    if (d.reasons.length) parts.push(d.reasons.length + ' reason' + (d.reasons.length === 1 ? '' : 's') + ' changed');
    if (d.errors.size) parts.push(d.errors.size + ' row' + (d.errors.size === 1 ? '' : 's') + ' to fix');
    $('viewerChanges').textContent = parts.join(' · ');
    const tooMany = d.count > 300;
    $('viewerSave').disabled = !d.count || d.errors.size > 0 || tooMany;
    $('viewerSave').title = tooMany ? 'At most 300 changes per save' : '';
    $('viewerDiscard').disabled = !d.count && !d.errors.size && !viewer.rows[viewer.feed].some((r) => !r.orig);
    return d;
  }

  function markRow(tr, row, d) {
    const o = row.orig;
    const err = d.errors.get(row) || {};
    const changed = o && !row.deleted && (row.ip.trim() !== o.ip || row.reason.trim() !== (o.reason || ''));
    tr.className = row.deleted ? 'is-deleted' : !o ? 'is-new' : changed ? 'is-changed' : '';
    const cells = tr.querySelectorAll('td.cell');
    cells[0].classList.toggle('is-invalid', Boolean(err.ip));
    cells[0].title = err.ip || '';
    cells[1].classList.toggle('is-invalid', Boolean(err.reason));
    cells[1].title = err.reason || '';
  }

  function renderViewer() {
    const feed = policy.feeds.find((f) => f.id === viewer.feed);
    const targets = feed.targets || [];
    $('viewerDirHead').hidden = targets.length === 0;
    $('viewerAdd').hidden = targets.length > 0;
    const dirCell = (o) => el('td', null, !o ? '' : targets.filter((t) => (o.directions || []).includes(t.id)).map((t) => t.label).join(', '));
    const d = renderViewerChrome();
    const body = $('viewerBody');
    body.textContent = '';
    const q = viewer.filter.toLowerCase();
    const frag = document.createDocumentFragment();
    let shown = 0;
    viewer.rows[viewer.feed].forEach((row, i) => {
      const o = row.orig;
      if (q && !(row.ip + ' ' + row.reason + ' ' + ((o && o.added_by) || '')).toLowerCase().includes(q)) return;
      shown++;
      const tr = document.createElement('tr');
      const input = (key, label) => {
        const td = el('td', 'cell cell--' + (key === 'ip' ? 'ip' : 'reason'));
        const inp = document.createElement('input');
        inp.value = row[key];
        inp.spellcheck = false;
        inp.setAttribute('aria-label', label + ', row ' + (i + 1));
        inp.disabled = row.deleted;
        inp.addEventListener('input', () => { row[key] = inp.value; markRow(tr, row, renderViewerChrome()); });
        td.appendChild(inp);
        return td;
      };
      const expiry = el('td', null, fmtExpiry(row, feed));
      if (expiry.textContent === 'expired') expiry.className = 'expired';
      const req = el('td');
      if (o && o.request) req.textContent = String(o.request);
      const del = el('button', 'rowbtn', row.deleted ? '↺' : '✕');
      del.type = 'button';
      del.title = row.deleted ? 'Restore row' : 'Remove row';
      del.setAttribute('aria-label', del.title + ' ' + (i + 1));
      del.addEventListener('click', () => {
        if (!o) viewer.rows[viewer.feed].splice(viewer.rows[viewer.feed].indexOf(row), 1);
        else row.deleted = !row.deleted;
        renderViewer();
      });
      const last = el('td'); last.appendChild(del);
      tr.append(el('td', 'num', String(i + 1)), input('ip', 'Indicator'), input('reason', 'Reason'),
        ...(targets.length ? [dirCell(o)] : []), expiry,
        el('td', null, o ? (o.added_by || (o.tracked ? '' : 'manual')) : (me.user || 'you')),
        el('td', null, o ? fmtDate(o.added_at) : 'new'), req, last);
      markRow(tr, row, d);
      frag.appendChild(tr);
    });
    body.appendChild(frag);
    $('viewerEmpty').hidden = shown > 0;
    $('viewerEmptyText').textContent = !viewer.state ? 'No snapshot has been published yet. It appears after the first request or hourly cleanup.'
      : q ? 'No rows match the filter.' : 'This feed is empty.';
    $('viewerNote').textContent = (targets.length
      ? 'Add ' + feed.label + ' entries from the request form, where the direction is chosen. '
      : feed.ttl ? 'Rows added here expire after the default duration; use the request form to choose another. ' : '')
      + 'Removing a row deletes it from the feed. Changes are sent only when you press Save.';
  }

  async function loadViewer() {
    $('viewerMeta').textContent = 'Loading…';
    const res = await api('/api/state');
    if (res.ok) { viewer.state = res.data; $('viewerMeta').textContent = 'Read from storage ' + fmtDate(viewer.state.generated_at) + ' UTC'; }
    else { viewer.state = null; $('viewerMeta').textContent = res.data.message || 'Could not load'; }
    loadRows();
    renderViewer();
  }

  function openViewer() {
    viewer.feed = viewer.feed || $('feed').value;
    viewer.filter = ''; $('viewerFilter').value = '';
    loadRows(); renderViewer();
    $('viewerDialog').showModal();
    loadViewer();
  }

  function saveViewer() {
    const feed = policy.feeds.find((f) => f.id === viewer.feed);
    const d = diffFeed(feed.id);
    if (!d.count || d.errors.size) return;
    const payload = { v: 1, action: 'edit', feed: feed.id, remove: d.remove, add: d.add, reasons: d.reasons };
    if (JSON.stringify(payload).length > 55000) { snack('Too many changes for one save. Save in smaller batches.'); return; }
    $('viewerDialog').close();
    sendRequest('Edit ' + feed.label + ' · ' + d.count + ' change' + (d.count === 1 ? '' : 's'), payload, () => { loadViewer(); });
  }

  function downloadCsv() {
    const feed = policy.feeds.find((f) => f.id === viewer.feed);
    const q = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const withDirs = (feed.targets || []).length > 0;
    const lines = [['indicator', 'reason', ...(withDirs ? ['listed_in'] : []), 'expires_at', 'added_by', 'added_at', 'request'].join(',')];
    viewer.rows[feed.id].forEach((r) => {
      if (!r.orig) return;
      const o = r.orig;
      lines.push([o.ip, o.reason, ...(withDirs ? [(o.directions || []).join(' ')] : []), o.expires_at, o.added_by, o.added_at, o.request].map(q).join(','));
    });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([lines.join('\r\n') + '\r\n'], { type: 'text/csv' }));
    a.download = feed.id + '-feed.csv';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  /* ---------- Feed aggregator and BGP ASN ---------- */
  // Both dialogs show the same thing: feeds the server keeps up to date by itself.
  // The page only edits the list; the server fetches on its own timer.
  const src = { data: null, poll: null };
  const fmtEvery = (m) => (m % 1440 === 0 ? m / 1440 + (m === 1440 ? ' day' : ' days') : m % 60 === 0 ? m / 60 + (m === 60 ? ' hour' : ' hours') : m + ' min');
  const SKIP_WORDS = { protected: 'on the never-block policy', ipv6_disabled: 'IPv6 (not enabled)', syntax: 'not an IP or CIDR', too_many: 'over the size limit' };

  function feedUrl(file) {
    const f = src.data && src.data.feeds;
    return f ? f.scheme + '://' + location.hostname + ':' + f.port + '/' + file : location.origin + '/feeds/' + file;
  }

  function leftOutCell(skipped) {
    const keys = Object.keys(skipped || {});
    const td = el('td', 'n', String(keys.reduce((n, k) => n + skipped[k], 0)));
    if (keys.length) td.title = keys.map((k) => skipped[k] + ' ' + (SKIP_WORDS[k] || k)).join('\n');
    return td;
  }

  function statusCell(item) {
    const td = el('td');
    const pill = item.busy ? el('span', 'pill pill--busy', 'Updating') : item.error ? el('span', 'pill pill--bad', 'Problem') : el('span', 'pill pill--ok', 'Up to date');
    if (item.error) pill.title = item.error;
    td.appendChild(pill);
    return td;
  }

  function fileCell(file) {
    const td = el('td', 'file');
    const a = el('a', null, file);
    a.href = '/feeds/' + encodeURIComponent(file);
    a.target = '_blank';
    a.rel = 'noopener';
    a.title = 'Open the list';
    td.appendChild(a);
    return td;
  }

  function rowButton(text, title, cls, fn) {
    const b = el('button', 'rowbtn' + (cls ? ' ' + cls : ''), text);
    b.type = 'button';
    b.title = title;
    b.setAttribute('aria-label', title);
    b.addEventListener('click', fn);
    return b;
  }

  async function copyUrl(file) {
    const url = feedUrl(file);
    try { await navigator.clipboard.writeText(url); snack('Copied ' + url); } catch (e) { snack(url); }
  }

  function renderSources() {
    const d = src.data;
    if (!d) return;
    const can = !!me.can.view;
    const agg = $('aggBody');
    agg.textContent = '';
    d.imports.forEach((i) => {
      const tr = document.createElement('tr');
      const url = el('td', 'url', i.url);
      url.title = i.url + (i.label ? '\n' + i.label : '');
      const acts = el('td', 'acts');
      acts.append(rowButton('⧉', 'Copy the address the firewall fetches', '', () => copyUrl(i.file)),
        rowButton('↻', 'Fetch now', '', () => changeSources({ action: 'import-refresh', name: i.name }, 'aggError')),
        rowButton('✕', 'Stop importing and delete the file', 'rowbtn--del', () => {
          if (confirm('Stop importing ' + i.file + '? The file is deleted and the firewall will get "not found" for it.')) changeSources({ action: 'import-remove', name: i.name }, 'aggError');
        }));
      tr.append(fileCell(i.file), url, el('td', null, fmtEvery(i.interval)), el('td', 'n', String(i.count)), leftOutCell(i.skipped),
        el('td', null, i.last_ok ? fmtDate(i.last_ok) : 'never'), statusCell(i), acts);
      agg.appendChild(tr);
      if (i.error) {
        const why = document.createElement('tr');
        const td = el('td', 'why', i.error);
        td.colSpan = 8;
        why.appendChild(td);
        agg.appendChild(why);
      }
    });
    $('aggEmpty').hidden = d.imports.length > 0;
    $('aggMeta').textContent = d.imports.length + (d.imports.length === 1 ? ' feed' : ' feeds');
    $('aggNote').textContent = 'The firewall fetches these at ' + feedUrl('<name>.txt') + '. If a fetch fails, the last good copy stays in place. Times are UTC.';
    $('aggAdd').disabled = !can;

    const asn = $('asnBody');
    asn.textContent = '';
    d.asns.forEach((a) => {
      const tr = document.createElement('tr');
      const note = el('td', 'note', a.label || '');
      note.title = a.label || '';
      const acts = el('td', 'acts');
      acts.append(rowButton('⧉', 'Copy the address the firewall fetches', '', () => copyUrl(a.file)),
        rowButton('✕', 'Stop following and delete the file', 'rowbtn--del', () => {
          if (confirm('Stop following AS' + a.asn + '? ' + a.file + ' is deleted and the firewall will get "not found" for it.')) changeSources({ action: 'asn-remove', asn: a.asn }, 'asnError');
        }));
      tr.append(fileCell(a.file), el('td', 'n', 'AS' + a.asn), note, el('td', null, (a.registry || '').toUpperCase()), el('td', 'n', String(a.count)),
        leftOutCell(a.skipped), el('td', null, a.last_ok ? fmtDate(a.last_ok) : 'never'), statusCell(a), acts);
      asn.appendChild(tr);
      if (a.error) {
        const why = document.createElement('tr');
        const td = el('td', 'why', a.error);
        td.colSpan = 9;
        why.appendChild(td);
        asn.appendChild(why);
      }
    });
    $('asnEmpty').hidden = d.asns.length > 0;
    $('asnMeta').textContent = d.asns.length + (d.asns.length === 1 ? ' AS number' : ' AS numbers');
    if (document.activeElement !== $('asnTime')) $('asnTime').value = d.asn_time;
    $('asnNote').textContent = 'Rebuilt every day at ' + d.asn_time + " by this machine's clock" +
      (d.asn_last_run ? '; last run ' + fmtWhen(d.asn_last_run) : '') + '; next run ' + fmtWhen(d.asn_next_run) +
      '. The firewall fetches these at ' + feedUrl('as<number>.txt') + '.';
    $('asnRebuild').disabled = !d.asns.length;
  }

  async function loadSources() {
    const res = await api('/api/sources');
    if (!res.ok) { snack(res.data.message || 'Could not load the feed list.'); return; }
    src.data = res.data;
    renderSources();
  }

  async function changeSources(payload, errorId) {
    $(errorId).hidden = true;
    const res = await api('/api/sources', payload);
    if (!res.ok) { $(errorId).textContent = res.data.message || 'Could not save.'; $(errorId).hidden = false; return false; }
    src.data = res.data;
    renderSources();
    return true;
  }

  function openSources(dialogId) {
    $('aggError').hidden = true;
    $('asnError').hidden = true;
    $(dialogId).showModal();
    loadSources();
    clearInterval(src.poll);
    src.poll = setInterval(loadSources, 4000);   // fetching happens on the server; keep the status current
  }

  function closeSources() {
    clearInterval(src.poll);
    src.poll = null;
  }

  async function addImport() {
    const ok = await changeSources({ action: 'import-add', name: $('aggName').value.trim().toLowerCase(), url: $('aggUrl').value.trim(),
      interval: Number($('aggInterval').value), screen: $('aggScreen').checked }, 'aggError');
    if (ok) { $('aggName').value = ''; $('aggUrl').value = ''; snack('Importing. The first fetch starts now.'); }
  }

  async function addAsn() {
    const ok = await changeSources({ action: 'asn-add', asn: $('asnNumber').value.trim(), label: $('asnLabel').value.trim(),
      screen: $('asnScreen').checked }, 'asnError');
    if (ok) { $('asnNumber').value = ''; $('asnLabel').value = ''; snack('Following. The feed is built in the background; the first time takes a minute or two.'); }
  }

  /* ---------- Boot ---------- */
  async function init() {
    const status = $('policyStatus');
    try {
      const res = await fetch('policy.json', { cache: 'no-store' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      policy = await res.json();
      validator = EDLValidate.createValidator(policy);
    } catch (e) {
      status.classList.add('is-bad');
      $('policyStatusText').textContent = 'Policy failed to load';
      snack('Could not load the never-block policy; submissions are disabled.');
      return;
    }
    status.classList.add('is-ok');
    $('policyStatusText').textContent = 'Policy v' + policy.version + ' active';

    enhanceSelect($('feed'), policy.feeds.map((f) => ({ value: f.id, label: f.label, hint: f.hint })));
    enhanceSelect($('ttl'), policy.ttl_hours.map((t) => ({ value: String(t.hours), label: t.label })))
      .choose(policy.default_ttl_hours);
    enhanceSelect($('category'), policy.categories.map((c) => ({ value: c.id, label: c.label })));
    enhanceSelect($('source'), policy.sources.map((s) => ({ value: s.id, label: s.label })));

    $('feed').addEventListener('change', onFeedChange);
    $('ips').addEventListener('input', runValidation);
    $('reason').addEventListener('input', updateSubmit);
    $('permConfirm').addEventListener('change', updateSubmit);
    $('stripBtn').addEventListener('click', stripRejected);
    $('clearBtn').addEventListener('click', clearAll);
    $('reviewBtn').addEventListener('click', review);
    $('dlgCancel').addEventListener('click', () => $('reviewDialog').close());
    $('dlgSubmit').addEventListener('click', submit);
    $('purgeFeeds').textContent = policy.feeds.filter((f) => f.ttl).map((f) => f.label).join(', ');
    $('purgeBtn').addEventListener('click', () => $('purgeDialog').showModal());
    $('purgeCancel').addEventListener('click', () => $('purgeDialog').close());
    $('purgeSubmit').addEventListener('click', purge);

    $('logBtn').addEventListener('click', openLog);
    $('logRefresh').addEventListener('click', loadLog);
    $('logClose').addEventListener('click', () => $('logDialog').close());
    $('progressClose').addEventListener('click', () => $('progressDialog').close());

    $('signOut').addEventListener('click', signOut);
    $('ssoBtn').addEventListener('click', openSsoSettings);
    $('ssoClose').addEventListener('click', () => $('ssoDialog').close());
    $('ssoSave').addEventListener('click', saveSso);
    $('ssoBase').addEventListener('input', showSpAddresses);

    $('aggBtn').addEventListener('click', () => openSources('aggDialog'));
    $('asnBtn').addEventListener('click', () => openSources('asnDialog'));
    ['aggDialog', 'asnDialog'].forEach((id) => $(id).addEventListener('close', closeSources));
    $('aggClose').addEventListener('click', () => $('aggDialog').close());
    $('asnClose').addEventListener('click', () => $('asnDialog').close());
    $('aggRefresh').addEventListener('click', loadSources);
    $('asnRefresh').addEventListener('click', loadSources);
    $('aggAdd').addEventListener('click', addImport);
    $('asnAdd').addEventListener('click', addAsn);
    $('aggUrl').addEventListener('keydown', (e) => { if (e.key === 'Enter') addImport(); });
    $('asnNumber').addEventListener('keydown', (e) => { if (e.key === 'Enter') addAsn(); });
    $('asnRebuild').addEventListener('click', async () => {
      if (await changeSources({ action: 'asn-refresh' }, 'asnError')) snack('Downloading the registry files and rebuilding every ASN feed.');
    });
    $('asnTimeSave').addEventListener('click', async () => {
      if (await changeSources({ action: 'asn-time', time: $('asnTime').value }, 'asnError')) snack('ASN feeds are rebuilt daily at ' + $('asnTime').value + '.');
    });

    $('viewerBtn').addEventListener('click', openViewer);
    $('viewerClose').addEventListener('click', () => $('viewerDialog').close());
    $('viewerRefresh').addEventListener('click', loadViewer);
    $('viewerCsv').addEventListener('click', downloadCsv);
    $('viewerSave').addEventListener('click', saveViewer);
    $('viewerDiscard').addEventListener('click', () => { loadRows(); renderViewer(); });
    $('viewerFilter').addEventListener('input', (e) => { viewer.filter = e.target.value; renderViewer(); });
    $('viewerAdd').addEventListener('click', () => {
      viewer.filter = ''; $('viewerFilter').value = '';
      viewer.rows[viewer.feed].push({ orig: null, ip: '', reason: '', deleted: false });
      renderViewer();
      const inputs = $('viewerBody').querySelectorAll('tr:last-child input');
      if (inputs[0]) { inputs[0].scrollIntoView({ block: 'nearest' }); inputs[0].focus(); }
    });
    loadMe();

    renderPolicy();
    onFeedChange();
    runValidation();
  }

  init();
})();

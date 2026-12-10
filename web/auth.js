/* Sign-in page: first-run choice, administrator creation with an authenticator app,
 * and sign-in on every later open. Talks only to this console's own server. */
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const VIEWS = ['viewLoading', 'viewChoose', 'viewRemote', 'viewCreate', 'viewEnrol', 'viewLogin'];
  const OPEN_SSO = 'edl.openSso';
  let setupToken = null;

  function show(id) {
    VIEWS.forEach((v) => { $(v).hidden = v !== id; });
    const first = $(id).querySelector('input, button.btn--filled, a.btn--filled');
    if (first) first.focus();
  }

  function fail(id, message) {
    $(id).textContent = message || '';
    $(id).hidden = !message;
  }

  async function api(path, payload) {
    const opts = { credentials: 'same-origin', cache: 'no-store', headers: {} };
    if (payload !== undefined) {
      opts.method = 'POST';
      opts.headers = { 'Content-Type': 'application/json', 'X-EDL-Console': '1' };
      opts.body = JSON.stringify(payload);
    }
    let res;
    try { res = await fetch(path, opts); } catch (e) { return { ok: false, data: { message: 'Could not reach the console server. Is it still running?' } }; }
    let data = {};
    try { data = await res.json(); } catch (e) { data = { message: 'Unexpected answer from the console server (HTTP ' + res.status + ').' }; }
    return { ok: res.ok, status: res.status, data };
  }

  function busy(btn, on) { $(btn).disabled = on; }

  // Draws the QR code the server computed (rows of '0' and '1') with a quiet border.
  function drawQr(rows) {
    const canvas = $('qr');
    const quiet = 4;
    const n = rows.length + quiet * 2;
    const scale = Math.max(2, Math.floor(232 / n));
    canvas.width = canvas.height = n * scale;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#000000';
    rows.forEach((row, y) => {
      for (let x = 0; x < row.length; x++) {
        if (row[x] === '1') ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
      }
    });
  }

  async function begin(e) {
    e.preventDefault();
    fail('createError', '');
    if ($('newPass').value !== $('newPass2').value) { fail('createError', 'The two passwords are not the same.'); return; }
    busy('createNext', true);
    const res = await api('/api/auth/setup/begin', { username: $('newUser').value, password: $('newPass').value });
    busy('createNext', false);
    if (!res.ok) { fail('createError', res.data.message); return; }
    setupToken = res.data.token;
    drawQr(res.data.qr);
    $('secret').textContent = res.data.secret.replace(/(.{4})/g, '$1 ').trim();
    $('enrolCode').value = '';
    fail('enrolError', '');
    show('viewEnrol');
  }

  async function finish(e) {
    e.preventDefault();
    fail('enrolError', '');
    busy('enrolFinish', true);
    const res = await api('/api/auth/setup/finish', { token: setupToken, code: $('enrolCode').value });
    busy('enrolFinish', false);
    if (!res.ok) {
      fail('enrolError', res.data.message);
      if (res.status === 410) { show('viewCreate'); fail('createError', res.data.message); }
      return;
    }
    setupToken = null;
    $('newPass').value = $('newPass2').value = '';
    $('loginUser').value = res.data.user || '';
    $('loginNotice').textContent = 'Administrator created. Sign in to continue; use a new code from the app, not the one you just entered.';
    $('loginNotice').hidden = false;
    await route();
  }

  async function login(e) {
    e.preventDefault();
    fail('loginError', '');
    busy('loginBtn', true);
    const res = await api('/api/auth/login', { username: $('loginUser').value, password: $('loginPass').value, code: $('loginCode').value });
    busy('loginBtn', false);
    if (!res.ok) { fail('loginError', res.data.message); $('loginCode').value = ''; $('loginCode').focus(); return; }
    try {
      if ($('ssoSetupCheck').checked) sessionStorage.setItem(OPEN_SSO, '1'); else sessionStorage.removeItem(OPEN_SSO);
    } catch (err) { /* storage blocked: the settings can still be opened from the header */ }
    location.replace('/');
  }

  async function skip() {
    busy('chooseSkip', true);
    const res = await api('/api/auth/setup/skip', {});
    busy('chooseSkip', false);
    if (res.ok) location.replace('/'); else fail('chooseError', res.data.message);
  }

  // Decide what to show from the server's view of things.
  async function route() {
    const params = new URLSearchParams(location.search);
    const res = await api('/api/auth/status');
    if (!res.ok) { show('viewLogin'); fail('loginError', res.data.message); return; }
    const st = res.data;
    if (st.mode === 'setup') { show(st.local_client ? 'viewChoose' : 'viewRemote'); return; }
    if (st.mode === 'none') {
      // Running without sign-in; ?setup lets someone on this machine add an administrator later.
      if (params.has('setup') && st.local_client) { $('createBack').hidden = true; show('viewCreate'); } else location.replace('/');
      return;
    }
    if (st.signed_in) { location.replace('/'); return; }
    $('ssoBlock').hidden = !st.saml.enabled;
    $('ssoSetup').hidden = st.saml.enabled;
    show('viewLogin');
    if (params.get('error')) fail('loginError', params.get('error'));
    if ($('loginUser').value) $('loginPass').focus();
  }

  $('chooseCreate').addEventListener('click', () => show('viewCreate'));
  $('chooseSkip').addEventListener('click', skip);
  $('createBack').addEventListener('click', route);
  $('createForm').addEventListener('submit', begin);
  $('enrolBack').addEventListener('click', () => { setupToken = null; show('viewCreate'); });
  $('enrolForm').addEventListener('submit', finish);
  $('loginForm').addEventListener('submit', login);
  route();
})();

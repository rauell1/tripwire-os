"""Self-contained HTML/CSS/JS Web Dashboard for TripWire OS Fleet Server."""

from __future__ import annotations

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TripWire OS - Fleet Security Console</title>
<style>
  :root {
    --bg: #0b1020;
    --surface: #121931;
    --surface-2: #182242;
    --border: #26335c;
    --text: #e8eefc;
    --muted: #93a3c7;
    --accent: #4f8cff;
    --accent-hover: #3b78eb;
    --danger: #ef4444;
    --danger-hover: #dc2626;
    --success: #22c55e;
    --warn: #f59e0b;
    --radius: 10px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.5;
  }
  header {
    display: flex; align-items: center; justify-content: space-between;
    padding: 14px 24px; background: var(--surface); border-bottom: 1px solid var(--border);
    position: sticky; top: 0; z-index: 10;
  }
  .brand { font-weight: 700; font-size: 18px; letter-spacing: 0.2px; display: flex; align-items: center; gap: 10px; }
  .brand-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 10px var(--accent); }
  .container { max-width: 1200px; margin: 24px auto; padding: 0 20px; }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius); padding: 18px 20px; margin-bottom: 18px;
  }
  .auth-wrap { max-width: 420px; margin: 80px auto; }
  h2 { margin: 0 0 12px; font-size: 18px; }
  h3 { margin: 0 0 10px; font-size: 15px; color: var(--muted); font-weight: 600; }
  label { display: block; font-size: 13px; color: var(--muted); margin-bottom: 4px; }
  input, select {
    width: 100%; padding: 9px 12px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--surface-2); color: var(--text); font-size: 14px; margin-bottom: 12px;
  }
  button {
    padding: 8px 14px; border-radius: 8px; border: 1px solid transparent; cursor: pointer;
    font-size: 13px; font-weight: 600; color: #fff; background: var(--accent);
  }
  button:hover { background: var(--accent-hover); }
  button.secondary { background: var(--surface-2); border-color: var(--border); color: var(--text); }
  button.secondary:hover { border-color: var(--accent); }
  button.danger { background: var(--danger); }
  button.danger:hover { background: var(--danger-hover); }
  .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .stat { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 16px; }
  .stat-val { font-size: 28px; font-weight: 700; margin-top: 4px; }
  .stat-label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.4px; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600;
    background: var(--surface-2); border: 1px solid var(--border); color: var(--muted);
  }
  .badge.online { color: #86efac; border-color: rgba(34,197,94,0.4); background: rgba(34,197,94,0.12); }
  .badge.offline { color: #fca5a5; border-color: rgba(239,68,68,0.35); background: rgba(239,68,68,0.1); }
  .badge.risk { color: #fde68a; border-color: rgba(245,158,11,0.4); background: rgba(245,158,11,0.15); }
  .row-actions { display: flex; gap: 6px; flex-wrap: wrap; }
  .toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; }
  .toolbar-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .toolbar select, .toolbar input { width: auto; margin: 0; }
  .thumb { width: 56px; height: 38px; object-fit: cover; border-radius: 6px; border: 1px solid var(--border); cursor: pointer; }
  .muted { color: var(--muted); font-size: 12px; }
  .error-box { background: rgba(239,68,68,0.15); border: 1px solid rgba(239,68,68,0.4); color: #fecaca; padding: 10px 12px; border-radius: 8px; margin-bottom: 12px; font-size: 13px; }
  .ok-box { background: rgba(34,197,94,0.15); border: 1px solid rgba(34,197,94,0.4); color: #bbf7d0; padding: 10px 12px; border-radius: 8px; margin-bottom: 12px; font-size: 13px; }
  pre.code { background: #070b16; border: 1px solid var(--border); padding: 12px; border-radius: 8px; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 12px; color: #c7d7ff; user-select: all; -webkit-user-select: all; }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0,0,0,0.7); display: none;
    align-items: center; justify-content: center; z-index: 50; padding: 16px;
  }
  .modal-backdrop.open { display: flex; }
  .modal { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 20px; max-width: 520px; width: 100%; }
  .modal img { max-width: 100%; border-radius: 8px; display: block; margin: 0 auto 12px; }
  .hidden { display: none !important; }
  /* Phones: tables become one card per row, with the column name beside each value. */
  @media (max-width: 720px) {
    header { padding: 10px 14px; flex-wrap: wrap; gap: 8px; position: static; }
    .brand { font-size: 16px; }
    #whoami { display: none; }
    .container { margin: 14px auto; padding: 0 12px; }
    .auth-wrap { margin: 32px auto; }
    .grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin-bottom: 14px; }
    .stat { padding: 12px; }
    .stat-val { font-size: 22px; }
    .stat-label { font-size: 11px; }
    .card { padding: 14px; }
    button { min-height: 40px; padding: 9px 14px; font-size: 14px; }
    input, select { font-size: 16px; }
    .toolbar select { width: 100%; }
    table.stack thead { display: none; }
    table.stack, table.stack tbody, table.stack tr, table.stack td { display: block; width: 100%; }
    table.stack tr { border: 1px solid var(--border); border-radius: 8px; margin-bottom: 10px; padding: 4px 12px; background: var(--surface-2); }
    table.stack td { border: 0; padding: 7px 0; display: flex; justify-content: space-between; align-items: center; gap: 12px; text-align: right; overflow-wrap: anywhere; }
    table.stack td::before { content: attr(data-label); color: var(--muted); font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.4px; text-align: left; flex: none; }
    table.stack td[colspan] { display: block; text-align: left; }
    table.stack td[colspan]::before { content: none; }
    table.stack td.row-actions { justify-content: stretch; }
    table.stack td.row-actions::before { content: none; }
    table.stack td.row-actions button { flex: 1; }
    .thumb { width: 96px; height: 64px; }
  }
</style>
</head>
<body>
<header>
  <div class="brand"><span class="brand-dot"></span> TripWire OS Fleet Console</div>
  <div id="header-user" class="hidden" style="display:flex;align-items:center;gap:12px;">
    <span id="whoami" class="muted"></span>
    <button class="secondary" data-action="refresh">Refresh</button>
    <button class="secondary" data-action="logout">Sign out</button>
  </div>
</header>

<div id="auth-view" class="container auth-wrap hidden">
  <div class="card">
    <h2 id="auth-title">Sign in to TripWire Fleet</h2>
    <p id="auth-subtitle" class="muted" style="margin-top:0;"></p>
    <div id="auth-error" class="error-box hidden"></div>
    <form id="auth-form">
      <label for="auth-username">Username</label>
      <input id="auth-username" required autocomplete="username" placeholder="admin">
      <label for="auth-password">Password</label>
      <input id="auth-password" type="password" required autocomplete="current-password" placeholder="At least 8 characters">
      <div id="setup-code-row" class="hidden">
        <label for="auth-setup-code">Setup code (printed in the server window)</label>
        <input id="auth-setup-code" autocomplete="off" placeholder="One-time code">
      </div>
      <button type="submit" style="width:100%;" id="auth-submit">Sign in</button>
    </form>
  </div>
</div>

<div id="app-view" class="container hidden">
  <div class="grid-4">
    <div class="stat"><div class="stat-label">Enrolled Laptops</div><div class="stat-val" id="stat-devices">0</div></div>
    <div class="stat"><div class="stat-label">Online Now</div><div class="stat-val" id="stat-online" style="color:var(--success)">0</div></div>
    <div class="stat"><div class="stat-label">Total Events</div><div class="stat-val" id="stat-events">0</div></div>
    <div class="stat"><div class="stat-label">Captured Photos</div><div class="stat-val" id="stat-images">0</div></div>
  </div>

  <div class="card">
    <div class="toolbar">
      <h2 style="margin:0;">Enrolled Laptops</h2>
      <button data-action="enroll">+ Enroll Laptop</button>
    </div>
    <div style="overflow-x:auto;">
      <table class="stack">
        <thead>
          <tr>
            <th>Laptop</th><th>Status</th><th>OS &amp; User</th><th>Last Seen</th><th>Remote Lock</th><th>Actions</th>
          </tr>
        </thead>
        <tbody id="devices-body"></tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <div class="toolbar">
      <h2 style="margin:0;">Security Events &amp; Captures</h2>
      <div class="toolbar-left">
        <select id="filter-device"><option value="">All laptops</option></select>
        <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;">
          <input type="checkbox" id="filter-risky" style="width:auto;margin:0;"> Risky only
        </label>
      </div>
    </div>
    <div style="overflow-x:auto;">
      <table class="stack">
        <thead>
          <tr>
            <th>Time</th><th>Laptop</th><th>Event</th><th>User</th><th>Flags</th><th>Photo</th>
          </tr>
        </thead>
        <tbody id="events-body"></tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h2>Remote Command Audit Log</h2>
    <div style="overflow-x:auto;">
      <table class="stack">
        <thead>
          <tr>
            <th>Issued</th><th>Laptop</th><th>Command</th><th>Issued By</th><th>Status</th><th>Result</th>
          </tr>
        </thead>
        <tbody id="commands-body"></tbody>
      </table>
    </div>
  </div>
</div>

<!-- Enroll Modal -->
<div id="enroll-modal" class="modal-backdrop">
  <div class="modal">
    <h2>Enroll a Laptop</h2>
    <div id="enroll-step-1">
      <label for="enroll-name">Laptop Name (e.g. "Engineering-Laptop-04")</label>
      <input id="enroll-name" placeholder="My Company Laptop">
      <div id="enroll-error" class="error-box hidden"></div>
      <div style="display:flex;gap:8px;justify-content:flex-end;">
        <button class="secondary" data-action="close" data-modal="enroll-modal">Cancel</button>
        <button data-action="submit-enroll">Generate Token</button>
      </div>
    </div>
    <div id="enroll-step-2" class="hidden">
      <div class="ok-box">Laptop enrolled! Save this one-time token - it will not be shown again.</div>
      <label>Run this command on the laptop to connect it:</label>
      <pre id="enroll-cli" class="code"></pre>
      <p class="muted" style="margin-top:0;">Tip: open this page on the laptop itself to enroll it, then copy and paste. In the TripWire app, Storage &gt; Fleet Server has a "Paste connect command" button.</p>
      <div style="display:flex;gap:8px;justify-content:flex-end;align-items:center;flex-wrap:wrap;">
        <span id="copy-note" class="muted hidden" style="margin-right:auto;"></span>
        <button class="secondary" data-action="copy-cli">Copy Command</button>
        <button data-action="enroll-done">Done</button>
      </div>
    </div>
  </div>
</div>

<!-- Remote Lock Modal -->
<div id="lock-modal" class="modal-backdrop">
  <div class="modal">
    <h2 style="color:#fca5a5;">Remote Lock Laptop</h2>
    <p class="muted">You are about to remotely lock <strong id="lock-device-name" style="color:var(--text);"></strong>. Confirm with your admin password.</p>
    <div id="lock-error" class="error-box hidden"></div>
    <form id="lock-form">
      <input type="hidden" id="lock-device-id">
      <label for="lock-reason">Reason (recorded in audit log)</label>
      <input id="lock-reason" placeholder="Suspected unauthorized access">
      <label for="lock-password">Admin Password</label>
      <input id="lock-password" type="password" required placeholder="Enter your password to confirm">
      <div style="display:flex;gap:8px;justify-content:flex-end;">
        <button type="button" class="secondary" data-action="close" data-modal="lock-modal">Cancel</button>
        <button type="submit" class="danger">Lock Laptop Now</button>
      </div>
    </form>
  </div>
</div>

<!-- Photo Viewer Modal -->
<div id="photo-modal" class="modal-backdrop">
  <div class="modal" style="max-width:760px;">
    <img id="photo-img" src="" alt="Captured evidence">
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <span id="photo-caption" class="muted"></span>
      <button class="secondary" data-action="close" data-modal="photo-modal">Close</button>
    </div>
  </div>
</div>

<script src="/app.js"></script>
</body>
</html>
"""

DASHBOARD_JS = r"""let authMode = 'login';
let devicesCache = [];

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function fmtTime(iso) {
  if (!iso) return 'Never';
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString();
}
async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    credentials: 'same-origin',
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ('Request failed: ' + res.status));
  return data;
}
function closeModal(id) { document.getElementById(id).classList.remove('open'); }

async function checkSession() {
  const me = await api('/api/auth/me');
  if (me.authenticated) {
    document.getElementById('auth-view').classList.add('hidden');
    document.getElementById('app-view').classList.remove('hidden');
    document.getElementById('header-user').classList.remove('hidden');
    document.getElementById('whoami').textContent = 'Signed in as ' + me.user.username;
    await refreshAll();
  } else {
    document.getElementById('app-view').classList.add('hidden');
    document.getElementById('header-user').classList.add('hidden');
    document.getElementById('auth-view').classList.remove('hidden');
    authMode = me.needs_setup ? 'setup' : 'login';
    document.getElementById('auth-title').textContent = me.needs_setup ? 'Create Fleet Admin Account' : 'Sign in to TripWire Fleet';
    document.getElementById('auth-subtitle').textContent = me.needs_setup
      ? 'First-time setup: create the administrator account for this server.'
      : 'Enter your administrator credentials to view laptop status and evidence.';
    document.getElementById('auth-submit').textContent = me.needs_setup ? 'Create Admin Account' : 'Sign in';
    document.getElementById('setup-code-row').classList.toggle('hidden', !me.needs_setup);
  }
}

async function submitAuth(e) {
  e.preventDefault();
  const errEl = document.getElementById('auth-error');
  errEl.classList.add('hidden');
  const username = document.getElementById('auth-username').value.trim();
  const password = document.getElementById('auth-password').value;
  try {
    await api(authMode === 'setup' ? '/api/auth/setup' : '/api/auth/login', {
      method: 'POST', body: JSON.stringify({ username, password, setup_code: document.getElementById('auth-setup-code').value.trim() }),
    });
    document.getElementById('auth-password').value = '';
    await checkSession();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
}

async function logout() {
  await api('/api/auth/logout', { method: 'POST' });
  await checkSession();
}

// Puts each column name on its cells, so the phone layout can show it.
function labelCells(tbody) {
  const heads = Array.from(tbody.closest('table').querySelectorAll('thead th')).map(th => th.textContent.trim());
  tbody.querySelectorAll('tr').forEach(tr => {
    Array.from(tr.children).forEach((td, i) => {
      if (td.hasAttribute('colspan') || !heads[i]) return;
      td.setAttribute('data-label', heads[i]);
      // One box per cell keeps a name and its second line together on the right.
      if (td.childNodes.length > 1 && !td.classList.contains('row-actions')) {
        const box = document.createElement('div');
        box.className = 'cell';
        while (td.firstChild) box.appendChild(td.firstChild);
        td.appendChild(box);
      }
    });
  });
}

async function refreshAll() {
  await Promise.all([loadDevices(), loadEvents(), loadCommands()]);
}

async function loadDevices() {
  const data = await api('/api/devices');
  devicesCache = data.devices || [];
  document.getElementById('stat-devices').textContent = devicesCache.length;
  document.getElementById('stat-online').textContent = devicesCache.filter(d => d.online).length;
  document.getElementById('stat-events').textContent = devicesCache.reduce((a, d) => a + (d.event_count || 0), 0);
  document.getElementById('stat-images').textContent = devicesCache.reduce((a, d) => a + (d.image_count || 0), 0);

  const select = document.getElementById('filter-device');
  const prev = select.value;
  select.innerHTML = '<option value="">All laptops</option>' + devicesCache.map(d =>
    `<option value="${esc(d.device_id)}">${esc(d.name)} (${esc(d.hostname || d.device_id)})</option>`
  ).join('');
  select.value = prev;

  const tbody = document.getElementById('devices-body');
  if (!devicesCache.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">No laptops enrolled yet. Click "+ Enroll Laptop" to connect your first machine.</td></tr>';
    return;
  }
  tbody.innerHTML = devicesCache.map(d => `
    <tr>
      <td><strong>${esc(d.name)}</strong><div class="muted">${esc(d.hostname || d.device_id)}</div></td>
      <td><span class="badge ${d.online ? 'online' : 'offline'}">${d.online ? 'Online' : 'Offline'}</span></td>
      <td>${esc(d.os_info || '-')}<div class="muted">${esc(d.username || '')} ${d.last_ip ? '· ' + esc(d.last_ip) : ''}</div></td>
      <td>${esc(fmtTime(d.last_seen_at))}</td>
      <td><span class="badge ${d.allow_remote_lock ? 'online' : ''}">${d.allow_remote_lock ? 'Enabled' : 'Disabled'}</span></td>
      <td class="row-actions">
        <button class="danger" data-action="lock" data-id="${esc(d.device_id)}" data-name="${esc(d.name)}">Remote Lock</button>
        <button class="secondary" data-action="delete" data-id="${esc(d.device_id)}" data-name="${esc(d.name)}">Remove</button>
      </td>
    </tr>
  `).join('');
  labelCells(tbody);
}

async function loadEvents() {
  const dev = document.getElementById('filter-device').value;
  const risky = document.getElementById('filter-risky').checked;
  const qs = new URLSearchParams();
  if (dev) qs.set('device_id', dev);
  if (risky) qs.set('risky_only', '1');
  const data = await api('/api/events?' + qs.toString());
  const events = data.events || [];
  const tbody = document.getElementById('events-body');
  if (!events.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">No events received yet.</td></tr>';
    return;
  }
  tbody.innerHTML = events.map(e => `
    <tr>
      <td>${esc(fmtTime(e.timestamp))}</td>
      <td><strong>${esc(e.device_name)}</strong></td>
      <td><span class="badge ${(e.event_type.includes('FAILED') || e.event_type.includes('USB') || e.event_type.includes('LOCK')) ? 'risk' : ''}">${esc(e.event_type)}</span></td>
      <td>${esc(e.username || '-')}</td>
      <td>${(e.risk_flags || []).map(f => `<span class="badge risk">${esc(f)}</span>`).join(' ') || '<span class="muted">-</span>'}</td>
      <td>${e.image_url ? `<img class="thumb" src="${esc(e.image_url)}" data-action="photo" data-url="${esc(e.image_url)}" data-caption="${esc(e.device_name + ' · ' + e.event_type + ' · ' + fmtTime(e.timestamp))}" alt="capture">` : '<span class="muted">-</span>'}</td>
    </tr>
  `).join('');
  labelCells(tbody);
}

async function loadCommands() {
  const data = await api('/api/commands');
  const cmds = data.commands || [];
  const tbody = document.getElementById('commands-body');
  if (!cmds.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">No remote commands issued yet.</td></tr>';
    return;
  }
  tbody.innerHTML = cmds.map(c => `
    <tr>
      <td>${esc(fmtTime(c.created_at))}</td>
      <td>${esc(c.device_name)}</td>
      <td><span class="badge risk">${esc(c.command_type)}</span></td>
      <td>${esc(c.issued_by)}</td>
      <td><span class="badge ${c.status === 'completed' ? 'online' : (c.status === 'pending' ? 'risk' : 'offline')}">${esc(c.status)}</span></td>
      <td class="muted">${esc(c.result_message || c.reason || '-')}</td>
    </tr>
  `).join('');
  labelCells(tbody);
}

function openEnrollModal() {
  document.getElementById('enroll-name').value = '';
  document.getElementById('enroll-error').classList.add('hidden');
  document.getElementById('enroll-step-1').classList.remove('hidden');
  document.getElementById('enroll-step-2').classList.add('hidden');
  document.getElementById('enroll-modal').classList.add('open');
}

async function submitEnroll() {
  const name = document.getElementById('enroll-name').value.trim();
  const errEl = document.getElementById('enroll-error');
  errEl.classList.add('hidden');
  try {
    const res = await api('/api/devices/enroll', { method: 'POST', body: JSON.stringify({ name }) });
    const origin = window.location.origin;
    const host = window.location.hostname;
    const local = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
    // Plain http to a phone or PC on the home network needs the laptop's consent.
    const httpFlag = (window.location.protocol === 'http:' && !local) ? ' --allow-insecure-http' : '';
    const cli = `tripwire server connect --url "${origin}" --device-id "${res.device_id}" --token "${res.device_token}" --allow-remote-lock${httpFlag}`;
    document.getElementById('enroll-cli').textContent = cli;
    document.getElementById('enroll-step-1').classList.add('hidden');
    document.getElementById('enroll-step-2').classList.remove('hidden');
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
}

function copyEnrollCli() {
  const text = document.getElementById('enroll-cli').textContent;
  const note = document.getElementById('copy-note');
  const done = ok => { note.textContent = ok ? 'Copied' : 'Press and hold the command to copy it'; note.classList.remove('hidden'); };
  // The clipboard API only exists on https or localhost pages; fall back for http on a home network.
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => done(true), () => done(fallbackCopy(text)));
  } else {
    done(fallbackCopy(text));
  }
}

function fallbackCopy(text) {
  const area = document.createElement('textarea');
  area.value = text; area.setAttribute('readonly', ''); area.style.position = 'fixed'; area.style.opacity = '0';
  document.body.appendChild(area); area.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (err) { ok = false; }
  area.remove();
  return ok;
}

function openLockModal(deviceId, name) {
  document.getElementById('lock-device-id').value = deviceId;
  document.getElementById('lock-device-name').textContent = name;
  document.getElementById('lock-reason').value = '';
  document.getElementById('lock-password').value = '';
  document.getElementById('lock-error').classList.add('hidden');
  document.getElementById('lock-modal').classList.add('open');
}

async function submitRemoteLock(e) {
  e.preventDefault();
  const deviceId = document.getElementById('lock-device-id').value;
  const reason = document.getElementById('lock-reason').value.trim();
  const password = document.getElementById('lock-password').value;
  const errEl = document.getElementById('lock-error');
  errEl.classList.add('hidden');
  try {
    await api(`/api/devices/${encodeURIComponent(deviceId)}/lock`, {
      method: 'POST',
      body: JSON.stringify({ password, reason }),
    });
    closeModal('lock-modal');
    await loadCommands();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
}

async function deleteDevice(deviceId, name) {
  if (!confirm(`Remove "${name}" and its synced events from this server?`)) return;
  await api(`/api/devices/${encodeURIComponent(deviceId)}`, { method: 'DELETE' });
  await refreshAll();
}

function openPhoto(url, caption) {
  document.getElementById('photo-img').src = url;
  document.getElementById('photo-caption').textContent = caption;
  document.getElementById('photo-modal').classList.add('open');
}

// All clicks go through data-action attributes, so no script runs from page markup
// (the Content-Security-Policy forbids inline scripts).
document.addEventListener('click', (ev) => {
  const el = ev.target.closest('[data-action]');
  if (!el) {
    if (ev.target.id === 'photo-modal') closeModal('photo-modal');
    return;
  }
  const d = el.dataset;
  switch (d.action) {
    case 'refresh': refreshAll(); break;
    case 'logout': logout(); break;
    case 'enroll': openEnrollModal(); break;
    case 'submit-enroll': submitEnroll(); break;
    case 'copy-cli': copyEnrollCli(); break;
    case 'enroll-done': closeModal('enroll-modal'); refreshAll(); break;
    case 'close': closeModal(d.modal); break;
    case 'lock': openLockModal(d.id, d.name); break;
    case 'delete': deleteDevice(d.id, d.name); break;
    case 'photo': openPhoto(d.url, d.caption); break;
  }
});
document.getElementById('auth-form').addEventListener('submit', submitAuth);
document.getElementById('lock-form').addEventListener('submit', submitRemoteLock);
document.getElementById('filter-device').addEventListener('change', loadEvents);
document.getElementById('filter-risky').addEventListener('change', loadEvents);

checkSession();
setInterval(() => {
  if (!document.getElementById('app-view').classList.contains('hidden')) refreshAll();
}, 15000);
"""

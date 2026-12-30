"""Self-contained HTML/CSS/JS Web Dashboard for TripWire OS Fleet Server.

It is also an installable app: a web app manifest, icons and a service
worker let a phone add it to the home screen and receive push notifications.
"""

from __future__ import annotations

from importlib import resources

APP_NAME = "TripWire Fleet"
THEME_COLOR = "#0b1020"
_ICONS = {"icon-192": "icon-192.png", "icon-512": "icon-512.png", "maskable-512": "maskable-512.png",
          "apple-touch-180": "apple-touch-180.png", "badge-96": "badge-96.png"}


def app_icon_png(name: str) -> bytes | None:
    """The PNG for /icons/<name>.png, or None."""
    filename = _ICONS.get(name)
    if not filename:
        return None
    try:
        return resources.files("tripwire.server").joinpath("static", filename).read_bytes()
    except (FileNotFoundError, OSError):
        return None


def web_manifest() -> dict:
    return {
        "name": "TripWire OS Fleet Console",
        "short_name": APP_NAME,
        "description": "Your laptops, their alerts, and remote lock, alarm and locate.",
        "id": "/",
        "start_url": "/?source=app",
        "scope": "/",
        "display": "standalone",
        "orientation": "portrait",
        "background_color": THEME_COLOR,
        "theme_color": THEME_COLOR,
        "icons": [
            {"src": "/icons/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/icons/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": "/icons/maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        ],
    }

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>TripWire OS - Fleet Security Console</title>
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" content="#0b1020">
<link rel="icon" type="image/png" href="/icons/icon-192.png">
<link rel="apple-touch-icon" href="/icons/apple-touch-180.png">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="TripWire">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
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
  tr.focus-row td { background: rgba(79, 140, 255, 0.18); transition: background 0.6s; }
  table.stack tr.focus-row { outline: 2px solid var(--accent); }
  .row-actions button { white-space: nowrap; overflow-wrap: normal; }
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
  .pair-code { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 34px; font-weight: 700; letter-spacing: 4px; text-align: center; padding: 10px; background: #070b16; border: 1px solid var(--border); border-radius: 8px; margin: 6px 0 10px; user-select: all; -webkit-user-select: all; }
  .qr-box { background: #ffffff; border-radius: 8px; padding: 8px; width: 220px; max-width: 70vw; margin: 8px auto; }
  .qr-box svg { width: 100%; height: auto; display: block; }
  .modal { max-height: calc(100vh - 32px); overflow-y: auto; }
  textarea { width: 100%; min-height: 90px; padding: 9px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-2); color: var(--text); font: inherit; font-size: 14px; margin-bottom: 12px; resize: vertical; }
  details summary { cursor: pointer; color: var(--muted); font-size: 13px; margin: 8px 0; }
  .loc a { color: var(--accent); }
  .allow-list { display: flex; flex-wrap: wrap; gap: 4px; justify-content: flex-end; }
  .codes { columns: 2; font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 15px; background: #070b16; border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; margin: 8px 0; }
  .link { background: none; border: 0; color: var(--accent); padding: 0; font-weight: 600; cursor: pointer; min-height: 0; }
  .link:hover { background: none; text-decoration: underline; }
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
    table.stack td.row-actions button { flex: 1 1 auto; min-width: 30%; }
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
    <button class="hidden" id="install-button" data-action="install">Install app</button>
    <button class="secondary" data-action="notifications">Alerts</button>
    <button class="secondary" data-action="security">Security</button>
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
      <div id="code-row" class="hidden">
        <label for="auth-code">6-digit code from your authenticator app</label>
        <input id="auth-code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="123456">
        <p class="muted" style="margin-top:-6px;">Lost your phone? <button type="button" class="link" data-action="use-recovery">Use a recovery code</button></p>
      </div>
      <div id="recovery-row" class="hidden">
        <label for="auth-recovery">Recovery code</label>
        <input id="auth-recovery" autocomplete="off" placeholder="ABCDE-FGHJK">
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
            <th>Laptop</th><th>Status</th><th>OS &amp; User</th><th>Last Seen</th><th>Location</th><th>Allowed</th><th>Actions</th>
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
        <button data-action="submit-enroll">Add laptop</button>
      </div>
    </div>
    <div id="enroll-step-2" class="hidden">
      <div class="ok-box">Laptop added. Now connect it with this pairing code (it works once, for 15 minutes).</div>
      <div id="pair-code" class="pair-code"></div>
      <p class="muted" style="margin:0 0 4px;">On the laptop, open the TripWire app, go to <strong>Storage</strong> and press <strong>Pair with code</strong>. Type this server address and the code:</p>
      <pre id="pair-url" class="code"></pre>
      <p class="muted" style="margin:8px 0 0;">Or press <strong>Scan QR code</strong> in the app and hold this screen up to the laptop's webcam:</p>
      <div id="pair-qr" class="qr-box"></div>
      <details>
        <summary>Use a terminal instead</summary>
        <pre id="enroll-cli" class="code"></pre>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span id="copy-note" class="muted hidden" style="margin-right:auto;"></span>
          <button class="secondary" data-action="copy-cli">Copy Command</button>
        </div>
      </details>
      <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:10px;">
        <button data-action="enroll-done">Done</button>
      </div>
    </div>
  </div>
</div>

<!-- Remote Command Modal (lock, alarm, message) -->
<div id="command-modal" class="modal-backdrop">
  <div class="modal">
    <h2 id="command-title" style="color:#fca5a5;">Remote Lock</h2>
    <p class="muted" id="command-intro"></p>
    <div id="command-error" class="error-box hidden"></div>
    <form id="command-form">
      <input type="hidden" id="command-device-id">
      <input type="hidden" id="command-type">
      <div id="command-message-row" class="hidden">
        <label for="command-message">Message to show on the laptop's screen</label>
        <textarea id="command-message" maxlength="300">This laptop has been reported lost. Please call the owner to return it.</textarea>
        <label style="display:flex;align-items:center;gap:6px;margin:-4px 0 12px;cursor:pointer;">
          <input type="checkbox" id="command-sound" style="width:auto;margin:0;"> Also sound the alarm
        </label>
      </div>
      <div id="command-seconds-row" class="hidden">
        <label for="command-seconds">How long (seconds, up to 300)</label>
        <input id="command-seconds" type="number" min="5" max="300" value="60">
      </div>
      <div id="command-pin-row" class="hidden">
        <label for="command-unlock-pin">Optional Owner Offline Unlock PIN (4+ chars, in case laptop has no Wi-Fi)</label>
        <input id="command-unlock-pin" type="password" autocomplete="off" placeholder="Optional offline unlock PIN">
      </div>
      <label for="command-reason">Reason (kept in the audit log)</label>
      <input id="command-reason" placeholder="Laptop missing">
      <label for="command-password">Your admin password</label>
      <input id="command-password" type="password" required autocomplete="current-password" placeholder="Enter your password to confirm">
      <div style="display:flex;gap:8px;justify-content:flex-end;">
        <button type="button" class="secondary" data-action="close" data-modal="command-modal">Cancel</button>
        <button type="submit" class="danger" id="command-submit">Send</button>
      </div>
    </form>
  </div>
</div>

<!-- Location History Modal -->
<div id="location-modal" class="modal-backdrop">
  <div class="modal">
    <h2>Where <span id="location-device-name"></span> has been</h2>
    <p class="muted" style="margin-top:0;">The most recent first. Approximate places come from the laptop's internet connection and can be off by a few kilometres.</p>
    <div id="location-list"></div>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:10px;">
      <button class="secondary" data-action="close" data-modal="location-modal">Close</button>
    </div>
  </div>
</div>

<!-- Notifications Modal -->
<div id="notify-modal" class="modal-backdrop">
  <div class="modal">
    <h2>Alerts on this phone</h2>
    <div id="notify-error" class="error-box hidden"></div>
    <div id="notify-ok" class="ok-box hidden"></div>
    <p class="muted" id="notify-intro" style="margin-top:0;">Get a notification on this phone or computer when something happens on one of your laptops, even when this app is closed.</p>
    <div id="notify-install-tip" class="hidden">
      <p class="muted"><strong>iPhone:</strong> notifications only work in the installed app. Press the Share button, then <strong>Add to Home Screen</strong>, open TripWire from the home screen and come back here.</p>
    </div>
    <div id="notify-actions" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
      <button id="notify-on" data-action="notify-on">Turn on for this phone</button>
      <button id="notify-off" class="secondary hidden" data-action="notify-off">Turn off for this phone</button>
      <button id="notify-test" class="secondary hidden" data-action="notify-test">Send a test</button>
    </div>
    <h3 style="font-size:14px;margin:6px 0;">Tell me when</h3>
    <div id="notify-types" style="display:flex;flex-direction:column;align-items:stretch;"></div>
    <p class="muted" id="notify-phones" style="font-size:12px;"></p>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:10px;">
      <button class="secondary" data-action="close" data-modal="notify-modal">Close</button>
    </div>
  </div>
</div>

<!-- Security Modal (two-step sign-in) -->
<div id="security-modal" class="modal-backdrop">
  <div class="modal">
    <h2>Two-step sign-in</h2>
    <div id="security-error" class="error-box hidden"></div>
    <div id="security-off" class="hidden">
      <p class="muted" style="margin-top:0;">Ask for a 6-digit code from an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, 2FAS or similar) as well as your password. Someone who learns your password still cannot sign in or lock your laptops.</p>
      <label for="security-password">Your password, to start</label>
      <input id="security-password" type="password" autocomplete="current-password">
      <div style="display:flex;gap:8px;justify-content:flex-end;">
        <button class="secondary" data-action="close" data-modal="security-modal">Cancel</button>
        <button data-action="totp-start">Set up</button>
      </div>
    </div>
    <div id="security-setup" class="hidden">
      <p class="muted" style="margin-top:0;">1. In the authenticator app, add an account and scan this code:</p>
      <div id="totp-qr" class="qr-box"></div>
      <p class="muted">Cannot scan? Type this key instead:</p>
      <pre id="totp-secret" class="code" style="text-align:center;font-size:15px;"></pre>
      <label for="totp-code">2. Type the 6-digit code the app now shows</label>
      <input id="totp-code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="123456">
      <div style="display:flex;gap:8px;justify-content:flex-end;">
        <button class="secondary" data-action="close" data-modal="security-modal">Cancel</button>
        <button data-action="totp-enable">Turn on</button>
      </div>
    </div>
    <div id="security-codes" class="hidden">
      <div class="ok-box">Two-step sign-in is on.</div>
      <p class="muted" style="margin-top:0;">Write these recovery codes down or print them, and keep them away from your phone. Each one signs you in once if the phone is lost. They are not shown again.</p>
      <div id="recovery-codes" class="codes"></div>
      <div style="display:flex;gap:8px;justify-content:flex-end;">
        <button data-action="close" data-modal="security-modal">I have saved them</button>
      </div>
    </div>
    <div id="security-on" class="hidden">
      <p class="muted" style="margin-top:0;">Two-step sign-in is <strong style="color:var(--success);">on</strong> for this account. If you lose both the phone and the recovery codes, run <code>tripwire server reset-2fa --username NAME</code> on the server computer.</p>
      <details>
        <summary>Turn it off</summary>
        <label for="security-off-password">Your password</label>
        <input id="security-off-password" type="password" autocomplete="current-password">
        <label for="security-off-code">A current 6-digit code</label>
        <input id="security-off-code" inputmode="numeric" maxlength="8">
        <div style="display:flex;justify-content:flex-end;"><button class="danger" data-action="totp-disable">Turn off</button></div>
      </details>
      <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:10px;">
        <button class="secondary" data-action="close" data-modal="security-modal">Close</button>
      </div>
    </div>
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
let twoStepOn = false;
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
  if (!res.ok) {
    const err = new Error(data.error || ('Request failed: ' + res.status));
    err.data = data;
    throw err;
  }
  return data;
}
function show(id, visible) { document.getElementById(id).classList.toggle('hidden', !visible); }
function showError(id, err) {
  const el = document.getElementById(id);
  el.textContent = err ? (err.message || String(err)) : '';
  el.classList.toggle('hidden', !err);
}
function mapLink(lat, lon) {
  const la = Number(lat).toFixed(5), lo = Number(lon).toFixed(5);
  return `https://www.openstreetmap.org/?mlat=${la}&mlon=${lo}#map=16/${la}/${lo}`;
}
function describeLocation(loc) {
  if (!loc) return '<span class="muted">-</span>';
  const parts = [];
  if (loc.place) parts.push(esc(loc.place));
  if (loc.latitude != null && loc.longitude != null) {
    const acc = loc.accuracy_m ? ` (within ${Math.round(loc.accuracy_m) >= 1000 ? Math.round(loc.accuracy_m / 1000) + ' km' : Math.round(loc.accuracy_m) + ' m'})` : '';
    parts.push(`<a href="${mapLink(loc.latitude, loc.longitude)}" target="_blank" rel="noopener noreferrer">Open map</a>${esc(acc)}`);
  }
  const net = loc.network || {};
  if (net.wifi) parts.push('Wi-Fi: ' + esc(net.wifi));
  if (net.public_ip) parts.push('Internet: ' + esc(net.public_ip));
  else if (loc.seen_from_ip) parts.push('From: ' + esc(loc.seen_from_ip));
  return `<div class="loc">${parts.join('<br>') || 'Network only'}<div class="muted">${esc(fmtTime(loc.recorded_at))}</div></div>`;
}
function closeModal(id) { document.getElementById(id).classList.remove('open'); }

async function checkSession() {
  const me = await api('/api/auth/me');
  if (me.authenticated) {
    document.getElementById('auth-view').classList.add('hidden');
    document.getElementById('app-view').classList.remove('hidden');
    document.getElementById('header-user').classList.remove('hidden');
    document.getElementById('whoami').textContent = 'Signed in as ' + me.user.username;
    twoStepOn = !!me.user.two_step;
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
      method: 'POST', body: JSON.stringify({
        username, password, setup_code: document.getElementById('auth-setup-code').value.trim(),
        code: document.getElementById('auth-code').value.trim(),
        recovery_code: document.getElementById('auth-recovery').value.trim(),
      }),
    });
    ['auth-password', 'auth-code', 'auth-recovery'].forEach(id => { document.getElementById(id).value = ''; });
    show('code-row', false); show('recovery-row', false);
    await checkSession();
  } catch (err) {
    if (err.data && err.data.needs_code) {
      if (document.getElementById('recovery-row').classList.contains('hidden')) show('code-row', true);
      document.getElementById('auth-code').focus();
    }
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
  applyFocus();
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
    tbody.innerHTML = '<tr><td colspan="7" class="muted">No laptops enrolled yet. Click "+ Enroll Laptop" to connect your first machine.</td></tr>';
    return;
  }
  tbody.innerHTML = devicesCache.map(d => `
    <tr data-device-row="${esc(d.device_id)}">
      <td><strong>${esc(d.name)}</strong><div class="muted">${esc(d.hostname || d.device_id)}</div></td>
      <td><span class="badge ${d.online ? 'online' : 'offline'}">${d.online ? 'Online' : 'Offline'}</span>${d.lost_mode_active ? ' <span class="badge offline">LOST MODE</span>' : ''}</td>
      <td>${esc(d.os_info || '-')}<div class="muted">${esc(d.username || '')} ${d.last_ip ? '· ' + esc(d.last_ip) : ''}</div></td>
      <td>${esc(fmtTime(d.last_seen_at))}</td>
      <td>${describeLocation(d.location)}</td>
      <td><div class="allow-list">
        <span class="badge ${d.allow_remote_lock ? 'online' : ''}">Lock ${d.allow_remote_lock ? 'on' : 'off'}</span>
        <span class="badge ${d.allow_remote_alarm ? 'online' : ''}">Alarm ${d.allow_remote_alarm ? 'on' : 'off'}</span>
        <span class="badge ${d.allow_lost_mode ? 'online' : ''}">Lost Mode ${d.allow_lost_mode ? 'on' : 'off'}</span>
        <span class="badge ${d.allow_location ? 'online' : ''}">Find ${d.allow_location ? 'on' : 'off'}</span>
      </div></td>
      <td class="row-actions">
        <button class="danger" data-action="command" data-type="LOCK_WORKSTATION" data-id="${esc(d.device_id)}" data-name="${esc(d.name)}">Lock</button>
        <button class="danger" data-action="command" data-type="${d.lost_mode_active ? 'LOST_MODE_OFF' : 'LOST_MODE_ON'}" data-id="${esc(d.device_id)}" data-name="${esc(d.name)}">${d.lost_mode_active ? 'Clear Lost Mode' : 'Lost Mode'}</button>
        <button class="danger" data-action="command" data-type="SOUND_ALARM" data-id="${esc(d.device_id)}" data-name="${esc(d.name)}">Alarm</button>
        <button class="secondary" data-action="command" data-type="SHOW_MESSAGE" data-id="${esc(d.device_id)}" data-name="${esc(d.name)}">Message</button>
        <button class="secondary" data-action="locate" data-id="${esc(d.device_id)}" data-name="${esc(d.name)}">Locate</button>
        <button class="secondary" data-action="locations" data-id="${esc(d.device_id)}" data-name="${esc(d.name)}">History</button>
        <button class="secondary" data-action="pair-again" data-id="${esc(d.device_id)}" data-name="${esc(d.name)}">Pair again</button>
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
    showPairing(res);
    const origin = window.location.origin;
    const host = window.location.hostname;
    const local = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
    // Plain http to a phone or PC on the home network needs the laptop's consent.
    const httpFlag = (window.location.protocol === 'http:' && !local) ? ' --allow-insecure-http' : '';
    const cli = `tripwire server pair --url "${res.server_url || origin}" --code "${res.pairing_code}" --allow-remote-lock --allow-remote-alarm --share-location${httpFlag}`;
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

function showPairing(res) {
  document.getElementById('pair-code').textContent = res.pairing_code || '';
  document.getElementById('pair-url').textContent = res.server_url || window.location.origin;
  document.getElementById('pair-qr').innerHTML = res.pair_qr_svg || '';
}

async function pairAgain(deviceId, name) {
  if (!confirm(`Make a new pairing code for "${name}"? When it is used, the laptop's old connection stops working.`)) return;
  try {
    const res = await api(`/api/devices/${encodeURIComponent(deviceId)}/pair`, { method: 'POST', body: '{}' });
    document.getElementById('enroll-error').classList.add('hidden');
    show('enroll-step-1', false); show('enroll-step-2', true);
    showPairing(res);
    document.getElementById('enroll-cli').textContent = `tripwire server pair --url "${res.server_url}" --code "${res.pairing_code}" --allow-remote-lock --allow-remote-alarm --share-location` +
      ((window.location.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname)) ? ' --allow-insecure-http' : '');
    document.getElementById('enroll-modal').classList.add('open');
  } catch (err) { alert(err.message); }
}

const COMMAND_TEXT = {
  LOCK_WORKSTATION: ['Remote Lock', 'locks the screen of', 'Lock Laptop Now'],
  SOUND_ALARM: ['Sound Alarm', 'plays a loud alarm (turning the volume up) and shows a full-screen note on', 'Sound Alarm'],
  SHOW_MESSAGE: ['Show Message', 'shows your message full screen on', 'Show Message'],
  LOST_MODE_ON: ['Enable Persistent Lost Mode', 'locks into full-screen alarm mode (surviving reboots until cleared from your phone) on', 'Engage Lost Mode'],
  LOST_MODE_OFF: ['Turn Off Lost Mode', 'clears Persistent Lost Mode and stops the alarm on', 'Turn Off Lost Mode'],
};

function openCommandModal(type, deviceId, name) {
  const [title, verb, button] = COMMAND_TEXT[type];
  document.getElementById('command-title').textContent = title;
  document.getElementById('command-intro').textContent = `This ${verb} "${name}" the next time it checks in (within about 15 seconds when it is online). Confirm with your admin password.`;
  document.getElementById('command-submit').textContent = button;
  document.getElementById('command-device-id').value = deviceId;
  document.getElementById('command-type').value = type;
  show('command-message-row', type === 'SHOW_MESSAGE' || type === 'LOST_MODE_ON');
  show('command-seconds-row', type === 'SOUND_ALARM' || type === 'SHOW_MESSAGE');
  show('command-pin-row', type === 'LOST_MODE_ON');
  if (type === 'LOST_MODE_ON') {
    document.getElementById('command-sound').checked = true;
  }
  document.getElementById('command-unlock-pin').value = '';
  document.getElementById('command-reason').value = '';
  document.getElementById('command-password').value = '';
  showError('command-error', null);
  document.getElementById('command-modal').classList.add('open');
}

async function submitCommand(e) {
  e.preventDefault();
  const deviceId = document.getElementById('command-device-id').value;
  const type = document.getElementById('command-type').value;
  const body = {
    type, password: document.getElementById('command-password').value,
    reason: document.getElementById('command-reason').value.trim(),
    message: document.getElementById('command-message').value.trim(),
    sound: document.getElementById('command-sound').checked,
    seconds: Number(document.getElementById('command-seconds').value) || 60,
    unlock_pin: document.getElementById('command-unlock-pin').value.trim(),
  };
  try {
    await api(`/api/devices/${encodeURIComponent(deviceId)}/command`, { method: 'POST', body: JSON.stringify(body) });
    closeModal('command-modal');
    await loadCommands();
  } catch (err) { showError('command-error', err); }
}

async function locateDevice(deviceId, name) {
  try {
    await api(`/api/devices/${encodeURIComponent(deviceId)}/command`, { method: 'POST', body: JSON.stringify({ type: 'LOCATE' }) });
    alert(`Asked "${name}" where it is. When it is online it answers within about 30 seconds; press Refresh to see it.`);
    await loadCommands();
  } catch (err) { alert(err.message); }
}

async function openLocations(deviceId, name) {
  document.getElementById('location-device-name').textContent = name;
  const list = document.getElementById('location-list');
  list.innerHTML = '<p class="muted">Loading...</p>';
  document.getElementById('location-modal').classList.add('open');
  try {
    const data = await api(`/api/devices/${encodeURIComponent(deviceId)}/locations`);
    const items = data.locations || [];
    list.innerHTML = items.length ? items.map(loc => `<div class="card" style="padding:10px 12px;margin-bottom:8px;">${describeLocation(loc)}</div>`).join('')
      : '<p class="muted">No location yet. Turn on Find my laptop in the TripWire app on that laptop (Storage page), then press Locate.</p>';
  } catch (err) { list.innerHTML = `<div class="error-box">${esc(err.message)}</div>`; }
}

function openSecurity() {
  showError('security-error', null);
  ['security-password', 'totp-code', 'security-off-password', 'security-off-code'].forEach(id => { document.getElementById(id).value = ''; });
  show('security-off', !twoStepOn); show('security-on', twoStepOn); show('security-setup', false); show('security-codes', false);
  document.getElementById('security-modal').classList.add('open');
}

async function totpStart() {
  try {
    const res = await api('/api/auth/2fa/start', { method: 'POST', body: JSON.stringify({ password: document.getElementById('security-password').value }) });
    document.getElementById('totp-qr').innerHTML = res.qr_svg;
    document.getElementById('totp-secret').textContent = res.secret;
    showError('security-error', null);
    show('security-off', false); show('security-setup', true);
    document.getElementById('totp-code').focus();
  } catch (err) { showError('security-error', err); }
}

async function totpEnable() {
  try {
    const res = await api('/api/auth/2fa/enable', { method: 'POST', body: JSON.stringify({ code: document.getElementById('totp-code').value.trim() }) });
    document.getElementById('recovery-codes').innerHTML = res.recovery_codes.map(c => `<div>${esc(c)}</div>`).join('');
    twoStepOn = true;
    showError('security-error', null);
    show('security-setup', false); show('security-codes', true);
  } catch (err) { showError('security-error', err); }
}

async function totpDisable() {
  try {
    await api('/api/auth/2fa/disable', { method: 'POST', body: JSON.stringify({
      password: document.getElementById('security-off-password').value,
      code: document.getElementById('security-off-code').value.trim(),
      recovery_code: document.getElementById('security-off-code').value.trim().length > 8 ? document.getElementById('security-off-code').value.trim() : '',
    }) });
    twoStepOn = false;
    closeModal('security-modal');
    alert('Two-step sign-in is off.');
  } catch (err) { showError('security-error', err); }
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

// ---- Installable app and notifications ----
let installPrompt = null;
let swRegistration = null;
const standalone = () => window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
const isIOS = () => /iphone|ipad|ipod/i.test(navigator.userAgent);

window.addEventListener('beforeinstallprompt', (ev) => {
  ev.preventDefault();
  installPrompt = ev;
  show('install-button', true);
});
window.addEventListener('appinstalled', () => { installPrompt = null; show('install-button', false); });

async function installApp() {
  if (!installPrompt) return;
  installPrompt.prompt();
  await installPrompt.userChoice.catch(() => null);
  installPrompt = null;
  show('install-button', false);
}

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').then(reg => { swRegistration = reg; }).catch(() => {});
  navigator.serviceWorker.addEventListener('message', (ev) => {
    if (ev.data && ev.data.type === 'open') openFromNotification(ev.data.url);
  });
}

function keyBytes(b64) {
  const pad = '='.repeat((4 - b64.length % 4) % 4);
  const raw = atob((b64 + pad).replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
async function currentSubscription() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) return null;
  const reg = swRegistration || await navigator.serviceWorker.ready;
  return reg.pushManager.getSubscription();
}
function phoneLabel() {
  const ua = navigator.userAgent;
  const kind = /android/i.test(ua) ? 'Android' : isIOS() ? 'iPhone' : /windows/i.test(ua) ? 'Windows' : /mac/i.test(ua) ? 'Mac' : 'Browser';
  return kind + (standalone() ? ' app' : ' browser');
}

let notifyConfig = null;
async function openNotifications() {
  showError('notify-error', null); show('notify-ok', false);
  document.getElementById('notify-modal').classList.add('open');
  try { notifyConfig = await api('/api/push/config'); } catch (err) { showError('notify-error', err); return; }
  const supported = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  show('notify-install-tip', isIOS() && !standalone());
  const types = document.getElementById('notify-types');
  types.innerHTML = Object.entries(notifyConfig.types).map(([key, label]) =>
    `<label style="display:flex;gap:8px;align-items:flex-start;margin:6px 0;cursor:pointer;text-align:left;">
       <input type="checkbox" data-pref="${esc(key)}" style="width:auto;margin:3px 0 0;" ${notifyConfig.prefs[key] ? 'checked' : ''}>
       <span>${esc(label)}</span></label>`).join('');
  const phones = notifyConfig.phones || [];
  document.getElementById('notify-phones').textContent = phones.length
    ? `Alerts go to ${phones.length} phone${phones.length > 1 ? 's' : ''} or browser${phones.length > 1 ? 's' : ''}: ` + phones.map(p => p.label || 'unnamed').join(', ') + '.'
    : 'No phone gets alerts yet.';
  if (!notifyConfig.available) {
    showError('notify-error', new Error(notifyConfig.problem));
  } else if (!supported) {
    showError('notify-error', new Error(isIOS() ? 'Install the app first (see below), then open it from the home screen.' : 'This browser cannot receive notifications. Use Chrome, Edge, Firefox or Safari.'));
  } else if (!window.isSecureContext) {
    showError('notify-error', new Error('Notifications need https://. Open this page over https.'));
  }
  const sub = supported ? await currentSubscription().catch(() => null) : null;
  const on = !!sub;
  const usable = notifyConfig.available && supported && window.isSecureContext;
  show('notify-on', !on); show('notify-off', on); show('notify-test', on);
  document.getElementById('notify-on').disabled = !usable;
}

async function notifyOn() {
  showError('notify-error', null); show('notify-ok', false);
  try {
    const permission = await Notification.requestPermission();
    if (permission !== 'granted') throw new Error('Notifications are blocked. Allow them for this site in the phone settings, then try again.');
    const reg = swRegistration || await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes(notifyConfig.public_key) });
    await api('/api/push/subscribe', { method: 'POST', body: JSON.stringify({ subscription: sub.toJSON(), label: phoneLabel() }) });
    await openNotifications();
    const ok = document.getElementById('notify-ok'); ok.textContent = 'Alerts are on for this phone.'; show('notify-ok', true);
  } catch (err) { showError('notify-error', err); }
}

async function notifyOff() {
  showError('notify-error', null);
  try {
    const sub = await currentSubscription();
    if (sub) {
      await api('/api/push/unsubscribe', { method: 'POST', body: JSON.stringify({ endpoint: sub.endpoint }) });
      await sub.unsubscribe();
    }
    await openNotifications();
  } catch (err) { showError('notify-error', err); }
}

async function notifyTest() {
  showError('notify-error', null); show('notify-ok', false);
  try {
    const res = await api('/api/push/test', { method: 'POST', body: '{}' });
    const ok = document.getElementById('notify-ok');
    ok.textContent = `Sent to ${res.sent} phone${res.sent > 1 ? 's' : ''}. It should arrive in a few seconds.`;
    show('notify-ok', true);
  } catch (err) { showError('notify-error', err); }
}

async function savePrefs() {
  const prefs = {};
  document.querySelectorAll('#notify-types [data-pref]').forEach(box => { prefs[box.dataset.pref] = box.checked; });
  try { await api('/api/push/prefs', { method: 'POST', body: JSON.stringify({ prefs }) }); }
  catch (err) { showError('notify-error', err); }
}

let focusDevice = new URLSearchParams(location.search).get('device');
let focusAction = new URLSearchParams(location.search).get('action');
function openFromNotification(url) {
  try {
    const params = new URL(url, location.origin).searchParams;
    focusDevice = params.get('device'); focusAction = params.get('action');
  } catch (e) { focusDevice = null; focusAction = null; }
  refreshAll();
}
function applyFocus() {
  if (!focusDevice) return;
  const row = document.querySelector(`[data-device-row="${CSS.escape(focusDevice)}"]`);
  const filter = document.getElementById('filter-device');
  if (filter && [...filter.options].some(o => o.value === focusDevice)) { filter.value = focusDevice; loadEvents(); }
  if (row) {
    row.classList.add('focus-row');
    row.scrollIntoView({ behavior: 'smooth', block: 'center' });
    setTimeout(() => row.classList.remove('focus-row'), 4000);
  }
  // The Lock and Alarm buttons on a notification open the same form as here; it still asks for the password.
  const type = { lock: 'LOCK_WORKSTATION', alarm: 'SOUND_ALARM' }[focusAction];
  const device = devicesCache.find(d => d.device_id === focusDevice);
  if (type && device) openCommandModal(type, device.device_id, device.name);
  focusDevice = null; focusAction = null;
  if (location.search) history.replaceState(null, '', '/');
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
    case 'command': openCommandModal(d.type, d.id, d.name); break;
    case 'locate': locateDevice(d.id, d.name); break;
    case 'locations': openLocations(d.id, d.name); break;
    case 'pair-again': pairAgain(d.id, d.name); break;
    case 'security': openSecurity(); break;
    case 'install': installApp(); break;
    case 'notifications': openNotifications(); break;
    case 'notify-on': notifyOn(); break;
    case 'notify-off': notifyOff(); break;
    case 'notify-test': notifyTest(); break;
    case 'totp-start': totpStart(); break;
    case 'totp-enable': totpEnable(); break;
    case 'totp-disable': totpDisable(); break;
    case 'use-recovery': show('code-row', false); show('recovery-row', true); document.getElementById('auth-recovery').focus(); break;
    case 'delete': deleteDevice(d.id, d.name); break;
    case 'photo': openPhoto(d.url, d.caption); break;
  }
});
document.getElementById('auth-form').addEventListener('submit', submitAuth);
document.getElementById('command-form').addEventListener('submit', submitCommand);
document.getElementById('filter-device').addEventListener('change', loadEvents);
document.getElementById('filter-risky').addEventListener('change', loadEvents);
document.getElementById('notify-types').addEventListener('change', savePrefs);

checkSession();
setInterval(() => {
  if (!document.getElementById('app-view').classList.contains('hidden')) refreshAll();
}, 15000);
"""

# The service worker: shows push notifications (even when the app is closed),
# opens the right laptop when one is tapped, and shows a short page when the
# server cannot be reached. It never caches laptops, events or photos.
SERVICE_WORKER_JS = r"""const OFFLINE_PAGE = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>TripWire Fleet</title>
<style>body{margin:0;font-family:system-ui,sans-serif;background:#0b1020;color:#e8eefc;display:flex;min-height:100vh;align-items:center;justify-content:center;text-align:center;padding:24px}
p{color:#93a3c7;line-height:1.5}button{margin-top:16px;background:#4f8cff;color:#fff;border:0;border-radius:8px;padding:12px 20px;font-size:16px}</style></head>
<body><div><h1>Cannot reach your Fleet Server</h1><p>Check that this phone is online and that the server computer is running.<br>Alerts still arrive when it is back.</p>
<button onclick="location.reload()">Try again</button></div></body></html>`;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

self.addEventListener('fetch', (event) => {
  if (event.request.mode !== 'navigate') return;
  event.respondWith(fetch(event.request).catch(() =>
    new Response(OFFLINE_PAGE, { headers: { 'Content-Type': 'text/html; charset=utf-8' } })));
});

async function photoData(url) {
  try {
    const res = await fetch(url, { credentials: 'include' });
    if (!res.ok) return undefined;
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length > 400000) return undefined;
    let text = '';
    for (let i = 0; i < buf.length; i += 0x8000) text += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
    return `data:${res.headers.get('Content-Type') || 'image/jpeg'};base64,${btoa(text)}`;
  } catch (e) {
    return undefined;
  }
}

self.addEventListener('push', (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (e) { data = { body: event.data ? event.data.text() : '' }; }
  const url = data.device_id ? `/?device=${encodeURIComponent(data.device_id)}` : '/';
  event.waitUntil((async () => {
    const options = {
      body: data.body || '',
      icon: '/icons/icon-192.png',
      badge: '/icons/badge-96.png',
      tag: (data.kind || 'tripwire') + ':' + (data.device_id || ''),
      renotify: true,
      requireInteraction: data.kind !== 'test',
      timestamp: Date.now(),
      data: { url, device_id: data.device_id || '' },
    };
    if (Array.isArray(data.actions) && data.actions.length) {
      options.actions = data.actions;
    }
    if (data.image) {
      const image = await photoData(data.image);
      if (image) options.image = image;
    }
    await self.registration.showNotification(data.title || 'TripWire', options);
  })());
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const meta = event.notification.data || {};
  let url = meta.url || '/';
  if (event.action && meta.device_id && (event.action === 'lock' || event.action === 'alarm')) {
    url = '/?device=' + encodeURIComponent(meta.device_id) + '&action=' + encodeURIComponent(event.action);
  }
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of windows) {
      if (new URL(client.url).origin === self.location.origin) {
        await client.focus();
        client.postMessage({ type: 'open', url });
        return;
      }
    }
    await self.clients.openWindow(url);
  })());
});

self.addEventListener('pushsubscriptionchange', (event) => {
  // The push service replaced this phone's address: sign it up again.
  event.waitUntil((async () => {
    const config = await fetch('/api/push/config', { credentials: 'include' }).then(r => r.ok ? r.json() : null).catch(() => null);
    if (!config || !config.public_key) return;
    const pad = '='.repeat((4 - config.public_key.length % 4) % 4);
    const key = Uint8Array.from(atob((config.public_key + pad).replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    const sub = await self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
    await fetch('/api/push/subscribe', {
      method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ subscription: sub.toJSON(), label: 'Renewed' }),
    });
  })());
});
"""

# TripWire OS

TripWire OS is a modular, local-first laptop intrusion detection and physical boot hardening suite. It combines a lightweight headless Python agent (`tripwire` / `tripwire-agent` CLI), a Tkinter desktop companion app (`TripWire OS`), and guarded PowerShell helpers for Windows logon scheduling and OS-aware BitLocker setup.

**Downloads & Releases Hub (GitHub Pages):** https://rauell1.github.io/tripwire-os/  
**GitHub Releases (SHA-256 checksummed, with build provenance attestations):** https://github.com/rauell1/tripwire-os/releases

> **Privacy and safety defaults:** the webcam is disabled by default. Enable it explicitly in the app or config, keep the operating-system camera indicator visible, and follow local law and workplace/household consent requirements. TripWire OS is designed for a device you own or administer; it does not bypass logins, hide itself, or disable camera/privacy controls. Vault images and logs are ordinary files and are **not encrypted by TripWire**; use an encrypted external volume and protect its physical access. Without a verified external vault, events are queued locally and image capture is skipped by default.

## Motivation and threat model

TripWire OS addresses a defensive, owner-administered-device use case: detect signs of unauthorized access and improve resistance to offline or physical boot bypass.

1. **Physical / boot bypasses:** unencrypted storage, missing BIOS/UEFI passwords, or unrestricted external USB boot can let an attacker read files or tamper with binaries without passing OS login.
2. **Unlocked sessions and account abuse:** walk-away unlocked screens, exposed remote sessions, or local privilege issues can permit actions under an active session.
3. **Forensic audit trails:** failed logons (Windows Security Event ID `4625`), interactive successes (`4624`), workstation lock/unlock (`4800`/`4801`), off-hours activity, post-failure unlocks, and removable-storage connections provide structured clues. No single event proves intrusion or proves a device is clean.

The background agent handles low-overhead event polling and structured evidence logging. The desktop companion app provides visible controls, evidence browsing, camera and external-drive tests, OS-aware physical hardening checks, and direct SHA-256 verified GitHub updates.

## What is included

- **Headless Agent & CLI (`tripwire` and `tripwire-agent`):**
  - Windows Security log polling for failed/successful interactive logons and workstation lock/unlock events (`4625`, `4624`, `4800`, `4801`), with off-hours and recent-failure correlation flags (`off_hours`, `success_after_recent_failure`).
  - Linux auth-log monitoring for common SSH/PAM failures and successes (from `/var/log/auth.log` or `/var/log/secure`, or the systemd journal on distributions without them), sysfs detection of USB/removable block-device arrival/removal (even before mounting), and external-mount detection (reported as `EXTERNAL_MOUNT_ADDED`/`EXTERNAL_MOUNT_REMOVED` so one USB insert is not logged twice).
  - USB storage arrival/removal monitoring on Windows and Linux, plus external-mount detection on Linux/macOS. Devices already attached at startup are baselined so only subsequent transitions are reported.
  - Rate-limited, opt-in webcam evidence capture via optional OpenCV. Failed events are always logged even when the camera is disabled, busy, covered, or unavailable.
  - Verified external vault layout (`TripWire_Vault/`) with JSONL, CSV, and per-event JSON records, plus a local metadata-only fallback queue when the external drive is disconnected.
- **Desktop Companion App (`TripWire OS`):**
  - **Setup guide:** opens on first launch and walks through the USB vault, webcam photo, auto-start, Start menu and desktop alerts. Reopen it from Settings.
  - **Phone alerts:** the laptop sends an alert, with the camera photo, straight to the phone you carry through the free ntfy app, a Telegram bot or email. No server is needed, it works wherever the phone is, and each person sets up their own phone in **Settings > Phone alerts**. See [docs/PHONE-ALERTS.md](docs/PHONE-ALERTS.md).
  - **Lost Mode (off by default):** a full screen message and alarm that come back after a restart, for a laptop that is really gone. See [docs/LOST-MODE.md](docs/LOST-MODE.md).
  - **Desktop alerts:** a notification for a wrong password, repeated wrong passwords, a sign-in right after a wrong password, or a USB drive plugged in while the screen is locked (at most one of each kind every 30 seconds). Set `alerts.desktop_notifications` to `false` to turn them off. Windows uses the notification area, macOS `osascript` and Linux `notify-send`.
  - **Overview:** a 14-day activity chart (click a day to see its events), a guided 4-step Quick Setup Checklist (it folds away once everything is done), color-coded status cards, one Start or Stop button for the agent, Windows auto-start at sign-in task controls, a Recent activity list, and automatic startup update notifications.
  - **Rules & Camera:** visual checkboxes for photo capture triggers (`LOGIN_FAILED`, `SESSION_UNLOCKED`, `LOGIN_SUCCEEDED`, `USB_STORAGE_CONNECTED`), webcam device number, off-hours schedule, photo cooldown, local fallback toggle, monitor toggles with a short explanation of each, and one-click webcam testing. Fields are checked as you type, and the Save button shows when there are unsaved changes.
  - **Storage:** one-click "Use Selected Drive & Set Up Vault" workflow for detected USB/external drives, live vault status, write test, and auto-filled volume identity checks (folded away under "Advanced drive identity").
  - **Evidence:** plain-English event names (`Wrong Password Attempt`, `USB Drive Connected`, `Screen Unlocked`), times in your local time zone, rows tinted by risk, search as you type (Ctrl+F), filters by type, day or risky only, photo thumbnails, a full-size photo viewer with Previous and Next, export to CSV or a black and white PDF report for any date range, a "Send Test Alert" verification button, and a human-readable event summary with an optional raw JSON toggle.
  - **Settings:** theme, accent colour, text size and compact layout, desktop alerts on or off (with a test button), phone alerts, keep running in the notification area on close (Windows), the setup guide, and an About box with Copy diagnostics.
  - **Protection:** color-coded status cards (OS & Edition, Disk Encryption, TPM, Secure Boot), plain-English next-step guidance, one-click "Relaunch as Administrator" on Windows, guarded BitLocker setup, and manual BIOS/UEFI checklist.
  - **Updates:** check GitHub Releases directly from inside the app, view release notes and SHA-256 checksums, download and strictly verify assets against `SHA256SUMS.txt`, and install updates automatically.

**Appearance and shortcuts:** the app opens in light mode. Click **Theme** at the bottom of the sidebar to switch between Light, Dark and System (follow your system setting), or use the **Settings** page for the theme, accent colour, text size and compact layout; the choices are saved in `ui-settings.json` in the state folder. Ctrl+1 to Ctrl+7 (Cmd on macOS) switch pages, Ctrl+F searches Evidence, F5 or Ctrl+R refreshes the current page, and Ctrl+S saves Rules & Camera. On Windows the app is DPI aware, so it stays sharp on scaled displays.

**Session boundary:** the bundled Windows task runs as the interactive user so session-bound camera permissions can work. It does not run before the first user sign-in, and an OS privacy switch, locked desktop, camera contention, or missing permission may prevent a frame. Windows Security events discovered from before agent startup are logged without misattributing a later camera frame. This suite does not install a privileged pre-logon service.

## Repository layout

```text
src/tripwire/
  cli.py, config.py, models.py
  core/             event engine, cooldowns, camera capture, and GitHub SHA-256 updater
  monitors/         Windows Security/USB and Linux auth/USB/mount detectors
  storage/          external-volume verification, TripWire_Vault, and fallback queue
  hardening/        read-only OS/device checks and guarded BitLocker launcher
  ui/               Tkinter desktop companion app
  scripts/          guarded PowerShell helpers (BitLocker + Windows scheduled task)
docs/               GitHub Pages downloads and releases hub (live-synced with GitHub Releases)
scripts/            PyInstaller entry point for standalone Windows releases
tests/              unit tests for config, engine, monitors, storage, and updater
.github/workflows/  CI tests, SHA-256 checksummed release pipeline, and GitHub Pages deployment
```

The monitor, storage, and event layers are pluggable. Additional detectors can implement `BaseMonitor.poll()`, and new alert or storage backends can be added without coupling them to the UI.

## Download and install

### Option 1: Standalone Windows Release (no Python required)

1. Open the beginner-friendly downloads page at https://rauell1.github.io/tripwire-os/ (or [GitHub Releases](https://github.com/rauell1/tripwire-os/releases)).
2. Download the latest `TripWireOS-vX.Y.Z-windows-x64.exe` and `SHA256SUMS.txt`.
3. Verify the SHA-256 checksum in PowerShell:

```powershell
Get-FileHash .\TripWireOS-v1.5.0-windows-x64.exe -Algorithm SHA256
```

4. Double-click the `.exe` to open the Desktop Companion App. On the **Updates** page, click **Add to Start menu** so you can open it later by searching for "TripWire OS". Updates keep the file name in step with the version.

### Option 2: Python package (Windows, Linux, macOS)

Python 3.10 or newer is required. Tkinter is included with most Python distributions (on Debian/Ubuntu, install `python3-tk` if needed).

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Windows cmd.exe: .venv\Scripts\activate.bat
# Linux/macOS: source .venv/bin/activate
python -m pip install -e .
# Optional webcam capture and JPEG preview support:
python -m pip install -e ".[camera,preview]"
# Phone notifications from the Fleet Server:
python -m pip install -e ".[server]"
tripwire init
tripwire status
tripwire gui
```

Or run directly from a checkout with `PYTHONPATH=src python -m tripwire ...` (PowerShell: `$env:PYTHONPATH='src'; python -m tripwire ...`).

## Storage vault (`TripWire_Vault/`) & Fleet Server

TripWire OS defaults to **Local Vault mode** (`storage.mode: "local"`), storing captured photos and tamper-evident hash-chained logs directly in your per-user local state folder (`%LOCALAPPDATA%\TripWire\TripWire_Vault\` on Windows or `~/.local/state/tripwire/TripWire_Vault/` on Linux/macOS), so no permanently plugged-in USB drive is required. USB monitoring remains active to detect unauthorized USB drives inserted into the laptop.

- **Retention & quotas:** `storage.retention_days` (default `30`) and `storage.max_captures_mb` (default `500`) automatically prune old captures.
- **Tamper-evident logs:** `storage.hash_chain` (default `true`) chains every record in `logs/events.jsonl` (`prev_hash` / `record_hash`) and signs new records with HMAC-SHA256 using a secret key kept in the state folder, not on the vault. A copy of the newest record's hash is also kept there, so records cut off the end are detected too. Run `tripwire vault verify` or click **Verify Log Integrity** in the app to check for tampering.
- **Encrypted USB vault:** on Windows Pro, **Storage > Encrypt the vault drive...** protects the USB vault with BitLocker To Go and a password; this PC unlocks it automatically.
- **Optional External USB Vault:** Set `storage.mode: "external"` and `storage.mount_path` to a mounted external volume root (for example `E:\` or `/media/alex/SECURE_USB`) if you prefer external-only evidence storage. On Windows, external writes verify the opened handle's volume serial before writing payload bytes.

```text
<vault-root>/TripWire_Vault/
  captures/                    timestamped JPEGs (only when opted in)
  logs/events.jsonl            SHA-256 hash-chained append-only event stream
  logs/events.csv              spreadsheet-friendly index
  logs/events/<event-id>.json  canonical per-event records
```

### Self-hosted Fleet Server & Remote Lock

Run a zero-dependency self-hosted server (`SQLite` + built-in Web Dashboard) to monitor multiple company or personal laptops, review synced events and captured photos, and issue password-confirmed **Remote Lock** commands:

```bash
# 1. Start the Fleet Server. It prints a one-time setup code; type it on the page to create the admin account.
#    On a network address it needs HTTPS: give it a certificate, or run it behind an HTTPS proxy with --secure-cookies.
tripwire server start --host 0.0.0.0 --port 8787 --tls-cert fullchain.pem --tls-key privkey.pem

# 2. In the Fleet Console press "+ Enroll Laptop". It shows a pairing code such as K7QX-M2PW and a QR code.
#    On the laptop, in the app: Storage > Pair with code (or Scan QR code). Or in a terminal:
tripwire server pair --url "https://tripwire.example.com" --code K7QX-M2PW --allow-remote-lock --allow-remote-alarm --share-location
```

**Pairing code:** works once, for 15 minutes, and gives the laptop its own token. **Pair again** in the Fleet Console makes a new code. The older `tripwire server connect --device-id ... --token ...` still works.

**Two-step sign-in:** press **Security** in the Fleet Console to ask for a 6-digit code from an authenticator app as well as the password. You get 10 one-time recovery codes. If both the phone and the codes are lost, run `tripwire server reset-2fa --username NAME` on the server computer.

**Alarm, message and find my laptop:** **Alarm** plays a loud sound and **Message** shows a full screen message such as a phone number to call, for up to 5 minutes. **Locate** asks a laptop where it is right now (Windows location services, or an approximate place from its internet connection) and **History** shows where it has been, with a map link. Each laptop must allow these itself (`server.allow_remote_alarm` and `server.share_location`, both off by default), and alarm and message ask for the admin password.

**Phone app and notifications:** the Fleet Console installs as an app on Android and iPhone, and your phone gets a notification for a wrong password (with the photo), a sign in right after a wrong password, a USB drive plugged in while locked, or a laptop that stopped reporting. Each release also has an Android app, `TripWireOS-<version>-android.apk`. The server needs HTTPS and `python -m pip install cryptography`; give it the app's key with `--android-app-fingerprint`. See [docs/MOBILE-APP.md](docs/MOBILE-APP.md).

**Server on your phone or a home PC:** see [docs/PHONE.md](docs/PHONE.md). The Fleet Console fits a phone screen, the server runs on Android with Termux, and laptops connect over your home network with `--allow-insecure-http` (or over HTTPS with your own certificate and `--ca-file`). In the app, **Storage > Paste connect command** and **Test connection** fill in and check the settings for you.

Wrong passwords are throttled, the dashboard sends a strict Content Security Policy and refuses cross-site requests, and laptops refuse to send their token over plain HTTP to another computer unless you allow it for your home network. Plain HTTP to a public internet address is always refused. Remote lock is **opt-in per laptop** (`server.allow_remote_lock: false` by default) and requires the administrator to re-enter their password in the Fleet Console before queueing a `LOCK_WORKSTATION` command. Each lock runs once and expires if the laptop does not collect it within an hour. Every remote lock attempt (`REMOTE_LOCK_EXECUTED` / `REMOTE_LOCK_DENIED`) is logged locally and on the server.

## Agent and CLI commands

```bash
tripwire init                          # create a safe-default config.json (local vault mode)
tripwire agent                         # run the foreground monitor (Ctrl+C to stop)
tripwire-agent --once                  # alias for 'tripwire agent --once'
tripwire agent --dry-run               # print detector output without writing evidence or using camera
tripwire status                        # show config, vault, fleet server, and host protection status
tripwire vault check --write-test      # verify configured vault space and write access
tripwire vault init                    # create/verify TripWire_Vault folders
tripwire vault verify                  # verify SHA-256 tamper-evident hash chain in events.jsonl
tripwire vault prune                   # enforce retention_days and max_captures_mb
tripwire autostart status|install|uninstall  # manage user-session auto-start (Windows/Linux/macOS)
tripwire server start                  # run the self-hosted Fleet Server & Web Dashboard
tripwire server pair --url ... --code XXXX-XXXX [--allow-remote-lock] [--allow-remote-alarm] [--share-location]
tripwire server connect --url ... --device-id ... --token ... [--allow-remote-lock]
tripwire server reset-2fa --username NAME  # turn off two-step sign-in (on the server computer)
tripwire phone-alerts setup-ntfy|setup-telegram|setup-email|status|test|off  # alerts on your phone
tripwire server disconnect             # disable Fleet Server sync
tripwire protection-check              # read-only OS/device encryption and boot-protection report
tripwire changes                       # list every Windows setting TripWire changed
tripwire restore [--turn-off-bitlocker] [--decrypt-vault] [--dry-run]  # put them all back
tripwire uninstall [--delete-data]     # undo everything and stop TripWire starting (evidence kept by default)
tripwire test-event LOGIN_FAILED --dry-run
tripwire update                        # check GitHub Releases and SHA-256 checksums
tripwire update --apply                # download, verify SHA-256, and install the latest release
tripwire gui                           # open the TripWire OS desktop companion
```

Only one agent runs per user account: a second `tripwire agent` (for example the desktop app's **Start agent** while the sign-in task is already running) exits with code 3. Stop a running agent cleanly with the app's **Stop agent** button, which works for agents started anywhere, or by creating the file `agent.stop` in the TripWire state folder; the agent flushes pending summaries before exiting. The agent writes a heartbeat with its PID and any monitor errors to `agent-status.json` in the same folder, which the app shows on the Overview page.

Reading the Windows Security log requires membership in the built-in **Event Log Readers** group (or an elevated process). The sign-in task runs with standard rights, so its installer checks access and offers a one-time administrator step that adds your account to that group; sign out and back in afterwards. The same step enables the **Logon** and **Other Logon/Logoff Events** audit policies. Windows leaves the second one off by default, and without it **Screen Locked** (4800) events are not recorded. Unlocks are detected from logon type 7 either way, and each unlock is logged once. For per-user Windows startup, use the **Run at sign-in** button in the app or run `src/tripwire/scripts/install-agent-task.ps1` in PowerShell. It registers an interactive current-user `AtLogOn` scheduled task (supporting both Python installs and the standalone `.exe`), and `uninstall-agent-task.ps1` removes it after confirmation.

## Direct GitHub updates and SHA-256 verification

Every tagged release (`v*`) is built by GitHub Actions with:

- A `SHA256SUMS.txt` manifest covering every release artifact (`.exe`, `.whl`, `.tar.gz`).
- GitHub Build Provenance Attestations (`actions/attest-build-provenance`).
- Automatic publication to the GitHub Pages hub (https://rauell1.github.io/tripwire-os/), which reads live release metadata and checksums directly from GitHub so the app, GitHub Releases, and web downloads page are always in sync.

Starting from `v1.0.0`, users can update directly from GitHub via the **Updates** tab in the Desktop App or `tripwire update --apply`. The updater refuses to install any file whose SHA-256 checksum is missing or does not match `SHA256SUMS.txt`.

## Physical boot protection and BitLocker safety

`tripwire protection-check` and the app's **Protection** tab inspect host capabilities first. On Windows they report the edition, administrator status, TPM readiness, BitLocker state, and Secure Boot status.

The BitLocker helper (`src/tripwire/scripts/enable-bitlocker.ps1`) is **Windows-only** and refuses unsupported Home editions, missing/unready TPM, an already encrypted system volume, or a recovery-key path on the system drive. It requires two typed confirmations, writes and verifies the recovery password on a separate non-system volume **before** asking BitLocker to begin encryption, and displays the recovery password in its dedicated PowerShell window.

The helper never clears TPM, changes firmware settings, disables boot paths, or silently enables encryption. On Windows Home, Linux, and macOS, TripWire explains why BitLocker is not applicable and provides clean OS-appropriate guidance (Device Encryption, LUKS/dm-crypt, FileVault, and manual UEFI/BIOS password and Secure Boot practices).

### Protection checklist, startup PIN and lockout

The Protection page scores the laptop out of 100 against what matters if it is stolen: disk encryption, a BitLocker **startup PIN**, wrong password **lockout**, **idle lock**, accounts without a password, Secure Boot and Kernel DMA Protection. Where TripWire can help safely it offers a fix button; firmware items get step-by-step guidance only.

The PIN helper (`set-bitlocker-pin.ps1`) only runs when BitLocker is fully on with a recovery key, asks you to type the first 6 digits of that key, refuses tablets (no keyboard at the PIN screen), accepts digits only, and never removes the recovery key.

## Undo, uninstall and safety

Every Windows change is recorded in `C:\ProgramData\TripWire\system-changes.json` before it is made. **Settings > Undo changes...** (or `tripwire restore`) puts each setting back, skipping any that someone changed afterwards. **Remove TripWire from this computer...** (or `tripwire uninstall`) does the same, removes the startup PIN so Windows no longer asks for it, and removes the sign-in task and shortcut. Disk encryption stays on and evidence is kept unless you choose otherwise. Even without the app, double-click `C:\ProgramData\TripWire\TripWire-Restore.cmd`.

See [docs/SAFETY.md](docs/SAFETY.md) for what TripWire can and cannot change, how recovery keys are protected, and what happens when you uninstall.

## Configuration and scaling

The full configuration schema is documented in `config.example.json`. Repeated `LOGIN_FAILED` events are coalesced for `event_log_cooldown_seconds` (default `10`, set `0` to log every attempt) into a burst-summary record. `off_hours_start` and `off_hours_end` annotate events in local time, and successful logons/unlocks within `correlation_window_seconds` after a failure receive the `success_after_recent_failure` risk flag.

To scale TripWire OS further, add new `BaseMonitor` implementations (for scheduled-task changes, suspicious processes, or browser/file integrity checks) or add storage/alert adapters (encrypted evidence archives, hash-chained audit logs, remote sync, or SIEM/webhook notifications) while keeping opt-in privacy defaults intact.

## Tests

```bash
python -m unittest discover -s tests -v
```

Window tests in `tests/test_ui_gui.py` need a display and are skipped on headless machines. Some Windows behaviour can only be checked by hand on a real PC; see [`docs/windows-test-checklist.md`](docs/windows-test-checklist.md).

To publish a release with hand-written notes, add `docs/release-notes/<tag>.md` (for example `docs/release-notes/v1.4.0.md`) before pushing the tag. Without that file the release lists the commit subjects since the previous tag.

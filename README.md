# TripWire OS

TripWire OS is a modular, local-first laptop intrusion-detection and physical-hardening foundation. It pairs a lightweight `tripwire` Python agent/CLI with a Tkinter desktop companion, plus small PowerShell helpers for Windows logon-at-sign-in and a guarded BitLocker workflow.

> **Privacy and safety defaults:** the webcam is disabled by default. Enable it explicitly in the app/config, keep the operating-system camera indicator visible, and follow local law and workplace/household consent requirements. TripWire is designed for a device you own or administer; it does not bypass logins, hide itself, or disable camera/privacy controls. Vault images/logs are ordinary files and are **not encrypted by TripWire**; use an encrypted external volume and protect its physical access. Without a verified external vault, events are queued locally and image capture is skipped by default.

## Motivation and threat model

TripWire addresses a defensive, owner-administered-device use case: detect signs of unauthorized access and improve resistance to offline or physical boot bypass. Relevant paths include unencrypted storage or external boot that bypasses OS login; missing firmware passwords or boot-order restrictions; an unlocked/walk-away session; exposed remote sessions; and account, service, or local-privilege abuse. Useful clues include failed logons (Windows 4625), interactive successes (4624), workstation lock/unlock (4800/4801), removable-storage changes, and additional process/task/file detectors added through the monitor interface. No single event proves intrusion or proves a device is clean.

The agent is for low-overhead monitoring and structured evidence; the desktop app is for visible controls, evidence review, camera/storage tests, and guided hardening. OS logs require the relevant audit policy and permissions. A camera frame is not available in every login/session boundary and is never substituted for an audit record.

## What is included

- Windows Security log polling for failed/successful interactive logons and workstation lock/unlock events (4625, 4624, 4800, 4801), with off-hours and recent-failure correlation flags.
- Linux auth-log monitoring for common SSH/PAM failures and successes, sysfs detection of USB/removable block-device arrival/removal (even before mounting), and external-mount detection. Coverage depends on distro logging and permissions; it does not claim to observe every local desktop unlock.
- USB storage arrival/removal monitoring on Windows and Linux, plus external-mount detection on Linux/macOS. Devices already attached when an agent starts are treated as baseline inventory; only subsequent transitions are reported.
- Rate-limited, opt-in webcam evidence capture via optional OpenCV. Failed events are still logged when a camera is unavailable, busy, or disabled.
- `TripWire_Vault/` evidence layout on a verified external volume, JSONL + CSV event logs, a local metadata-only fallback queue, and an optional explicitly enabled local image fallback.
- A Tkinter dashboard for agent control, recent events/evidence, storage configuration and write testing, camera testing, and OS-aware protection guidance.
- Read-only host/BitLocker/TPM/Secure Boot checks and a separately launched, interactive PowerShell BitLocker setup script. Firmware/UEFI settings remain a vendor-specific manual step.

**Session boundary:** the bundled Windows task runs as the interactive user so camera permissions can work. It does not run before the first user sign-in, and an OS privacy switch, locked desktop, camera contention, or missing permission may prevent a frame. Windows Security events discovered from just before agent startup are logged but deliberately not photographed later (that would misattribute the current frame to a past event). On first run, the Linux auth-log tailer starts at the end of existing log files rather than replaying history; USB monitors likewise baseline devices already connected. This foundation does not install a privileged pre-logon service; do not treat it as complete pre-boot/pre-login surveillance.

## Layout

```text
src/tripwire/
  cli.py, config.py, models.py
  core/             event orchestration, cooldowns and camera capture
  monitors/         Windows Security/USB and Linux auth/USB/mount detectors
  storage/          external-volume verification, vault and fallback queue
  hardening/        read-only OS/device checks and guidance
  ui/               Tkinter desktop companion
  scripts/          guarded PowerShell helpers
 tests/
```

The monitor, storage, and event types are deliberately pluggable. Additional detectors can implement `BaseMonitor.poll()`, and alert/storage backends can be added without coupling them to the UI.

## Install and run

Python 3.10 or newer is required. Tkinter is included with many Python distributions (on Debian/Ubuntu it may need the `python3-tk` package). From a clone:

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Windows cmd.exe: .venv\Scripts\activate.bat
# Linux/macOS: source .venv/bin/activate
python -m pip install -e .
# Optional webcam capture and JPEG preview support:
python -m pip install -e '.[camera,preview]'
tripwire init
tripwire status
tripwire gui
```

Or run from a checkout with `PYTHONPATH=src python -m tripwire ...` (PowerShell: `$env:PYTHONPATH='src'; python -m tripwire ...`). `tripwire init --config PATH` writes a fresh config without overwriting an existing one. The default config is under `%APPDATA%\TripWire\config.json` on Windows, `$XDG_CONFIG_HOME/tripwire/config.json` (or `~/.config/tripwire/config.json`) on Linux/macOS. Runtime state and queued metadata are stored in the OS user's state directory.

To choose a vault, set `storage.mount_path` to the **mounted volume root** (for example `E:\` or `/media/alex/SECURE_USB`), not the `TripWire_Vault` subfolder. Set `expected_label` or `expected_uuid` for the selected volume; the storage picker fills these when the OS exposes them. By default Windows, Linux, and macOS all require a matching configured volume identity (Windows uses the volume label/serial, Linux the filesystem label/UUID, macOS the volume label/UUID). macOS also requires a volume mounted directly under `/Volumes`. The explicit `allow_unverified_mount` override only relaxes identity matching while still requiring a mounted, non-system volume. This avoids silently writing evidence to an unmounted directory or a different disk. POSIX writes use directory descriptors rooted on the verified filesystem; on Windows, file writes verify the opened handle's volume serial before writing payload bytes, so a stale drive letter cannot redirect a camera frame to the system disk. The vault is created as:

```text
<mounted-volume>/TripWire_Vault/
  captures/                 timestamped JPEGs (only when opted in)
  logs/events.jsonl         structured append-only event stream
  logs/events.csv           spreadsheet-friendly index
  logs/events/<event-id>.json  canonical per-event records
```

Use the **Storage** tab to select a volume, save its identity, run a write test, and create/verify the vault. When it is absent, event metadata is queued in the OS user's local TripWire state directory. No images are stored locally unless `camera.allow_capture_without_external_storage` is explicitly set to `true`.

## Agent and CLI

```bash
tripwire agent                 # foreground monitor; Ctrl+C stops it
tripwire agent --once          # poll once and exit
tripwire agent --dry-run       # print detector output; no evidence writes/camera use
tripwire vault check           # verify configured external volume and free space
tripwire vault init            # create/verify vault folders on that volume
tripwire protection-check      # read-only OS/device protection report
tripwire test-event LOGIN_FAILED --dry-run
tripwire gui
```

Windows Security log access may require membership in **Event Log Readers** or an elevated terminal. A configured Linux auth log may require suitable read permissions. Configure logon auditing where needed (Windows audit policy / distro PAM and journald/syslog). The desktop webcam test writes to a verified vault by default; the explicit local-capture fallback is honored only if separately enabled in config. OpenCV camera access is optional and still subject to device permissions, privacy switches, session state, and camera contention.

For per-user Windows startup, open an elevated or ordinary PowerShell prompt as appropriate and run the packaged `install-agent-task.ps1` from the `src/tripwire/scripts/` directory. It registers an **interactive current-user AtLogOn** task, not a SYSTEM service, so session-bound camera permissions can work. `uninstall-agent-task.ps1` removes it after confirmation. The app can launch/manage an agent process for the current session; scheduled-task installation is kept explicit.

## Physical boot protection and BitLocker safety

`tripwire protection-check` and the app's **Protection** tab inspect capabilities first. On Windows they report the edition, administrator status, TPM readiness, BitLocker state, and Secure Boot status when PowerShell and the relevant cmdlets are available. The BitLocker helper is **Windows-only** and refuses unsupported Home editions, missing/unready TPM, an existing encrypted system volume, or a recovery-key path on the system drive. It requires two typed confirmations, writes the recovery password to a user-selected non-system-drive file **before** asking BitLocker to begin encryption, then displays the key in its dedicated PowerShell window. Keep another secure copy offline; a plaintext recovery-key file is sensitive, and removable media can be lost. Do not store the only key with the encrypted laptop.

The helper never clears TPM, changes firmware settings, disables boot paths, or silently enables encryption. Review BitLocker status and recovery safeguards before proceeding; keep the laptop powered and allow encryption to complete. If encryption fails after the key is saved, the recovery file remains and the script reports the state. If the key file cannot be written/read back, the helper attempts to remove the newly created protector before stopping. Windows Home or unsupported hardware receives guidance rather than broken commands. Linux/macOS guidance points to LUKS/FileVault status checks and recommends a unique UEFI supervisor password, Secure Boot where supported, restricting external boot after recovery media is prepared, and keeping firmware/recovery credentials safely offline. BIOS/UEFI settings are device-specific and must be changed manually using the manufacturer's instructions.

## Configuration and expansion

The full schema is shown in `config.example.json`. Camera capture defaults off and is limited by event-type cooldown. Repeated `LOGIN_FAILED` events are coalesced for the configured `event_log_cooldown_seconds` (default ten seconds) into a burst-summary record with suppressed count and usernames; set it to zero to log every attempt. `off_hours_start`/`off_hours_end` annotate events in local time; a successful logon/unlock within the configured correlation window after a failure gets a `success_after_recent_failure` risk flag. JSON/CSV logs include event time, type, host, user, OS, source/network detail when available, camera outcome, evidence path, risk flags and detector details.

Future adapters can add encrypted evidence archives, signed event chains, retention policies, remote sync, SIEM/webhook alerting, or additional OS audit sources. Those should preserve opt-in controls, avoid putting secrets in logs, and clearly distinguish unavailable telemetry from a clean result.

## Tests

```bash
python -m unittest discover -s tests -v
```

"""Modern Tkinter control center for TripWire OS: agent, vault, rules, hardening, and updates."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from datetime import datetime, timedelta, timezone
from importlib import resources
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

from .. import __version__
from ..config import ConfigError, MonitorSettings, default_config_path, default_state_dir, load_config, save_config
from ..core.camera import CameraCapture
from ..core.instance import agent_is_running, clear_stop_request, read_agent_status, request_agent_stop
from ..core.assets import asset_path
from ..core.notify import send_desktop_notification
from ..core.sync import parse_connect_command
from ..core.process import clean_pyinstaller_env, hidden_subprocess_kwargs
from ..core.wintray import TrayIcon, tray_supported
from ..core.updater import (
    PAGES_URL,
    RELEASES_PAGE_URL,
    ReleaseAsset,
    UpdateCheckResult,
    UpdateError,
    apply_update,
    check_for_updates,
    download_and_verify_asset,
    is_frozen_executable,
    select_asset_for_platform,
)
from ..hardening.bitlocker import (
    HardeningError,
    launch_bitlocker_setup,
    launch_hardening,
    launch_pin_setup,
    launch_vault_encryption,
)
from ..hardening.checklist import BAD, FIX_BITLOCKER, FIX_GUIDE, FIX_IDLE, FIX_LOCKOUT, FIX_PIN, OK, UNKNOWN, WARN, Check, build_checklist, guide_text
from ..hardening.profile import HostProtectionProfile, inspect_host
from ..models import TripWireEvent
from ..storage.vault import VaultStorage
from ..storage.volume import VolumeStatus, candidate_mounts
from ..core.export import write_csv, write_pdf
from .about import build_diagnostics
from .evidence import daily_counts, in_date_range, is_risky, parse_day, record_matches
from .fonts import F, M, init_fonts, set_font_zoom
from .theme import (
    ACCENTS,
    DENSITIES,
    LIGHT,
    TEXT_SIZES,
    THEME_CHOICES,
    Palette,
    layout_factors,
    load_ui_settings,
    resolve_palette,
    save_ui_settings,
)
from .widgets import ScrollablePage, draw_nav_icon
from .viewer import PhotoViewer

EVENT_LABELS: dict[str, str] = {
    "LOGIN_FAILED": "Wrong Password Attempt",
    "EVENT_BURST_SUMMARY": "Repeated Wrong Passwords",
    "APP_PASSWORD_CHECK": "Password Check by an App",
    "LOGIN_SUCCEEDED": "Login Succeeded",
    "SESSION_UNLOCKED": "Screen Unlocked",
    "SESSION_LOCKED": "Screen Locked",
    "USB_STORAGE_CONNECTED": "USB Drive Connected",
    "USB_STORAGE_DISCONNECTED": "USB Drive Removed",
    "EXTERNAL_MOUNT_ADDED": "External Drive Mounted",
    "EXTERNAL_MOUNT_REMOVED": "External Drive Ejected",
    "TEST_CAMERA_CAPTURE": "Webcam Test Photo",
    "TEST_ALERT": "Test Alert",
    "REMOTE_LOCK_EXECUTED": "Laptop Remotely Locked",
    "REMOTE_LOCK_DENIED": "Remote Lock Denied",
    "REMOTE_LOCK_FAILED": "Remote Lock Failed",
}

RISK_LABELS: dict[str, str] = {
    "off_hours": "Off-hours activity",
    "success_after_recent_failure": "Login after wrong password",
}

CAMERA_STATUS_LABELS: dict[str, str] = {
    "captured": "Photo saved",
    "disabled": "Camera off",
    "not_requested": "Not requested",
    "not_configured_for_event": "Not enabled for this event",
    "cooldown": "Skipped (cooldown active)",
    "external_storage_unavailable": "Skipped (USB drive not ready)",
    "historical_event_not_captured": "Past event (not photographed)",
    "camera_dependency_missing": "OpenCV not installed",
    "camera_unavailable": "Camera busy or blocked",
    "camera_read_failed": "Camera returned no frame",
    "not_applicable": "Not applicable",
    "dry_run": "Dry run",
    "capture_write_failed": "Photo could not be saved",
    "capture_encode_failed": "Photo could not be encoded",
    "camera_error": "Camera error",
}

CAPTURE_TRIGGER_CHOICES: list[tuple[str, str]] = [
    ("LOGIN_FAILED", "Wrong password attempt (LOGIN_FAILED)"),
    ("SESSION_UNLOCKED", "Screen unlocked (SESSION_UNLOCKED)"),
    ("LOGIN_SUCCEEDED", "Successful login (LOGIN_SUCCEEDED)"),
    ("USB_STORAGE_CONNECTED", "New USB drive connected (USB_STORAGE_CONNECTED)"),
]

NAV_PAGES: list[tuple[str, str, str]] = [
    ("overview", "Overview", "Live security status, quick setup checklist, and background agent controls"),
    ("rules", "Rules & Camera", "Choose when TripWire captures photos, quiet hours, and active monitors"),
    ("storage", "Storage", "Connect your external USB vault and verify drive identity"),
    ("evidence", "Evidence", "Browse detected login attempts, USB events, and captured photos"),
    ("protection", "Protection", "Inspect BitLocker, TPM, Secure Boot, FileVault, and LUKS readiness"),
    ("updates", "Updates", "Check GitHub Releases and install SHA-256 verified updates"),
    ("settings", "Settings", "Appearance, desktop and phone alerts, window behaviour, and help"),
]


def format_bytes_human(num_bytes: int | float) -> str:
    """Format a byte count into a clean human-readable string."""
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} GB"


def friendly_event_name(event_type: str) -> str:
    """Convert internal event codes into clear user-facing labels."""
    key = str(event_type or "UNKNOWN").upper()
    return EVENT_LABELS.get(key, key.replace("_", " ").title())


def friendly_risk_flags(flags: list[str] | None) -> str:
    """Format risk flags into plain English."""
    if not flags:
        return "None"
    return ", ".join(RISK_LABELS.get(flag, flag.replace("_", " ")) for flag in flags)


def friendly_camera_status(status: str | None) -> str:
    """Format camera status codes into plain English."""
    if not status:
        return "-"
    return CAMERA_STATUS_LABELS.get(status, status.replace("_", " "))


def format_event_summary(record: dict[str, Any]) -> str:
    """Build a scannable plain-English summary of an evidence record."""
    event_type = str(record.get("event_type", "UNKNOWN"))
    raw_timestamp = str(record.get("timestamp", ""))
    utc_text = format_utc_time(raw_timestamp)
    local_text = format_local_time(raw_timestamp)
    timestamp = f"{local_text} local time ({utc_text})" if raw_timestamp and local_text != utc_text else utc_text
    username = record.get("username") or "Not reported"
    source = record.get("source") or "Unknown source"
    ip_info = record.get("ip_network_info") or "Local device"
    risk = friendly_risk_flags(record.get("risk_flags"))
    cam = friendly_camera_status(record.get("camera_status"))
    file_path = record.get("file_path") or "No image saved"

    lines = [
        f"What happened:  {friendly_event_name(event_type)} ({event_type})",
        f"When:           {timestamp}",
        f"Account / User: {username}",
        f"Where / Source: {ip_info} ({source})",
        f"Risk flags:     {risk}",
        f"Camera result:  {cam}",
        f"Saved photo:    {file_path}",
    ]
    details = record.get("details")
    if isinstance(details, dict):
        if details.get("suppressed_count") is not None:
            lines.append(f"Burst details:  {details.get('total_in_window_including_first_record')} attempts in {details.get('window_seconds')}s")
        if details.get("synthetic"):
            lines.append("Note:           This is a test record created manually.")
    return "\n".join(lines)


def protection_card_states(profile: HostProtectionProfile) -> dict[str, tuple[str, str]]:
    """Return {card_key: (label_text, tone)} where tone is ok, warn, bad, or neutral."""
    if profile.os_name == "Windows":
        edition_text = f"Windows {profile.windows_edition or 'Unknown'}"
        edition_tone = "ok" if profile.bitlocker_supported else "warn"

        state = (profile.bitlocker_state or "unknown").strip()
        prot = (profile.bitlocker_protection or "unknown").strip()
        if prot.casefold() == "on" or state.casefold() == "fullyencrypted":
            enc_text, enc_tone = "Encrypted (BitLocker On)", "ok"
        elif "access denied" in state.casefold() or (not profile.administrator and state.casefold().startswith("unknown")):
            enc_text, enc_tone = "Needs Admin to Check", "warn"
        elif state.casefold() == "fullydecrypted":
            enc_text, enc_tone = "Not Encrypted", "bad"
        elif state.casefold() == "encryptioninprogress":
            pct = f" ({profile.encryption_percent}%)" if profile.encryption_percent is not None else ""
            enc_text, enc_tone = f"Encrypting{pct}", "warn"
        else:
            enc_text, enc_tone = state or "Unknown", "neutral"

        if profile.tpm_present is True and profile.tpm_ready is True:
            tpm_text, tpm_tone = "Present & Ready", "ok"
        elif not profile.administrator and profile.tpm_present is None:
            tpm_text, tpm_tone = "Needs Admin to Check", "warn"
        elif profile.tpm_present is False:
            tpm_text, tpm_tone = "Not Detected", "warn"
        else:
            tpm_text, tpm_tone = "Not Ready / Unknown", "warn"

        if profile.secure_boot is True:
            sb_text, sb_tone = "Enabled", "ok"
        elif profile.secure_boot is False:
            sb_text, sb_tone = "Disabled", "bad"
        else:
            sb_text, sb_tone = "Needs Admin / Unknown", "neutral"

        return {
            "edition": (edition_text, edition_tone),
            "encryption": (enc_text, enc_tone),
            "tpm": (tpm_text, tpm_tone),
            "secure_boot": (sb_text, sb_tone),
        }

    if profile.os_name == "Darwin":
        fv = profile.filevault_state or "Unavailable"
        fv_tone = "ok" if "on" in fv.casefold() else "warn"
        return {
            "edition": (f"macOS {profile.os_release}", "ok"),
            "encryption": (fv, fv_tone),
            "tpm": ("Apple Silicon / T2", "neutral"),
            "secure_boot": ("Check Startup Security", "neutral"),
        }

    luks = profile.luks_observation or "Not determined"
    luks_tone = "ok" if "luks backing device visible" in luks.casefold() else "warn"
    tpm_text = "Present" if profile.tpm_present is True else "Not detected" if profile.tpm_present is False else "Unknown"
    sb_text = "Enabled" if profile.secure_boot is True else "Disabled" if profile.secure_boot is False else "Unknown"
    return {
        "edition": (f"{profile.os_name} {profile.os_release}", "ok"),
        "encryption": ("LUKS Detected" if luks_tone == "ok" else "Verify LUKS", luks_tone),
        "tpm": (tpm_text, "ok" if profile.tpm_present is True else "neutral"),
        "secure_boot": (sb_text, "ok" if profile.secure_boot is True else "warn" if profile.secure_boot is False else "neutral"),
    }


def protection_next_step_text(profile: HostProtectionProfile, can_enable_bitlocker: bool) -> str:
    """Produce a short, actionable plain-English next step for the Protection tab."""
    if profile.os_name == "Windows":
        state = (profile.bitlocker_state or "").casefold()
        prot = (profile.bitlocker_protection or "").casefold()
        if prot == "on" or state == "fullyencrypted":
            return (
                "Good news: BitLocker is already protecting your Windows drive. Make sure your recovery key "
                "is stored safely off this laptop, and review the manual BIOS/UEFI checklist below."
            )
        if not profile.administrator and ("access denied" in state or profile.tpm_ready is None):
            return (
                "Windows restricts BitLocker and TPM details from standard accounts. Click 'Relaunch as Administrator' "
                "below to run a full read-only hardware check before deciding whether to enable BitLocker."
            )
        if can_enable_bitlocker:
            return (
                "This laptop passed all BitLocker pre-flight checks. Connect a separate USB drive for your recovery key, "
                "then click 'Guided BitLocker Setup' to encrypt the system drive safely."
            )
        if profile.bitlocker_supported is False:
            return (
                "This Windows edition does not expose full BitLocker management commands. Check Windows Settings > "
                "Privacy & security > Device encryption, and review the manual BIOS/UEFI boot checklist below."
            )
        return (
            "BitLocker setup is paused until edition, TPM readiness, and drive encryption state all pass. "
            "Review the details below and never clear or reset TPM as a shortcut."
        )
    if profile.os_name == "Darwin":
        return "BitLocker is Windows-only. Verify FileVault is On in macOS System Settings > Privacy & Security, and keep your recovery key offline."
    return "BitLocker is Windows-only. Verify LUKS full-disk encryption and review the manual UEFI/BIOS boot-protection checklist below."


EVIDENCE_FILTER_CODES: tuple[str, ...] = (
    "LOGIN_FAILED",
    "EVENT_BURST_SUMMARY",
    "APP_PASSWORD_CHECK",
    "LOGIN_SUCCEEDED",
    "SESSION_UNLOCKED",
    "SESSION_LOCKED",
    "USB_STORAGE_CONNECTED",
    "USB_STORAGE_DISCONNECTED",
    "EXTERNAL_MOUNT_ADDED",
    "EXTERNAL_MOUNT_REMOVED",
    "TEST_CAMERA_CAPTURE",
    "TEST_ALERT",
)

# Pages that scroll when the window is shorter than their content.
SCROLLING_PAGES = frozenset({"overview", "rules", "storage", "settings"})
SHORTCUT_PREFIX = "Cmd+" if sys.platform == "darwin" else "Ctrl+"
# A Basic Multilingual Plane glyph: Tk 8.6 cannot draw emoji reliably.
PHOTO_MARK = "◉"

def enable_dpi_awareness() -> None:
    """Ask Windows to render the app at the display's real resolution.

    Without this, Windows bitmap-stretches Tk windows on scaled displays and
    text looks blurry. It must run before the first window is created.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)  # per-monitor aware
        except (AttributeError, OSError):
            ctypes.windll.user32.SetProcessDPIAware()
    except (AttributeError, OSError):
        pass


APP_USER_MODEL_ID = "TripWireOS.DesktopApp"


def set_app_user_model_id() -> None:
    """Give a pip-installed app its own taskbar identity on Windows.

    Only needed when running from Python (pip install): without it Windows
    groups the window under pythonw.exe and shows Python's icon and name. The
    standalone exe already has its own identity (its path and embedded icon),
    which its Start menu shortcut and pinned taskbar icons share, so it is
    left alone there. It must run before the first window is created.
    """
    if sys.platform != "win32" or getattr(sys, "frozen", False):
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
    except (AttributeError, OSError):
        pass


def _asset_path(name: str) -> Path | None:
    return asset_path(name)


def set_window_icon(window: tk.Misc) -> None:
    """Use the TripWire shield as the window and taskbar icon."""
    png = _asset_path("tripwire-256.png")
    if png is not None:
        try:
            image = tk.PhotoImage(file=str(png))
            window.iconphoto(True, image)
            window._tripwire_icon = image  # type: ignore[attr-defined]  # keep a reference
        except tk.TclError:
            pass
    ico = _asset_path("tripwire.ico")
    if ico is not None and sys.platform == "win32":
        try:
            window.iconbitmap(default=str(ico))
        except tk.TclError:
            pass


def window_sizes(scale: float, screen_width: int, screen_height: int) -> tuple[int, int, int, int]:
    """Default and minimum window size, scaled for DPI but never larger than the screen.

    Returns (width, height, min_width, min_height). Small, highly scaled
    laptop screens would otherwise get a minimum size they cannot show.
    """
    usable_width = max(640, screen_width - 40)
    usable_height = max(480, screen_height - 80)
    min_width = min(int(round(980 * scale)), usable_width)
    min_height = min(int(round(660 * scale)), usable_height)
    width = max(min_width, min(int(round(1180 * scale)), usable_width))
    height = max(min_height, min(int(round(800 * scale)), usable_height))
    return width, height, min_width, min_height


THUMB_SIZE = (42, 28)


def pillow_available() -> bool:
    """True when Pillow can be imported, so photo thumbnails and the viewer work."""
    try:
        import importlib

        importlib.import_module("PIL.Image")
        importlib.import_module("PIL.ImageTk")
    except Exception:
        return False
    return True


def format_local_time(timestamp: str | None) -> str:
    """Show an ISO 8601 UTC timestamp in the computer's local time zone."""
    if not timestamp:
        return "-"
    text = str(timestamp).strip()
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text.replace("T", " ").replace("Z", " UTC")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def format_utc_time(timestamp: str | None) -> str:
    """Show an ISO 8601 timestamp as UTC to the second."""
    text = str(timestamp or "").strip()
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text.replace("T", " ").replace("Z", " UTC")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def event_row_tone(record: dict[str, Any]) -> str:
    """Row highlight for the evidence table: bad, warn, info or empty."""
    if record.get("risk_flags"):
        return "bad"
    event_type = str(record.get("event_type", "")).upper()
    if event_type in {"LOGIN_FAILED", "EVENT_BURST_SUMMARY"}:
        return "warn"
    if event_type in {"TEST_ALERT", "TEST_CAMERA_CAPTURE"}:
        return "info"
    return ""


def camera_cell(record: dict[str, Any]) -> str:
    """Camera column text, marked when a photo file was saved."""
    text = friendly_camera_status(record.get("camera_status"))
    return f"{PHOTO_MARK} {text}" if record.get("file_path") else text


def validate_hhmm(text: str) -> str | None:
    """Return an error message, or None when ``text`` is a 24-hour HH:MM time."""
    value = (text or "").strip()
    if len(value) == 5 and value[2] == ":" and value[:2].isdigit() and value[3:].isdigit():
        if int(value[:2]) <= 23 and int(value[3:]) <= 59:
            return None
    return "Use 24-hour HH:MM, for example 22:00."


def validate_int_range(text: str, low: int, high: int) -> str | None:
    """Return an error message, or None when ``text`` is a whole number in range."""
    value = (text or "").strip()
    if not value.isdigit():
        return f"Enter a whole number from {low} to {high}."
    if not low <= int(value) <= high:
        return f"Must be from {low} to {high}."
    return None


RULE_LIMITS: dict[str, tuple[int, int]] = {
    "capture_cooldown": (0, 86400),
    "poll_interval": (1, 3600),
    "burst_window": (0, 86400),
    "device_index": (0, 10),
}


def rules_form_errors(
    *,
    off_start: str,
    off_end: str,
    capture_cooldown: str,
    poll_interval: str,
    burst_window: str,
    device_index: str,
) -> dict[str, str]:
    """Validate the Rules & Camera form; keys name the fields that are wrong."""
    errors: dict[str, str] = {}
    hours_error = validate_hhmm(off_start) or validate_hhmm(off_end)
    if hours_error:
        errors["off_hours"] = hours_error
    for key, value in (("capture_cooldown", capture_cooldown), ("poll_interval", poll_interval),
                       ("burst_window", burst_window), ("device_index", device_index)):
        low, high = RULE_LIMITS[key]
        message = validate_int_range(value, low, high)
        if message:
            errors[key] = f"Webcam device number: {message}" if key == "device_index" else message
    return errors


def monitor_choices(system: str) -> list[tuple[str, str, str]]:
    """Monitors offered on this OS as (config key, title, plain-English description)."""
    if system == "Windows":
        return [
            ("windows_security", "Windows sign-in and unlock events",
             "Reads the Windows Security log for wrong passwords, sign-ins, locks and unlocks. Needs Event Log "
             "Readers access, which the auto-start installer can set up for you."),
            ("windows_usb_storage", "USB storage connections",
             "Notices when a USB drive is plugged in or removed."),
        ]
    if system == "Linux":
        return [
            ("linux_auth_log", "Login attempts",
             "Reads /var/log/auth.log or /var/log/secure, or the systemd journal when those files do not exist, "
             "for wrong passwords and successful logins."),
            ("linux_usb_storage", "USB storage devices",
             "Notices USB drives as soon as they are plugged in, even before they are mounted."),
            ("linux_external_mounts", "External drive mounts",
             "Notices when an external drive is mounted or ejected."),
        ]
    return [
        ("linux_external_mounts", "External drive mounts",
         "Notices when an external drive is mounted or ejected. macOS does not let TripWire read login attempts."),
    ]


def autostart_hint(system: str) -> str:
    """How to start the agent at sign-in on systems without the Windows helper."""
    if system == "Darwin":
        return ("Auto-start at sign-in is built in on Windows only. On macOS, add a Login Item or launchd agent "
                "that runs tripwire-agent.")
    return ("Auto-start at sign-in is built in on Windows only. On Linux, add tripwire-agent to your desktop's "
            "startup applications or run it as a systemd user service.")


def recent_activity_rows(records: list[dict[str, Any]], limit: int = 6) -> list[tuple[str, tuple[str, str, str], str]]:
    """Newest records for the Overview list as (id, column values, row tone)."""
    rows = []
    for index, record in enumerate(records[:limit]):
        rows.append((
            str(record.get("event_id") or f"recent-{index}"),
            (format_local_time(record.get("timestamp")), friendly_event_name(str(record.get("event_type", ""))),
             friendly_risk_flags(record.get("risk_flags")) if record.get("risk_flags") else "-"),
            event_row_tone(record),
        ))
    return rows


class UpdateProgressDialog:
    """Dedicated modal installer dialog with live progress bar, transfer speed, and SHA-256 verification."""

    def __init__(
        self,
        parent: tk.Tk,
        release: UpdateCheckResult,
        asset: ReleaseAsset,
        on_restart: Callable[[], None],
        palette: Palette = LIGHT,
        scale: float = 1.0,
    ) -> None:
        p = self.p = palette
        self.width, self.height = int(560 * scale), int(380 * scale)
        self.parent = parent
        self.release = release
        self.asset = asset
        self.on_restart = on_restart
        self._started_at = time.monotonic()
        self._last_ui_update = 0.0
        self._countdown_after_id: str | None = None
        self._countdown_seconds = 4
        self._finished = False

        self.win = tk.Toplevel(parent)
        self.win.title(f"Updating TripWire OS to {release.tag_name}")
        self.win.geometry(f"{self.width}x{self.height}")
        self.win.resizable(False, False)
        self.win.configure(bg=p.surface)
        set_window_icon(self.win)
        self.win.transient(parent)
        self.win.grab_set()
        self.win.protocol("WM_DELETE_WINDOW", self._on_close_attempt)
        self._center_on_parent()

        header = tk.Frame(self.win, bg=p.sidebar_bg, padx=20, pady=16)
        header.pack(fill="x")
        tk.Label(
            header,
            text=f"Updating TripWire OS to {release.tag_name}",
            bg=p.sidebar_bg,
            fg=p.sidebar_text_active,
            font=F(13, "bold"),
        ).pack(anchor="w")
        size_hint = f" ({format_bytes_human(asset.size)})" if asset.size else ""
        tk.Label(
            header,
            text=f"{asset.name}{size_hint}",
            bg=p.sidebar_bg,
            fg=p.sidebar_text,
            font=F(9),
        ).pack(anchor="w", pady=(2, 0))

        body = tk.Frame(self.win, bg=p.surface, padx=22, pady=18)
        body.pack(fill="both", expand=True)

        steps_row = tk.Frame(body, bg=p.surface)
        steps_row.pack(fill="x", pady=(0, 16))
        self._step_labels: dict[str, tk.Label] = {}
        for idx, (key, title) in enumerate([
            ("download", "1. Download"),
            ("verify", "2. Verify SHA-256"),
            ("apply", "3. Install & Restart"),
        ]):
            lbl = tk.Label(
                steps_row,
                text=title,
                bg=p.surface_alt,
                fg=p.text_subtle,
                font=F(9, "bold"),
                padx=10,
                pady=6,
            )
            lbl.pack(side="left", fill="x", expand=True, padx=(0 if idx == 0 else 6, 0))
            self._step_labels[key] = lbl

        self.status_var = tk.StringVar(value="Connecting to GitHub Releases...")
        tk.Label(
            body,
            textvariable=self.status_var,
            bg=p.surface,
            fg=p.text,
            font=F(10, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        self.progress = ttk.Progressbar(body, mode="determinate", maximum=100.0, value=0.0, style="Update.Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(0, 8))

        metrics = tk.Frame(body, bg=p.surface)
        metrics.pack(fill="x", pady=(0, 14))
        self.bytes_var = tk.StringVar(value="Preparing download...")
        self.speed_var = tk.StringVar(value="")
        tk.Label(metrics, textvariable=self.bytes_var, bg=p.surface, fg=p.text_muted, font=F(9)).pack(side="left")
        tk.Label(metrics, textvariable=self.speed_var, bg=p.surface, fg=p.info, font=F(9, "bold")).pack(side="right")

        sha_box = tk.Frame(body, bg=p.surface_alt, highlightbackground=p.border, highlightthickness=1, padx=12, pady=10)
        sha_box.pack(fill="x", pady=(0, 16))
        self.sha_status_var = tk.StringVar(value="SHA-256 Checksum: Waiting for download...")
        self.sha_status_lbl = tk.Label(
            sha_box,
            textvariable=self.sha_status_var,
            bg=p.surface_alt,
            fg=p.text_muted,
            font=F(9, "bold"),
            anchor="w",
        )
        self.sha_status_lbl.pack(fill="x")
        short_sha = asset.sha256 or "missing"
        tk.Label(
            sha_box,
            text=short_sha,
            bg=p.surface_alt,
            fg=p.text_subtle,
            font=M(8),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        footer = tk.Frame(body, bg=p.surface)
        footer.pack(fill="x", side="bottom")
        self.action_button = ttk.Button(footer, text="Downloading...", state="disabled")
        self.action_button.pack(side="right")

    def _center_on_parent(self) -> None:
        self.win.update_idletasks()
        px = self.parent.winfo_rootx() + (self.parent.winfo_width() - self.width) // 2
        py = self.parent.winfo_rooty() + (self.parent.winfo_height() - self.height) // 2
        self.win.geometry(f"{self.width}x{self.height}+{max(40, px)}+{max(40, py)}")

    def _on_close_attempt(self) -> None:
        if self._finished:
            self.win.destroy()

    def _set_step(self, key: str, state: str) -> None:
        lbl = self._step_labels.get(key)
        if not lbl:
            return
        if state == "active":
            lbl.configure(bg=self.p.info_bg, fg=self.p.info)
        elif state == "done":
            lbl.configure(bg=self.p.ok_bg, fg=self.p.ok)
        elif state == "error":
            lbl.configure(bg=self.p.bad_bg, fg=self.p.bad)
        else:
            lbl.configure(bg=self.p.surface_alt, fg=self.p.text_subtle)

    def set_stage(self, stage: str) -> None:
        if not self.win.winfo_exists():
            return
        if stage == "downloading":
            self._set_step("download", "active")
            self.status_var.set(f"Downloading {self.asset.name}...")
        elif stage == "verifying":
            self._set_step("download", "done")
            self._set_step("verify", "active")
            self.progress.configure(value=100.0)
            self.status_var.set("Verifying SHA-256 cryptographic checksum...")
            self.sha_status_var.set("SHA-256 Checksum: Verifying file integrity...")
            self.sha_status_lbl.configure(fg=self.p.info)
        elif stage == "verified":
            self._set_step("verify", "done")
            self._set_step("apply", "active")
            self.status_var.set("SHA-256 verified! Staging update...")
            self.sha_status_var.set("SHA-256 Checksum: Verified (exact match)")
            self.sha_status_lbl.configure(fg=self.p.ok)

    def update_progress(self, downloaded: int, total: int) -> None:
        now = time.monotonic()
        if downloaded < total and now - self._last_ui_update < 0.06:
            return
        self._last_ui_update = now
        if not self.win.winfo_exists():
            return
        elapsed = max(0.05, now - self._started_at)
        speed = downloaded / elapsed
        if total > 0:
            pct = min(100.0, (downloaded / total) * 100.0)
            self.progress.configure(value=pct)
            self.bytes_var.set(f"{format_bytes_human(downloaded)} / {format_bytes_human(total)} ({pct:.0f}%)")
        else:
            self.bytes_var.set(f"{format_bytes_human(downloaded)} downloaded")
        self.speed_var.set(f"{format_bytes_human(speed)}/s")

    def show_ready_to_restart(self, should_exit: bool, message: str) -> None:
        if not self.win.winfo_exists():
            return
        self._finished = True
        self._set_step("download", "done")
        self._set_step("verify", "done")
        self._set_step("apply", "done")
        self.progress.configure(value=100.0)
        self.speed_var.set("Complete")
        if should_exit:
            self.status_var.set(f"TripWire OS {self.release.tag_name} is ready! Restarting...")
            self.bytes_var.set("Your app will close, swap in the verified update, and relaunch.")
            self.action_button.configure(
                text=f"Restart Now ({self._countdown_seconds}s)",
                style="Accent.TButton",
                state="normal",
                command=self._trigger_restart,
            )
            self._tick_countdown()
        else:
            self.status_var.set(f"TripWire OS {self.release.tag_name} installed!")
            self.bytes_var.set(message)
            self.action_button.configure(text="Close", style="Accent.TButton", state="normal", command=self.win.destroy)

    def _tick_countdown(self) -> None:
        if not self.win.winfo_exists():
            return
        if self._countdown_seconds <= 0:
            self._trigger_restart()
            return
        self.action_button.configure(text=f"Restart Now ({self._countdown_seconds}s)")
        self._countdown_seconds -= 1
        self._countdown_after_id = self.win.after(1000, self._tick_countdown)

    def _trigger_restart(self) -> None:
        if self._countdown_after_id and self.win.winfo_exists():
            try:
                self.win.after_cancel(self._countdown_after_id)
            except tk.TclError:
                pass
        if self.win.winfo_exists():
            self.win.destroy()
        self.on_restart()

    def show_error(self, error: str) -> None:
        if not self.win.winfo_exists():
            return
        self._finished = True
        self._set_step("apply", "error")
        self.status_var.set("Update could not be completed")
        self.bytes_var.set(error[:120] + ("..." if len(error) > 120 else ""))
        self.sha_status_var.set("SHA-256 Checksum: Update halted safely")
        self.sha_status_lbl.configure(fg=self.p.bad)
        self.action_button.configure(text="Close", state="normal", command=self.win.destroy)


class TripWireApp:
    """Desktop control center with sidebar navigation, light and dark themes, and verified updates."""

    # Tests turn this off so the first-run guide does not open over them.
    SHOW_SETUP_ON_FIRST_RUN = True

    def __init__(self, root: tk.Tk, config_path: str | Path | None = None) -> None:
        self.root = root
        self.config_path = Path(config_path).expanduser() if config_path else None
        self.config = load_config(self.config_path)
        self.state_dir = default_state_dir()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.storage = VaultStorage(self.config.storage, self.state_dir)
        self.agent_process: subprocess.Popen | None = None
        self.agent_log_handle = None
        self.profile: HostProtectionProfile | None = None
        self._events_by_id: dict[str, dict[str, Any]] = {}
        self._preview_image = None
        self._thumb_cache: dict[str, Any] = {}
        self._thumb_failed: set[str] = set()
        self._thumb_busy = False
        self._viewer: PhotoViewer | None = None
        self._export_dialog: tk.Toplevel | None = None
        self._latest_update: UpdateCheckResult | None = None
        self._update_busy = False
        self._pending_exe_update: tuple[Path, list[str]] | None = None
        self._candidate_items: list[dict[str, str]] = []
        self._pages: dict[str, ttk.Frame] = {}
        self._nav_buttons: dict[str, tuple[tk.Frame, tk.Frame, tk.Canvas, tk.Label]] = {}
        self._current_page = "overview"
        # Results of the last background refresh; the UI thread never blocks on
        # disk, findmnt/diskutil or PowerShell calls during periodic refreshes.
        self._last_status: VolumeStatus = VolumeStatus(False, None, None, reason="Checking vault...")
        self._last_records: list[dict[str, Any]] = []
        self._records_loaded = False
        self._agent_lock_held = False
        self._agent_heartbeat: dict[str, Any] | None = None
        self._last_exit_code: int | None = None
        self._refresh_busy = False
        self._refresh_again = False
        self._select_after_refresh: str | None = None
        self._protection_busy = False
        self._stop_deadline: float | None = None
        self._rules_snapshot: tuple = ()
        self._rules_saved_message = ""
        self._advanced_storage_open = False
        self._tray: TrayIcon | None = None
        self._tray_hint_shown = False

        init_fonts(root)
        self.scale = max(1.0, float(root.winfo_fpixels("1i")) / 96.0)
        self.ui_settings = load_ui_settings(self.state_dir)
        self._apply_layout_settings()
        self.p: Palette = resolve_palette(self.ui_settings["theme"], accent=self.ui_settings["accent"])

        self.root.title(f"TripWire OS v{__version__}")
        width, height, min_width, min_height = window_sizes(
            self.scale * self._font_zoom, self.root.winfo_screenwidth(), self.root.winfo_screenheight())
        self.root.geometry(f"{width}x{height}")
        self.root.minsize(min_width, min_height)
        set_window_icon(self.root)
        self._configure_style()
        self._build_shell()
        self._bind_shortcuts()
        self._show_page("overview")
        self._refresh_all()
        if self.SHOW_SETUP_ON_FIRST_RUN and self._needs_setup_guide():
            self.root.after(700, self._open_setup_guide)
        self.root.after(1800, self._silent_update_check)
        self.root.after(5000, self._periodic_refresh)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------
    # Theme and layout helpers
    # ------------------------------------------------------------------

    def px(self, value: float) -> int:
        """Scale a design size in pixels for the display DPI and the layout settings."""
        return int(round(value * self.scale * self._space_zoom))

    def _apply_layout_settings(self) -> None:
        self._font_zoom, self._space_zoom = layout_factors(self.ui_settings["text_size"], self.ui_settings["density"])
        set_font_zoom(self._font_zoom)

    def _save_ui_settings(self) -> None:
        try:
            save_ui_settings(self.state_dir, self.ui_settings)
        except OSError:
            pass

    def _set_ui_setting(self, key: str, value: Any) -> bool:
        """Save an appearance setting and redraw the window. Returns False if cancelled."""
        if self.ui_settings.get(key) == value:
            return True
        redraw = key in ("theme", "accent", "text_size", "density")
        if redraw and self._update_busy:
            return False
        if redraw and self._rules_dirty() and not messagebox.askyesno(
            "Unsaved changes",
            "Changing how the app looks reloads the window and discards unsaved changes on Rules & Camera. Continue?",
            parent=self.root,
        ):
            return False
        self.ui_settings[key] = value
        self._save_ui_settings()
        if redraw:
            self._apply_layout_settings()
            self.p = resolve_palette(self.ui_settings["theme"], accent=self.ui_settings["accent"])
            _w, _h, min_width, min_height = window_sizes(
                self.scale * self._font_zoom, self.root.winfo_screenwidth(), self.root.winfo_screenheight())
            self.root.minsize(min_width, min_height)
            self._rebuild_ui()
        return True

    def _configure_style(self) -> None:
        p = self.p
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        self.root.configure(bg=p.bg)
        self.root.option_add("*TCombobox*Listbox.background", p.input_bg)
        self.root.option_add("*TCombobox*Listbox.foreground", p.text)
        self.root.option_add("*TCombobox*Listbox.selectBackground", p.select_bg)
        self.root.option_add("*TCombobox*Listbox.selectForeground", p.select_text)
        self.root.option_add("*TCombobox*Listbox.font", F(10))

        style.configure(".", background=p.surface, foreground=p.text, font=F(10), bordercolor=p.border_strong,
                        lightcolor=p.surface, darkcolor=p.surface, troughcolor=p.surface_alt, focuscolor=p.accent,
                        selectbackground=p.select_bg, selectforeground=p.select_text, insertcolor=p.text)
        style.configure("TFrame", background=p.surface)
        style.configure("Page.TFrame", background=p.bg)
        style.configure("TLabel", background=p.surface, foreground=p.text, font=F(10))
        style.configure("Sub.TLabel", background=p.surface, foreground=p.text_muted, font=F(9))
        style.configure("Hint.TLabel", background=p.surface, foreground=p.text_subtle, font=F(9))
        style.configure("Error.TLabel", background=p.surface, foreground=p.bad, font=F(9))
        style.configure("Strong.TLabel", background=p.surface, foreground=p.text, font=F(10, "bold"))
        style.configure("Page.TLabel", background=p.bg, foreground=p.text, font=F(10))
        style.configure("PageSub.TLabel", background=p.bg, foreground=p.text_muted, font=F(9))

        for name, bg in (("TCheckbutton", p.surface), ("Page.TCheckbutton", p.bg), ("TRadiobutton", p.surface),
                         ("Page.TRadiobutton", p.bg)):
            style.configure(name, background=bg, foreground=p.text, font=F(10), indicatorbackground=p.input_bg,
                            indicatorforeground=p.accent, indicatorrelief="flat", focusthickness=1,
                            indicatorsize=self.px(13), indicatormargin=(0, 0, self.px(8), 0),
                            upperbordercolor=p.border_strong, lowerbordercolor=p.border_strong)
            style.map(name, background=[("active", bg), ("disabled", bg)],
                      foreground=[("disabled", p.disabled_text)],
                      indicatorbackground=[("selected", p.input_bg), ("active", p.input_bg)])

        style.configure("Segment.Toolbutton", background=p.button_bg, foreground=p.text, font=F(9),
                        padding=(self.px(14), self.px(6)), relief="solid", borderwidth=1, bordercolor=p.border_strong,
                        anchor="center")
        style.map("Segment.Toolbutton",
                  background=[("selected", p.accent), ("active", p.button_hover)],
                  foreground=[("selected", p.accent_text)],
                  bordercolor=[("selected", p.accent)])

        button_common = {"padding": (self.px(12), self.px(6)), "font": F(9), "relief": "solid", "borderwidth": 1,
                         "focusthickness": 1, "focuscolor": p.accent}
        style.configure("TButton", background=p.button_bg, foreground=p.text, bordercolor=p.border_strong,
                        lightcolor=p.button_bg, darkcolor=p.button_bg, **button_common)
        style.map("TButton",
                  background=[("disabled", p.disabled_bg), ("pressed", p.button_hover), ("active", p.button_hover)],
                  lightcolor=[("active", p.button_hover)], darkcolor=[("active", p.button_hover)],
                  foreground=[("disabled", p.disabled_text)], bordercolor=[("focus", p.accent)])
        style.configure("Accent.TButton", background=p.accent, foreground=p.accent_text, bordercolor=p.accent,
                        lightcolor=p.accent, darkcolor=p.accent, **{**button_common, "font": F(9, "bold")})
        style.map("Accent.TButton",
                  background=[("disabled", p.disabled_bg), ("pressed", p.accent_hover), ("active", p.accent_hover)],
                  lightcolor=[("active", p.accent_hover)], darkcolor=[("active", p.accent_hover)],
                  foreground=[("disabled", p.disabled_text)], bordercolor=[("disabled", p.disabled_bg)])
        style.configure("UpdatePill.TButton", background=p.ok, foreground=p.surface if p.name == "dark" else "#ffffff",
                        bordercolor=p.ok, lightcolor=p.ok, darkcolor=p.ok, **{**button_common, "font": F(9, "bold")})
        style.map("UpdatePill.TButton", background=[("active", p.ok)])
        style.configure("Link.TButton", background=p.surface, foreground=p.link, bordercolor=p.surface,
                        lightcolor=p.surface, darkcolor=p.surface,
                        **{**button_common, "relief": "flat", "padding": (self.px(4), self.px(2)), "font": F(9, "bold")})
        style.map("Link.TButton", background=[("active", p.surface_alt)], bordercolor=[("focus", p.accent)])

        for name, bg in (("TEntry", p.input_bg), ("Invalid.TEntry", p.bad_bg)):
            style.configure(name, fieldbackground=bg, foreground=p.text, bordercolor=p.border_strong if bg == p.input_bg else p.bad,
                            lightcolor=bg, darkcolor=bg, insertcolor=p.text, padding=self.px(4))
            style.map(name, bordercolor=[("focus", p.accent if bg == p.input_bg else p.bad)],
                      fieldbackground=[("disabled", p.disabled_bg)])
        for name, bg in (("TSpinbox", p.input_bg), ("Invalid.TSpinbox", p.bad_bg)):
            style.configure(name, fieldbackground=bg, foreground=p.text, background=p.button_bg, arrowcolor=p.text_muted,
                            bordercolor=p.border_strong if bg == p.input_bg else p.bad, lightcolor=bg, darkcolor=bg,
                            insertcolor=p.text, padding=self.px(3))
        style.configure("TCombobox", fieldbackground=p.input_bg, foreground=p.text, background=p.button_bg,
                        arrowcolor=p.text_muted, bordercolor=p.border_strong, lightcolor=p.input_bg, darkcolor=p.input_bg,
                        padding=self.px(4))
        style.map("TCombobox", fieldbackground=[("readonly", p.input_bg)], foreground=[("readonly", p.text)],
                  selectbackground=[("readonly", p.input_bg)], selectforeground=[("readonly", p.text)],
                  bordercolor=[("focus", p.accent)], background=[("active", p.button_hover)])

        style.configure("Update.Horizontal.TProgressbar", troughcolor=p.surface_alt, background=p.accent,
                        bordercolor=p.border, lightcolor=p.accent, darkcolor=p.accent, thickness=self.px(14))
        style.configure("Treeview", rowheight=self.px(28), font=F(9), background=p.surface, foreground=p.text,
                        fieldbackground=p.surface, bordercolor=p.border, lightcolor=p.surface, darkcolor=p.surface)
        style.map("Treeview", background=[("selected", p.select_bg)], foreground=[("selected", p.select_text)])
        style.configure("Evidence.Treeview", rowheight=max(self.px(28), self.px(THUMB_SIZE[1] + 8)))
        style.configure("Treeview.Heading", font=F(9, "bold"), background=p.surface_alt, foreground=p.text_muted,
                        bordercolor=p.border, lightcolor=p.surface_alt, darkcolor=p.surface_alt, relief="flat",
                        padding=(self.px(6), self.px(5)))
        style.map("Treeview.Heading", background=[("active", p.button_hover)])
        style.configure("Vertical.TScrollbar", background=p.button_bg, troughcolor=p.surface_alt, bordercolor=p.surface_alt,
                        arrowcolor=p.text_muted, lightcolor=p.button_bg, darkcolor=p.button_bg)
        style.map("Vertical.TScrollbar", background=[("active", p.button_hover)])

    def _text_widget(self, parent: tk.Misc, *, height: int, mono: bool = False) -> tk.Text:
        p = self.p
        return tk.Text(
            parent, wrap="word", height=height, state="disabled", font=M(9) if mono else F(9),
            relief="flat", bg=p.input_bg, fg=p.text, insertbackground=p.text, selectbackground=p.select_bg,
            selectforeground=p.select_text, highlightthickness=1, highlightbackground=p.border,
            highlightcolor=p.border, padx=self.px(10), pady=self.px(8), borderwidth=0,
        )

    @staticmethod
    def _set_text(widget: tk.Text, text: str, *, muted: bool = False, color: str | None = None) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text, ("muted",) if muted else ())
        if color:
            widget.tag_configure("muted", foreground=color)
        widget.configure(state="disabled")

    def _section(
        self,
        parent: tk.Misc,
        title: str,
        subtitle: str | None = None,
        *,
        expand: bool = False,
        pady: tuple[int, int] = (0, 12),
        pack: bool = True,
    ) -> tuple[ttk.Frame, tk.Frame]:
        """A card-style section: bordered surface with a title row and a body frame."""
        p = self.p
        outer = tk.Frame(parent, bg=p.surface, highlightthickness=1, highlightbackground=p.border, highlightcolor=p.border)
        if pack:
            outer.pack(fill="both" if expand else "x", expand=expand, pady=pady)
        header = tk.Frame(outer, bg=p.surface)
        header.pack(fill="x", padx=self.px(16), pady=(self.px(12), 0))
        tk.Label(header, text=title, bg=p.surface, fg=p.text, font=F(11, "bold")).pack(side="left")
        if subtitle:
            tk.Label(header, text=subtitle, bg=p.surface, fg=p.text_subtle, font=F(9)).pack(side="left", padx=(self.px(8), 0), pady=(self.px(2), 0))
        body = ttk.Frame(outer, padding=(self.px(16), self.px(8), self.px(16), self.px(14)))
        body.pack(fill="both", expand=True)
        body.outer = outer  # type: ignore[attr-defined]
        body.header = header  # type: ignore[attr-defined]
        return body, header

    def _auto_wrap(self, label: tk.Misc, parent: tk.Misc, margin: int = 4) -> tk.Misc:
        """Wrap a label's text to the width it actually has, so no line is cut off."""
        parent.bind("<Configure>", lambda e, lbl=label: lbl.configure(wraplength=max(self.px(120), e.width - self.px(margin))),
                    add="+")
        return label

    def _card(self, parent: tk.Misc, title: str, value_var: tk.StringVar) -> tuple[tk.Frame, tk.Label]:
        """A status card with a coloured top strip that follows the value's tone."""
        p = self.p
        card = tk.Frame(parent, bg=p.surface, highlightthickness=1, highlightbackground=p.border, highlightcolor=p.border)
        strip = tk.Frame(card, bg=p.border_strong, height=self.px(3))
        strip.pack(fill="x")
        inner = tk.Frame(card, bg=p.surface, padx=self.px(14), pady=self.px(12))
        inner.pack(fill="both", expand=True)
        tk.Label(inner, text=title.upper(), bg=p.surface, fg=p.text_subtle, font=F(8, "bold")).pack(anchor="w")
        value_label = tk.Label(inner, textvariable=value_var, bg=p.surface, fg=p.text, font=F(13, "bold"),
                               wraplength=self.px(220), justify="left", anchor="w")
        value_label.pack(anchor="w", fill="x", pady=(self.px(6), 0))
        inner.bind("<Configure>", lambda e, lbl=value_label: lbl.configure(wraplength=max(self.px(80), e.width - self.px(28))))
        value_label.strip = strip  # type: ignore[attr-defined]
        return card, value_label

    def _card_row(self, parent: tk.Misc, cards: list[tk.Frame]) -> None:
        for index, card in enumerate(cards):
            card.grid(row=0, column=index, sticky="nsew", padx=(0 if index == 0 else self.px(6), 0 if index == len(cards) - 1 else self.px(6)))
            parent.grid_columnconfigure(index, weight=1, uniform="cards")

    def _set_card_tone(self, label: tk.Label, tone: str) -> None:
        label.configure(foreground=self.p.tone(tone))
        strip = getattr(label, "strip", None)
        if strip is not None:
            strip.configure(bg=self.p.tone(tone) if tone in {"ok", "warn", "bad", "info"} else self.p.border_strong)

    def _set_badge(self, key: str, done: bool) -> None:
        badge = self._step_badges.get(key)
        if not badge:
            return
        tone = "ok" if done else "warn"
        badge.configure(text="DONE" if done else "TO DO", bg=self.p.tone_bg(tone), fg=self.p.tone(tone))

    def _set_top_status(self, text: str, tone: str = "info") -> None:
        self.top_status.set(text)
        if hasattr(self, "top_status_lbl"):
            self.top_status_lbl.configure(bg=self.p.tone_bg(tone), fg=self.p.tone(tone))

    def _set_dot(self, key: str, text: str, tone: str) -> None:
        canvas, item, var = self._sidebar_dots[key]
        canvas.itemconfigure(item, fill=self.p.tone(tone), outline=self.p.tone(tone))
        var.set(text)

    def _set_theme(self, choice: str) -> None:
        if choice in THEME_CHOICES:
            self._set_ui_setting("theme", choice)

    def _cycle_theme(self) -> None:
        current = self.ui_settings.get("theme", "light")
        index = THEME_CHOICES.index(current) if current in THEME_CHOICES else 0
        self._set_theme(THEME_CHOICES[(index + 1) % len(THEME_CHOICES)])

    def _rebuild_ui(self) -> None:
        """Rebuild every widget with the current palette, keeping the app's state."""
        page = self._current_page
        self.shell.destroy()
        self._pages = {}
        self._nav_buttons = {}
        self._configure_style()
        self._build_shell()
        self._show_page(page)
        self._refresh_storage()
        self._refresh_agent_status()
        self._render_events()
        if self.profile is not None:
            self._render_protection(self.profile, None)
        if self._latest_update is not None:
            self._on_update_check_done(self._latest_update, None, silent=True)
        self._update_overview()

    # ------------------------------------------------------------------
    # Shell: sidebar, header and page stack
    # ------------------------------------------------------------------

    def _build_shell(self) -> None:
        p = self.p
        self.shell = tk.Frame(self.root, bg=p.bg)
        self.shell.pack(fill="both", expand=True)

        # Follows the text size (not the spacing), so labels and shortcut hints never overlap.
        sidebar = tk.Frame(self.shell, bg=p.sidebar_bg, width=int(round(228 * self.scale * self._font_zoom)))
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        brand_box = tk.Frame(sidebar, bg=p.sidebar_bg, padx=self.px(18), pady=self.px(20))
        brand_box.pack(fill="x")
        b = self.px(34)
        badge = tk.Canvas(brand_box, width=b, height=b, bg=p.sidebar_bg, highlightthickness=0)
        k = b / 34
        # Same shield as the app icon (scripts/make_icon.py): a trip wire and a tick.
        badge.create_polygon(17 * k, 1.5 * k, 31.5 * k, 6.5 * k, 29.5 * k, 22 * k, 17 * k, 32.5 * k, 4.5 * k, 22 * k,
                             2.5 * k, 6.5 * k, fill="#0284c7", outline=p.sidebar_accent, width=max(1, round(k)))
        wire = max(2, round(2 * k))
        badge.create_line(7.5 * k, 14.5 * k, 26.5 * k, 14.5 * k, fill="#ffffff", width=wire)
        for x in (7.5, 26.5):
            badge.create_oval((x - 1.9) * k, 12.6 * k, (x + 1.9) * k, 16.4 * k, fill="#ffffff", outline="#ffffff")
        badge.create_line(12 * k, 20.5 * k, 15.8 * k, 24.2 * k, 22.5 * k, 17.5 * k, fill="#ffffff", width=wire,
                          capstyle="round", joinstyle="round")
        badge.pack(side="left", padx=(0, self.px(10)))
        brand_text = tk.Frame(brand_box, bg=p.sidebar_bg)
        brand_text.pack(side="left", fill="x")
        tk.Label(brand_text, text="TripWire OS", bg=p.sidebar_bg, fg=p.sidebar_text_active, font=F(13, "bold")).pack(anchor="w")
        tk.Label(brand_text, text=f"v{__version__}", bg=p.sidebar_bg, fg=p.sidebar_accent, font=F(8, "bold")).pack(anchor="w")

        tk.Frame(sidebar, bg=p.sidebar_hover, height=1).pack(fill="x", padx=self.px(14), pady=(0, self.px(12)))

        nav_container = tk.Frame(sidebar, bg=p.sidebar_bg)
        nav_container.pack(fill="both", expand=True)
        icon_size = self.px(18)
        for index, (key, title, _subtitle) in enumerate(NAV_PAGES, start=1):
            row = tk.Frame(nav_container, bg=p.sidebar_bg, cursor="hand2")
            row.pack(fill="x", padx=self.px(10), pady=self.px(2))
            accent = tk.Frame(row, bg=p.sidebar_bg, width=self.px(4))
            accent.pack(side="left", fill="y")
            icon = tk.Canvas(row, width=icon_size, height=icon_size, bg=p.sidebar_bg, highlightthickness=0, cursor="hand2")
            icon.pack(side="left", padx=(self.px(12), 0))
            draw_nav_icon(icon, key, p.sidebar_text, icon_size)
            lbl = tk.Label(row, text=title, bg=p.sidebar_bg, fg=p.sidebar_text, font=F(10), anchor="w",
                           padx=self.px(10), pady=self.px(10), cursor="hand2")
            lbl.pack(side="left", fill="x", expand=True)
            hint = tk.Label(row, text=f"{SHORTCUT_PREFIX}{index}", bg=p.sidebar_bg, fg=p.text_subtle, font=F(8))
            hint.pack(side="right", padx=(0, self.px(8)))
            for widget in (row, accent, icon, lbl, hint):
                widget.bind("<Button-1>", lambda _e, page_key=key: self._show_page(page_key))
                widget.bind("<Enter>", lambda _e, page_key=key: self._on_nav_hover(page_key, True))
                widget.bind("<Leave>", lambda _e, page_key=key: self._on_nav_hover(page_key, False))
            self._nav_buttons[key] = (row, accent, icon, lbl)
            row.hint = hint  # type: ignore[attr-defined]

        footer = tk.Frame(sidebar, bg=p.sidebar_footer, padx=self.px(14), pady=self.px(12))
        footer.pack(fill="x", side="bottom")
        self._sidebar_dots: dict[str, tuple[tk.Canvas, int, tk.StringVar]] = {}
        for key, initial in (("agent", "Checking agent..."), ("vault", "Checking vault...")):
            line = tk.Frame(footer, bg=p.sidebar_footer)
            line.pack(fill="x", pady=(0, self.px(3)))
            d = self.px(8)
            dot = tk.Canvas(line, width=d + 2, height=d + 2, bg=p.sidebar_footer, highlightthickness=0)
            item = dot.create_oval(1, 1, d + 1, d + 1, fill=p.text_subtle, outline=p.text_subtle)
            dot.pack(side="left", padx=(0, self.px(8)))
            var = tk.StringVar(value=initial)
            tk.Label(line, textvariable=var, bg=p.sidebar_footer, fg=p.sidebar_text, font=F(9), anchor="w").pack(side="left", fill="x")
            self._sidebar_dots[key] = (dot, item, var)
        self.sidebar_status_var = tk.StringVar(value="")  # kept for callers that read it

        links = tk.Frame(footer, bg=p.sidebar_footer)
        links.pack(fill="x", pady=(self.px(8), 0))
        self.theme_link_var = tk.StringVar(value=f"Theme: {self.ui_settings['theme'].title()}")
        theme_link = tk.Label(links, textvariable=self.theme_link_var, bg=p.sidebar_footer, fg=p.sidebar_accent,
                              font=F(8, "bold"), cursor="hand2", anchor="w")
        theme_link.pack(side="left")
        theme_link.bind("<Button-1>", lambda _e: self._cycle_theme())
        about_link = tk.Label(links, text="About", bg=p.sidebar_footer, fg=p.sidebar_accent, font=F(8, "bold"),
                              cursor="hand2", anchor="e")
        about_link.pack(side="right")
        about_link.bind("<Button-1>", lambda _e: self._open_about())

        main_col = tk.Frame(self.shell, bg=p.bg)
        main_col.pack(side="left", fill="both", expand=True)

        topbar = tk.Frame(main_col, bg=p.surface, padx=self.px(24), pady=self.px(14))
        topbar.pack(fill="x")
        title_col = tk.Frame(topbar, bg=p.surface)
        title_col.pack(side="left", fill="x", expand=True)
        self.page_title_var = tk.StringVar(value="Overview")
        self.page_subtitle_var = tk.StringVar(value="")
        tk.Label(title_col, textvariable=self.page_title_var, bg=p.surface, fg=p.text, font=F(16, "bold")).pack(anchor="w")
        tk.Label(title_col, textvariable=self.page_subtitle_var, bg=p.surface, fg=p.text_subtle, font=F(9)).pack(anchor="w", pady=(1, 0))

        right_bar = tk.Frame(topbar, bg=p.surface)
        right_bar.pack(side="right", anchor="e")
        self.update_banner_button = ttk.Button(right_bar, text="Update available", style="UpdatePill.TButton",
                                               command=lambda: self._show_page("updates"))
        self.top_status = tk.StringVar(value="Checking laptop and USB vault...")
        self.top_status_lbl = tk.Label(right_bar, textvariable=self.top_status, bg=p.info_bg, fg=p.info,
                                       font=F(8, "bold"), padx=self.px(10), pady=self.px(5))
        self.top_status_lbl.pack(side="right", padx=(self.px(10), 0))

        tk.Frame(main_col, bg=p.border, height=1).pack(fill="x")

        self.page_stack = ttk.Frame(main_col, style="Page.TFrame", padding=(self.px(20), self.px(16), self.px(20), self.px(16)))
        self.page_stack.pack(fill="both", expand=True)
        self.page_stack.grid_rowconfigure(0, weight=1)
        self.page_stack.grid_columnconfigure(0, weight=1)

        for key, _title, _subtitle in NAV_PAGES:
            if key in SCROLLING_PAGES:
                page = ScrollablePage(self.page_stack, background=p.bg)
                page.grid(row=0, column=0, sticky="nsew")
                self._pages[key] = page
                setattr(self, f"{key}_tab", page.body)
            else:
                frame = ttk.Frame(self.page_stack, style="Page.TFrame")
                frame.grid(row=0, column=0, sticky="nsew")
                self._pages[key] = frame
                setattr(self, f"{key}_tab", frame)

        self._build_overview()
        self._build_rules()
        self._build_storage()
        self._build_evidence()
        self._build_protection()
        self._build_updates()
        self._build_settings()

    def _bind_shortcuts(self) -> None:
        modifier = "Command" if sys.platform == "darwin" else "Control"
        for index, (key, _title, _subtitle) in enumerate(NAV_PAGES, start=1):
            self.root.bind_all(f"<{modifier}-Key-{index}>", lambda _e, page_key=key: self._show_page(page_key))
        self.root.bind_all("<F5>", lambda _e: self._refresh_current_page())
        self.root.bind_all(f"<{modifier}-Key-r>", lambda _e: self._refresh_current_page())
        self.root.bind_all(f"<{modifier}-Key-s>", lambda _e: self._shortcut_save())
        self.root.bind_all(f"<{modifier}-Key-f>", lambda _e: self._focus_search())

    def _refresh_current_page(self) -> None:
        page = self._current_page
        if page == "protection":
            self._refresh_protection()
        elif page == "updates":
            self._check_updates()
        elif page == "storage":
            self._scan_candidates()
            self._request_refresh()
        else:
            self._request_refresh()

    def _shortcut_save(self) -> None:
        if self._current_page == "rules":
            self._save_rules_settings()

    def _paint_nav(self, key: str, state: str) -> None:
        p = self.p
        row, accent, icon, lbl = self._nav_buttons[key]
        bg = p.sidebar_bg if state == "idle" else p.sidebar_hover
        fg = p.sidebar_text if state == "idle" else p.sidebar_text_active
        for widget in (row, icon, lbl, row.hint):  # type: ignore[attr-defined]
            widget.configure(bg=bg)
        accent.configure(bg=p.sidebar_accent if state == "active" else bg)
        lbl.configure(fg=fg, font=F(10, "bold") if state == "active" else F(10))
        draw_nav_icon(icon, key, p.sidebar_accent if state == "active" else fg, self.px(18))

    def _on_nav_hover(self, key: str, entering: bool) -> None:
        if key != self._current_page:
            self._paint_nav(key, "hover" if entering else "idle")

    def _show_page(self, key: str) -> None:
        if key not in self._pages:
            return
        self._current_page = key
        self._pages[key].tkraise()
        for page_key, title, subtitle in NAV_PAGES:
            if page_key == key:
                self.page_title_var.set(title)
                self.page_subtitle_var.set(subtitle)
            self._paint_nav(page_key, "active" if page_key == key else "idle")

    # ------------------------------------------------------------------
    # Pages
    # ------------------------------------------------------------------

    def _empty_state(self, parent: tk.Misc, text: str) -> tk.Label:
        """A centred message placed over an empty table."""
        label = tk.Label(parent, text=text, bg=self.p.surface, fg=self.p.text_subtle, font=F(10),
                         justify="center", wraplength=self.px(460))
        return label

    def _build_overview(self) -> None:
        p = self.p
        tab = self.overview_tab
        cards = ttk.Frame(tab, style="Page.TFrame")
        cards.pack(fill="x", pady=(0, self.px(12)))
        self.agent_card_var = tk.StringVar(value="Checking...")
        self.vault_card_var = tk.StringVar(value="Checking...")
        self.camera_card_var = tk.StringVar(value="Off (safe default)")
        self.protection_card_var = tk.StringVar(value="Checking...")
        c1, self.agent_card_lbl = self._card(cards, "Monitoring Agent", self.agent_card_var)
        c2, self.vault_card_lbl = self._card(cards, "USB Evidence Vault", self.vault_card_var)
        c3, self.camera_card_lbl = self._card(cards, "Face Capture", self.camera_card_var)
        c4, self.protection_card_lbl = self._card(cards, "Disk Protection", self.protection_card_var)
        self._card_row(cards, [c1, c2, c3, c4])

        checklist, checklist_header = self._section(tab, "Quick setup checklist", "Start here")
        self._checklist_body = checklist
        self.checklist_summary_var = tk.StringVar(value="")
        self.checklist_summary_lbl = tk.Label(checklist_header, textvariable=self.checklist_summary_var, bg=p.surface,
                                              fg=p.warn, font=F(9, "bold"))
        self.checklist_summary_lbl.pack(side="right")
        self._step_badges: dict[str, tk.Label] = {}
        self._step_texts: dict[str, tk.StringVar] = {}
        steps = [
            ("vault", "Connect a USB drive and set up TripWire_Vault", "Open Storage", lambda: self._show_page("storage")),
            ("camera", "Turn on face capture for wrong password attempts", "Open Rules & Camera", lambda: self._show_page("rules")),
            ("agent", "Start the background monitoring agent", "Start Agent", self._start_agent),
            ("protection", "Check disk encryption (BitLocker / FileVault / LUKS)", "Open Protection", lambda: self._show_page("protection")),
        ]
        for row_idx, (key, default_text, btn_label, callback) in enumerate(steps):
            badge = tk.Label(checklist, text="TO DO", width=7, font=F(8, "bold"), bg=p.warn_bg, fg=p.warn, pady=self.px(2))
            badge.grid(row=row_idx, column=0, sticky="w", padx=(0, self.px(12)), pady=self.px(2))
            text_var = tk.StringVar(value=f"{row_idx + 1}. {default_text}")
            ttk.Label(checklist, textvariable=text_var).grid(row=row_idx, column=1, sticky="w", pady=self.px(2))
            ttk.Button(checklist, text=f"{btn_label} \u203a", style="Link.TButton", command=callback).grid(
                row=row_idx, column=2, sticky="e", padx=(self.px(10), 0), pady=self.px(1))
            self._step_badges[key] = badge
            self._step_texts[key] = text_var
        checklist.columnconfigure(1, weight=1)

        agent_box, _ = self._section(tab, "Background monitoring")
        self.agent_status_var = tk.StringVar(value="Checking agent status...")
        ttk.Label(agent_box, textvariable=self.agent_status_var, wraplength=self.px(820), justify="left").pack(anchor="w", pady=(0, self.px(10)))
        button_row = ttk.Frame(agent_box)
        button_row.pack(anchor="w", fill="x")
        self.start_button = ttk.Button(button_row, text="Start agent", style="Accent.TButton", command=self._start_agent)
        self.stop_button = ttk.Button(button_row, text="Stop agent", command=self._stop_agent)
        self.start_button.pack(side="left", padx=(0, self.px(8)))
        self._agent_button_anchor = ttk.Frame(button_row)
        self._agent_button_anchor.pack(side="left")
        if os.name == "nt":
            # Auto-start has its own line so the rows still fit with larger text on small screens.
            task_row = ttk.Frame(agent_box)
            task_row.pack(anchor="w", fill="x", pady=(self.px(8), 0))
            self.task_install_button = ttk.Button(task_row, text="Auto-start at sign-in...", command=self._install_task)
            self.task_install_button.pack(side="left", padx=(0, self.px(4)))
            self.task_verify_button = ttk.Button(task_row, text="Verify auto-start", command=self._verify_task)
            self.task_verify_button.pack(side="left", padx=self.px(4))
            self.task_remove_button = ttk.Button(task_row, text="Remove auto-start...", command=self._remove_task)
            self.task_remove_button.pack(side="left", padx=self.px(4))
        ttk.Button(button_row, text="Open agent log", command=self._open_agent_log).pack(side="left", padx=self.px(4))
        if os.name != "nt":
            ttk.Label(agent_box, text=autostart_hint(platform.system()), style="Hint.TLabel",
                      wraplength=self.px(820), justify="left").pack(anchor="w", pady=(self.px(8), 0))
        self.agent_log_var = tk.StringVar(value="")
        self.coverage_var = tk.StringVar(value="")
        ttk.Label(agent_box, textvariable=self.coverage_var, style="Sub.TLabel", wraplength=self.px(820), justify="left").pack(anchor="w", pady=(self.px(8), 0))

        self._build_activity_chart(tab)

        recent, recent_header = self._section(tab, "Recent activity", pady=(0, 0))
        ttk.Button(recent_header, text="View all evidence", style="Link.TButton",
                   command=lambda: self._show_page("evidence")).pack(side="right")
        holder = ttk.Frame(recent)
        holder.pack(fill="both", expand=True)
        self.recent_tree = ttk.Treeview(holder, columns=("time", "what", "flags"), show="headings", selectmode="none", height=6)
        for column, heading, width, stretch in (("time", "Time", 150, False), ("what", "What happened", 240, True), ("flags", "Risk", 200, True)):
            self.recent_tree.heading(column, text=heading)
            self.recent_tree.column(column, width=self.px(width), stretch=stretch)
        self._configure_row_tags(self.recent_tree)
        self.recent_tree.pack(fill="both", expand=True)
        self.recent_tree.bind("<Double-Button-1>", lambda _e: self._show_page("evidence"))
        self.recent_empty = self._empty_state(holder, "No activity yet. Start the agent, or send a test alert from Evidence to check logging.")

    # Overview activity chart
    def _build_activity_chart(self, tab: tk.Misc) -> None:
        box, header = self._section(tab, "Last 14 days", "Click a day to see its events")
        legend = tk.Frame(header, bg=self.p.surface)
        legend.pack(side="right")
        for color, text in ((self.p.bad, "Risky (wrong password, risk flags)"), (self.p.accent, "Other events")):
            tk.Frame(legend, bg=color, width=self.px(10), height=self.px(10)).pack(side="left", padx=(self.px(10), self.px(4)))
            tk.Label(legend, text=text, bg=self.p.surface, fg=self.p.text_muted, font=F(9)).pack(side="left")
        self.chart_summary_var = tk.StringVar(value="")
        ttk.Label(box, textvariable=self.chart_summary_var, style="Sub.TLabel").pack(anchor="w", pady=(0, self.px(6)))
        self.activity_chart = tk.Canvas(box, height=self.px(132), bg=self.p.surface, highlightthickness=0, cursor="hand2")
        self.activity_chart.pack(fill="x")
        self.activity_chart.bind("<Configure>", lambda _event: self._draw_activity_chart())
        self._chart_days: list[tuple[Any, int, int]] = []

    def _draw_activity_chart(self) -> None:
        canvas = getattr(self, "activity_chart", None)
        if canvas is None or not canvas.winfo_exists():
            return
        p = self.p
        days = daily_counts(self._last_records, 14)
        self._chart_days = days
        canvas.delete("all")
        width = max(canvas.winfo_width(), self.px(300))
        height = int(canvas.cget("height"))
        risky_total = sum(day[1] for day in days)
        total = sum(day[1] + day[2] for day in days)
        if not self._records_loaded:
            self.chart_summary_var.set("Loading...")
        elif total:
            self.chart_summary_var.set(
                f"{total} event{'s' if total != 1 else ''} in the last 14 days, "
                f"{risky_total} of them risky." if risky_total else
                f"{total} event{'s' if total != 1 else ''} in the last 14 days, none risky.")
        else:
            self.chart_summary_var.set("No events in the last 14 days.")
        label_band = self.px(18)
        top_pad = self.px(16)
        plot_bottom = height - label_band
        plot_height = plot_bottom - top_pad
        peak = max([day[1] + day[2] for day in days] + [1])
        slot = width / len(days)
        bar = max(self.px(6), min(self.px(30), slot * 0.56))
        canvas.create_line(0, plot_bottom, width, plot_bottom, fill=p.border)
        today = days[-1][0] if days else None
        for index, (day, risky, other) in enumerate(days):
            center = slot * index + slot / 2
            left, right = center - bar / 2, center + bar / 2
            tag = f"day{index}"
            # Invisible hit area so the whole column is clickable.
            canvas.create_rectangle(slot * index, 0, slot * (index + 1), height, fill=p.surface, outline="", tags=(tag,))
            y = plot_bottom
            for count, color in ((risky, p.bad), (other, p.accent)):
                if count:
                    size = max(self.px(3), plot_height * count / peak)
                    canvas.create_rectangle(left, y - size, right, y, fill=color, outline="", tags=(tag,))
                    y -= size
            if risky + other:
                canvas.create_text(center, y - self.px(2), text=str(risky + other), anchor="s", fill=p.text_muted,
                                   font=F(8), tags=(tag,))
            if index % 2 == (len(days) - 1) % 2 or slot > self.px(52):
                label = "Today" if day == today else f"{day.strftime('%b')} {day.day}"
                canvas.create_text(center, height - self.px(2), text=label, anchor="s",
                                   fill=p.text if day == today else p.text_subtle,
                                   font=F(8, "bold") if day == today else F(8), tags=(tag,))
            canvas.tag_bind(tag, "<Button-1>", lambda _event, chosen=day: self._show_day_in_evidence(chosen))

    def _show_day_in_evidence(self, day) -> None:
        self.event_filter_var.set("All Events")
        self.search_var.set("")
        self.date_filter_var.set(day.isoformat())
        self._render_events()
        self._show_page("evidence")

    def _configure_row_tags(self, tree: ttk.Treeview) -> None:
        tree.tag_configure("bad", background=self.p.bad_bg, foreground=self.p.text)
        tree.tag_configure("warn", background=self.p.warn_bg, foreground=self.p.text)
        tree.tag_configure("info", foreground=self.p.text_muted)

    def _build_rules(self) -> None:
        p = self.p
        tab = self.rules_tab
        cam_box, _ = self._section(tab, "Webcam capture", "Off by default; only on devices you own")
        self.camera_enabled_var = tk.BooleanVar(value=self.config.camera.enabled)
        ttk.Checkbutton(cam_box, text="Take a webcam photo when one of the selected events happens",
                        variable=self.camera_enabled_var).pack(anchor="w")

        triggers_frame = ttk.Frame(cam_box)
        triggers_frame.pack(fill="x", pady=(self.px(10), self.px(4)))
        ttk.Label(triggers_frame, text="Take a photo on:", style="Strong.TLabel").pack(anchor="w", pady=(0, self.px(4)))
        configured_triggers = {item.upper() for item in self.config.camera.capture_on}
        self.trigger_vars: dict[str, tk.BooleanVar] = {}
        for event_code, label in CAPTURE_TRIGGER_CHOICES:
            var = tk.BooleanVar(value=event_code in configured_triggers)
            self.trigger_vars[event_code] = var
            ttk.Checkbutton(triggers_frame, text=label, variable=var).pack(anchor="w", padx=(self.px(14), 0), pady=1)

        cam_opts = ttk.Frame(cam_box)
        cam_opts.pack(fill="x", pady=(self.px(8), self.px(4)))
        ttk.Label(cam_opts, text="Webcam device number:").pack(side="left")
        self.camera_index_var = tk.StringVar(value=str(self.config.camera.device_index))
        self.camera_index_entry = ttk.Spinbox(cam_opts, from_=0, to=10, textvariable=self.camera_index_var, width=5)
        self.camera_index_entry.pack(side="left", padx=(self.px(8), self.px(12)))
        ttk.Label(cam_opts, text="0 is the default webcam; try 1 if 0 is an infrared camera", style="Hint.TLabel").pack(side="left")

        self.local_fallback_var = tk.BooleanVar(value=self.config.camera.allow_capture_without_external_storage)
        ttk.Checkbutton(cam_box, text="Save photos on this laptop when the USB vault is unplugged",
                        variable=self.local_fallback_var).pack(anchor="w", pady=(self.px(6), self.px(10)))
        ttk.Button(cam_box, text="Test webcam now (saves one test photo)", command=self._test_camera).pack(anchor="w")

        timing_box, _ = self._section(tab, "Timing and quiet hours")
        self.off_start_var = tk.StringVar(value=self.config.agent.off_hours_start)
        self.off_end_var = tk.StringVar(value=self.config.agent.off_hours_end)
        self.capture_cooldown_var = tk.StringVar(value=str(self.config.agent.capture_cooldown_seconds))
        self.poll_interval_var = tk.StringVar(value=str(self.config.agent.poll_interval_seconds))
        self.burst_window_var = tk.StringVar(value=str(self.config.agent.event_log_cooldown_seconds))
        self._rule_entries: dict[str, ttk.Entry] = {}
        self._rule_hints: dict[str, ttk.Label] = {}

        def field_row(row: int, key: str, label: str, hint: str, var: tk.StringVar | None = None, pair: tuple[tk.StringVar, tk.StringVar] | None = None) -> None:
            ttk.Label(timing_box, text=label).grid(row=row, column=0, sticky="w", pady=self.px(4))
            cell = ttk.Frame(timing_box)
            cell.grid(row=row, column=1, sticky="w", padx=(self.px(12), 0), pady=self.px(4))
            if pair:
                start = ttk.Entry(cell, textvariable=pair[0], width=7)
                start.pack(side="left")
                ttk.Label(cell, text=" to ").pack(side="left")
                end = ttk.Entry(cell, textvariable=pair[1], width=7)
                end.pack(side="left")
                self._rule_entries["off_start"] = start
                self._rule_entries["off_end"] = end
            else:
                entry = ttk.Entry(cell, textvariable=var, width=9)
                entry.pack(side="left")
                self._rule_entries[key] = entry
            hint_label = ttk.Label(cell, text=hint, style="Hint.TLabel")
            hint_label.pack(side="left", padx=(self.px(10), 0))
            hint_label.default_text = hint  # type: ignore[attr-defined]
            self._rule_hints[key] = hint_label

        field_row(0, "off_hours", "Off-hours window (24-hour HH:MM)", "Logins in this window are flagged", pair=(self.off_start_var, self.off_end_var))
        field_row(1, "capture_cooldown", "Wait between photos (seconds)", "0 to 86400", var=self.capture_cooldown_var)
        field_row(2, "poll_interval", "Check every (seconds)", "1 to 3600", var=self.poll_interval_var)
        field_row(3, "burst_window", "Group repeated wrong passwords (seconds)", "0 logs every attempt separately", var=self.burst_window_var)

        monitors_box, _ = self._section(tab, "What TripWire watches")
        self.mon_win_sec_var = tk.BooleanVar(value=self.config.monitors.windows_security)
        self.mon_win_usb_var = tk.BooleanVar(value=self.config.monitors.windows_usb_storage)
        self.mon_lin_auth_var = tk.BooleanVar(value=self.config.monitors.linux_auth_log)
        self.mon_lin_usb_var = tk.BooleanVar(value=self.config.monitors.linux_usb_storage)
        self.mon_lin_mnt_var = tk.BooleanVar(value=self.config.monitors.linux_external_mounts)
        monitor_vars = {
            "windows_security": self.mon_win_sec_var,
            "windows_usb_storage": self.mon_win_usb_var,
            "linux_auth_log": self.mon_lin_auth_var,
            "linux_usb_storage": self.mon_lin_usb_var,
            "linux_external_mounts": self.mon_lin_mnt_var,
        }
        for key, title, description in monitor_choices(platform.system()):
            ttk.Checkbutton(monitors_box, text=title, variable=monitor_vars[key]).pack(anchor="w", pady=(self.px(4), 0))
            ttk.Label(monitors_box, text=description, style="Hint.TLabel", wraplength=self.px(760),
                      justify="left").pack(anchor="w", padx=(self.px(26), 0), pady=(0, self.px(4)))

        save_row = ttk.Frame(tab, style="Page.TFrame")
        save_row.pack(fill="x", pady=(self.px(2), self.px(4)))
        self.save_rules_button = ttk.Button(save_row, text="Save Rules & Camera Settings", style="Accent.TButton",
                                            command=self._save_rules_settings)
        self.save_rules_button.pack(side="left")
        self.rules_status_var = tk.StringVar(value="")
        self.rules_status_lbl = tk.Label(save_row, textvariable=self.rules_status_var, bg=p.bg, fg=p.text_muted, font=F(9, "bold"))
        self.rules_status_lbl.pack(side="left", padx=(self.px(12), 0))
        ttk.Label(save_row, text=f"{SHORTCUT_PREFIX}S saves", style="PageSub.TLabel").pack(side="right")

        self._rules_snapshot = self._rules_values()
        for var in self._rules_vars():
            var.trace_add("write", lambda *_args: self._on_rules_changed())
        self._on_rules_changed()

    def _rules_vars(self) -> list[tk.Variable]:
        return [
            self.camera_enabled_var, *self.trigger_vars.values(), self.camera_index_var, self.local_fallback_var,
            self.off_start_var, self.off_end_var, self.capture_cooldown_var, self.poll_interval_var, self.burst_window_var,
            self.mon_win_sec_var, self.mon_win_usb_var, self.mon_lin_auth_var, self.mon_lin_usb_var, self.mon_lin_mnt_var,
        ]

    def _rules_values(self) -> tuple:
        values = []
        for var in self._rules_vars():
            value = var.get()
            values.append(value.strip() if isinstance(value, str) else value)
        return tuple(values)

    def _rules_dirty(self) -> bool:
        return hasattr(self, "trigger_vars") and self._rules_values() != self._rules_snapshot

    def _rules_errors(self) -> dict[str, str]:
        return rules_form_errors(
            off_start=self.off_start_var.get(), off_end=self.off_end_var.get(),
            capture_cooldown=self.capture_cooldown_var.get(), poll_interval=self.poll_interval_var.get(),
            burst_window=self.burst_window_var.get(), device_index=self.camera_index_var.get(),
        )

    def _on_rules_changed(self) -> None:
        errors = self._rules_errors()
        for key, hint_label in self._rule_hints.items():
            message = errors.get(key)
            hint_label.configure(text=message or hint_label.default_text,  # type: ignore[attr-defined]
                                 style="Error.TLabel" if message else "Hint.TLabel")
        invalid_entries = {
            "off_start": "off_hours" in errors and validate_hhmm(self.off_start_var.get()) is not None,
            "off_end": "off_hours" in errors and validate_hhmm(self.off_end_var.get()) is not None,
            "capture_cooldown": "capture_cooldown" in errors,
            "poll_interval": "poll_interval" in errors,
            "burst_window": "burst_window" in errors,
        }
        for key, invalid in invalid_entries.items():
            self._rule_entries[key].configure(style="Invalid.TEntry" if invalid else "TEntry")
        self.camera_index_entry.configure(style="Invalid.TSpinbox" if "device_index" in errors else "TSpinbox")
        dirty = self._rules_dirty()
        if errors:
            message, tone = ("Fix the highlighted fields to save." if "device_index" not in errors
                             else errors["device_index"]), "bad"
        elif dirty:
            message, tone = "Unsaved changes", "warn"
        else:
            message, tone = self._rules_saved_message, "ok"
        self.rules_status_var.set(message)
        self.rules_status_lbl.configure(fg=self.p.tone(tone))
        self.save_rules_button.configure(state="normal" if dirty and not errors else "disabled")

    def _build_storage(self) -> None:
        tab = self.storage_tab
        mode_box, _ = self._section(tab, "Vault mode, retention & Fleet Server", "Local vault works without a plugged-in USB")
        self.storage_mode_var = tk.StringVar(value=self.config.storage.mode)
        self.retention_days_var = tk.StringVar(value=str(self.config.storage.retention_days))
        self.max_captures_mb_var = tk.StringVar(value=str(self.config.storage.max_captures_mb))
        self.server_enabled_var = tk.BooleanVar(value=self.config.server.enabled)
        self.server_url_var = tk.StringVar(value=self.config.server.url or "")
        self.server_device_id_var = tk.StringVar(value=self.config.server.device_id or "")
        self.server_token_var = tk.StringVar(value=self.config.server.device_token or "")
        self.server_upload_images_var = tk.BooleanVar(value=self.config.server.upload_images)
        self.server_remote_lock_var = tk.BooleanVar(value=self.config.server.allow_remote_lock)
        self.server_insecure_http_var = tk.BooleanVar(value=self.config.server.allow_insecure_http)
        self.server_alarm_var = tk.BooleanVar(value=self.config.server.allow_remote_alarm)
        self.server_location_var = tk.BooleanVar(value=self.config.server.share_location)
        self.server_test_var = tk.StringVar(value="")

        mode_row = ttk.Frame(mode_box)
        mode_row.pack(fill="x", pady=(0, self.px(6)))
        ttk.Label(mode_row, text="Storage mode:").pack(side="left", padx=(0, self.px(8)))
        ttk.Radiobutton(mode_row, text="Local Vault (no USB needed)", value="local", variable=self.storage_mode_var).pack(side="left", padx=(0, self.px(12)))
        ttk.Radiobutton(mode_row, text="External USB Vault", value="external", variable=self.storage_mode_var).pack(side="left")

        ret_row = ttk.Frame(mode_box)
        ret_row.pack(fill="x", pady=(0, self.px(8)))
        ttk.Label(ret_row, text="Keep photos (days, 0=forever):").pack(side="left", padx=(0, self.px(6)))
        ttk.Entry(ret_row, textvariable=self.retention_days_var, width=6).pack(side="left", padx=(0, self.px(14)))
        ttk.Label(ret_row, text="Max captures (MB, 0=unlimited):").pack(side="left", padx=(0, self.px(6)))
        ttk.Entry(ret_row, textvariable=self.max_captures_mb_var, width=8).pack(side="left")

        srv_form = ttk.Frame(mode_box)
        srv_form.pack(fill="x", pady=(self.px(4), self.px(6)))
        ttk.Checkbutton(srv_form, text="Sync events & photos to TripWire Fleet Server", variable=self.server_enabled_var).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, self.px(4))
        )
        ttk.Label(srv_form, text="Server URL").grid(row=1, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(3))
        ttk.Entry(srv_form, textvariable=self.server_url_var, width=44).grid(row=1, column=1, sticky="ew", pady=self.px(3))
        ttk.Label(srv_form, text="Device ID").grid(row=2, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(3))
        ttk.Entry(srv_form, textvariable=self.server_device_id_var, width=32).grid(row=2, column=1, sticky="w", pady=self.px(3))
        ttk.Label(srv_form, text="Device Token").grid(row=3, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(3))
        ttk.Entry(srv_form, textvariable=self.server_token_var, width=44, show="*").grid(row=3, column=1, sticky="ew", pady=self.px(3))
        ttk.Checkbutton(srv_form, text="Upload captured webcam photos to server", variable=self.server_upload_images_var).grid(
            row=4, column=0, columnspan=2, sticky="w", pady=self.px(2)
        )
        ttk.Checkbutton(srv_form, text="Allow authorized Fleet Server admins to remotely lock this laptop", variable=self.server_remote_lock_var).grid(
            row=5, column=0, columnspan=2, sticky="w", pady=self.px(2)
        )
        ttk.Checkbutton(srv_form, text="Allow the Fleet Console to sound an alarm or show a message on this laptop",
                        variable=self.server_alarm_var).grid(row=6, column=0, columnspan=2, sticky="w", pady=self.px(2))
        ttk.Checkbutton(srv_form, text="Find my laptop: send this laptop's location and Wi-Fi name to the Fleet Server",
                        variable=self.server_location_var).grid(row=7, column=0, columnspan=2, sticky="w", pady=self.px(2))
        ttk.Checkbutton(srv_form, text="Allow plain http:// on my home network (a server on a phone or PC at home; never for internet addresses)",
                        variable=self.server_insecure_http_var).grid(row=8, column=0, columnspan=2, sticky="w", pady=self.px(2))
        srv_tools = ttk.Frame(srv_form)
        srv_tools.grid(row=9, column=0, columnspan=2, sticky="w", pady=(self.px(4), 0))
        ttk.Button(srv_tools, text="Pair with code...", style="Accent.TButton", command=self._open_pair_dialog).pack(side="left")
        ttk.Button(srv_tools, text="Scan QR code", command=self._scan_pair_qr).pack(side="left", padx=(self.px(8), 0))
        srv_tools2 = ttk.Frame(srv_form)
        srv_tools2.grid(row=10, column=0, columnspan=2, sticky="w", pady=(self.px(6), 0))
        ttk.Button(srv_tools2, text="Paste connect command", command=self._paste_connect_command).pack(side="left")
        ttk.Button(srv_tools2, text="Test connection", command=self._test_server_connection).pack(side="left", padx=(self.px(8), 0))
        self._auto_wrap(ttk.Label(srv_form, textvariable=self.server_test_var, style="Hint.TLabel", justify="left"), srv_form, margin=8).grid(
            row=11, column=0, columnspan=2, sticky="w", pady=(self.px(4), 0))
        srv_form.columnconfigure(1, weight=1)

        mode_actions = ttk.Frame(mode_box)
        mode_actions.pack(anchor="w", pady=(self.px(6), 0))
        ttk.Button(mode_actions, text="Save Vault & Server Settings", style="Accent.TButton",
                   command=self._save_vault_and_server_settings).pack(side="left")
        ttk.Button(mode_actions, text="Verify Log Integrity", command=self._verify_vault_integrity).pack(side="left", padx=self.px(8))
        ttk.Button(mode_actions, text="Open Vault Folder", command=self._open_vault).pack(side="left", padx=self.px(4))

        quick_box, _ = self._section(tab, "Optional external USB drive setup", "Only needed in External USB Vault mode")
        self.candidate_var = tk.StringVar(value="")
        picker_row = ttk.Frame(quick_box)
        picker_row.pack(fill="x")
        # The button is packed first so it keeps its size; the list stretches to fill the rest.
        ttk.Button(picker_row, text="Rescan drives", command=self._scan_candidates).pack(side="right", padx=(self.px(8), 0))
        self.candidate_combo = ttk.Combobox(picker_row, textvariable=self.candidate_var, state="readonly", width=30)
        self.candidate_combo.pack(side="left", fill="x", expand=True)
        self.candidate_combo.bind("<<ComboboxSelected>>", self._select_candidate)
        quick_actions = ttk.Frame(quick_box)
        quick_actions.pack(anchor="w", pady=(self.px(10), 0))
        ttk.Button(quick_actions, text="Use Selected Drive & Set Up Vault", style="Accent.TButton",
                   command=self._quick_setup_storage).pack(side="left")
        ttk.Button(quick_actions, text="Open Vault Folder", command=self._open_vault).pack(side="left", padx=self.px(8))
        ttk.Button(quick_actions, text="Run Write Test", command=self._test_storage).pack(side="left", padx=self.px(4))
        if os.name == "nt":
            encrypt_row = ttk.Frame(quick_box)
            encrypt_row.pack(fill="x", pady=(self.px(8), 0))
            ttk.Button(encrypt_row, text="Encrypt the vault drive...", command=self._encrypt_vault_drive).pack(side="left")
            ttk.Label(encrypt_row, text="A password protects the photos if the USB drive is lost.",
                      style="Hint.TLabel").pack(side="left", padx=self.px(8))

        status_box, _ = self._section(tab, "Current vault status")
        self.storage_status_var = tk.StringVar(value="Checking...")
        self.storage_status_label = tk.Label(status_box, textvariable=self.storage_status_var, bg=self.p.surface,
                                             fg=self.p.text, font=F(10), wraplength=self.px(800), justify="left", anchor="w")
        self.storage_status_label.pack(anchor="w", fill="x")

        form, adv_header = self._section(tab, "Advanced drive identity", "Filled in automatically by quick setup")
        self._advanced_toggle_var = tk.StringVar()
        ttk.Button(adv_header, textvariable=self._advanced_toggle_var, style="Link.TButton",
                   command=self._toggle_advanced_storage).pack(side="right")
        self._advanced_body = form
        self.mount_path_var = tk.StringVar(value=self.config.storage.mount_path or "")
        self.label_var = tk.StringVar(value=self.config.storage.expected_label or "")
        self.uuid_var = tk.StringVar(value=self.config.storage.expected_uuid or "")
        self.unverified_var = tk.BooleanVar(value=self.config.storage.allow_unverified_mount)
        ttk.Label(form, text="Drive root (for example E:\\)").grid(row=0, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(4))
        ttk.Entry(form, textvariable=self.mount_path_var, width=48).grid(row=0, column=1, sticky="ew", pady=self.px(4))
        ttk.Button(form, text="Browse...", command=self._browse_mount).grid(row=0, column=2, padx=(self.px(8), 0), pady=self.px(4))
        ttk.Label(form, text="Volume label").grid(row=1, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(4))
        ttk.Entry(form, textvariable=self.label_var, width=36).grid(row=1, column=1, sticky="w", pady=self.px(4))
        ttk.Label(form, text="Volume UUID / serial").grid(row=2, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(4))
        ttk.Entry(form, textvariable=self.uuid_var, width=36).grid(row=2, column=1, sticky="w", pady=self.px(4))
        ttk.Checkbutton(form, text="Allow an unverified mounted drive (only if your USB has no label or serial)",
                        variable=self.unverified_var).grid(row=3, column=1, columnspan=2, sticky="w", pady=(self.px(4), self.px(8)))
        form.columnconfigure(1, weight=1)
        adv_buttons = ttk.Frame(form)
        adv_buttons.grid(row=4, column=1, columnspan=2, sticky="w", pady=(self.px(4), 0))
        ttk.Button(adv_buttons, text="Save manual settings", command=self._save_storage_settings).pack(side="left")
        ttk.Button(adv_buttons, text="Create / verify vault folders", command=self._initialize_vault).pack(side="left", padx=self.px(8))
        self._apply_advanced_storage()
        self._scan_candidates()

    def _encrypt_vault_drive(self) -> None:
        mount = (self.config.storage.mount_path or "").strip()
        letter = mount[:2].upper() if len(mount) >= 2 and mount[1] == ":" else ""
        if self.config.storage.mode != "external" or not letter:
            messagebox.showinfo("Encrypt the vault drive", "Set up an external USB vault first (choose the drive above "
                                "and click 'Use Selected Drive & Set Up Vault').", parent=self.root)
            return
        message = (
            f"Windows will encrypt the USB vault drive {letter} with BitLocker To Go.\n\n"
            "Your files on it are kept. You choose a password; this PC opens the drive by itself, and other "
            "computers ask for the password. Macs and Linux need extra software to read it.\n\n"
            "First choose where to save the drive's recovery key. It must not be on the USB drive itself."
        )
        if not messagebox.askokcancel("Encrypt the vault drive", message, parent=self.root):
            return
        path = filedialog.asksaveasfilename(
            title="Save the vault drive recovery key (not on the vault drive)",
            defaultextension=".txt", initialfile="TripWire vault recovery key.txt",
            filetypes=[("Text file", "*.txt")], parent=self.root,
        )
        if not path:
            return
        if Path(path).exists():
            messagebox.showerror("Choose a new name", "That file already exists. Choose a new file name.", parent=self.root)
            return
        try:
            launch_vault_encryption(letter, path)
        except HardeningError as exc:
            messagebox.showerror("Could not start", str(exc), parent=self.root)
            return
        messagebox.showinfo("Encrypt the vault drive", "Follow the steps in the window that opened. Nothing changes "
                            "until you type ENCRYPT.", parent=self.root)

    def _toggle_advanced_storage(self) -> None:
        self._advanced_storage_open = not self._advanced_storage_open
        self._apply_advanced_storage()

    def _apply_advanced_storage(self) -> None:
        header = self._advanced_body.header  # type: ignore[attr-defined]
        if self._advanced_storage_open:
            header.pack_configure(pady=(self.px(12), 0))
            self._advanced_body.pack(fill="both", expand=True)
            self._advanced_toggle_var.set("Hide")
        else:
            self._advanced_body.pack_forget()
            header.pack_configure(pady=(self.px(12), self.px(12)))
            self._advanced_toggle_var.set("Show")

    def _build_evidence(self) -> None:
        tab = self.evidence_tab
        top_row = ttk.Frame(tab, style="Page.TFrame")
        top_row.pack(fill="x", pady=(0, self.px(8)))
        self.event_count_var = tk.StringVar(value="Loading events...")
        tk.Label(top_row, textvariable=self.event_count_var, bg=self.p.bg, fg=self.p.text, font=F(11, "bold")).pack(side="left")
        ttk.Button(top_row, text="Open Vault", command=self._open_vault).pack(side="right")
        ttk.Button(top_row, text="Export...", command=self._open_export_dialog).pack(side="right", padx=(0, self.px(8)))
        ttk.Button(top_row, text="Send Test Alert", style="Accent.TButton", command=self._send_test_alert).pack(side="right", padx=(0, self.px(8)))

        filters = ttk.Frame(tab, style="Page.TFrame")
        filters.pack(fill="x", pady=(0, self.px(10)))
        # Buttons are packed first so they keep their size when space runs out.
        ttk.Button(filters, text="Clear", width=7, command=self._clear_filters).pack(side="right")
        self.search_var = tk.StringVar(value="")
        self.search_entry = self._placeholder_entry(filters, self.search_var, "Search account, event, source or details",
                                                    width=34)
        self.search_entry.master.pack(side="left", fill="x", expand=True, padx=(0, self.px(12)))
        self.search_entry.bind("<Escape>", lambda _event: self.search_var.set(""))
        self._search_job: str | None = None
        self.search_var.trace_add("write", lambda *_args: self._schedule_render_events())
        ttk.Label(filters, text="Show", style="Page.TLabel").pack(side="left")
        self.event_filter_var = tk.StringVar(value="All Events")
        self._filter_map: dict[str, str] = {"All Events": "ALL", "Risky only": "RISKY"}
        for code in EVIDENCE_FILTER_CODES:
            self._filter_map[friendly_event_name(code)] = code
        self.event_filter = ttk.Combobox(filters, textvariable=self.event_filter_var, state="readonly", width=20,
                                         values=list(self._filter_map.keys()))
        self.event_filter.pack(side="left", padx=(self.px(6), self.px(12)))
        self.event_filter.bind("<<ComboboxSelected>>", lambda _event: self._render_events())
        ttk.Label(filters, text="Day", style="Page.TLabel").pack(side="left")
        self.date_filter_var = tk.StringVar(value="")
        date_entry = self._placeholder_entry(filters, self.date_filter_var, "YYYY-MM-DD", width=12)
        date_entry.master.pack(side="left", padx=(self.px(6), self.px(8)))
        self.date_filter_var.trace_add("write", lambda *_args: self._schedule_render_events())

        table_card = tk.Frame(tab, bg=self.p.surface, highlightthickness=1, highlightbackground=self.p.border)
        table_card.pack(fill="both", expand=True)
        table_frame = ttk.Frame(table_card)
        table_frame.pack(fill="both", expand=True)
        columns = ("timestamp", "event_type", "username", "camera", "risk")
        self._thumbs_enabled = pillow_available()
        tree_style = "Evidence.Treeview" if self._thumbs_enabled else "Treeview"
        self.events_tree = ttk.Treeview(table_frame, columns=columns, selectmode="browse", height=6, style=tree_style,
                                        show="tree headings" if self._thumbs_enabled else "headings")
        if self._thumbs_enabled:
            self.events_tree.heading("#0", text="Photo")
            self.events_tree.column("#0", width=self.px(THUMB_SIZE[0] + 22), minwidth=self.px(THUMB_SIZE[0] + 22),
                                    stretch=False, anchor="center")
        headings = {"timestamp": "Time (local)", "event_type": "What Happened", "username": "Account",
                    "camera": "Camera", "risk": "Risk Flags"}
        widths = {"timestamp": 150, "event_type": 200, "username": 110, "camera": 170, "risk": 190}
        for column in columns:
            self.events_tree.heading(column, text=headings[column])
            self.events_tree.column(column, width=self.px(widths[column]), stretch=column in {"risk", "event_type"})
        self._configure_row_tags(self.events_tree)
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.events_tree.yview)
        self.events_tree.configure(yscrollcommand=scroll.set)
        self.events_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.events_tree.bind("<<TreeviewSelect>>", self._on_select_event)
        self.events_tree.bind("<Double-Button-1>", self._on_event_double_click)
        self.events_tree.bind("<Return>", lambda _event: self._open_selected_capture())
        self.events_empty = self._empty_state(table_frame, "")
        legend = ttk.Frame(tab, style="Page.TFrame")
        legend.pack(fill="x", pady=(self.px(6), 0))
        for tone, text in (("bad", "Risk flagged"), ("warn", "Wrong password")):
            tk.Label(legend, text="  ", bg=self.p.tone_bg(tone), highlightthickness=1, highlightbackground=self.p.border).pack(side="left")
            ttk.Label(legend, text=text, style="PageSub.TLabel").pack(side="left", padx=(self.px(4), self.px(14)))
        ttk.Label(legend, text=f"{PHOTO_MARK} photo saved: double-click the row to view it", style="PageSub.TLabel").pack(side="left")

        details, details_header = self._section(tab, "Selected event", pady=(self.px(10), 0))
        self.show_raw_json_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(details_header, text="Show raw JSON", variable=self.show_raw_json_var,
                        command=self._on_select_event).pack(side="right")
        content = ttk.Frame(details)
        content.pack(fill="x")
        self.event_detail = self._text_widget(content, height=7)
        self.event_detail.pack(side="left", fill="both", expand=True, padx=(0, self.px(12)))
        preview_box = tk.Frame(content, bg=self.p.surface_alt, highlightthickness=1, highlightbackground=self.p.border,
                               width=self.px(250), height=self.px(160))
        preview_box.pack(side="right", fill="y")
        preview_box.pack_propagate(False)
        self.preview_label = tk.Label(preview_box, text="Select an event with a photo\nto preview it here.\nDouble-click to enlarge.",
                                      bg=self.p.surface_alt, fg=self.p.text_subtle, font=F(9), justify="center")
        self.preview_label.pack(fill="both", expand=True)
        self.preview_label.bind("<Double-Button-1>", lambda _event: self._open_selected_capture())
        detail_buttons = ttk.Frame(details)
        detail_buttons.pack(fill="x", pady=(self.px(8), 0))
        ttk.Button(detail_buttons, text="View photo", command=self._open_selected_capture).pack(side="left")
        ttk.Button(detail_buttons, text="Refresh", command=self._refresh_events).pack(side="left", padx=self.px(8))
        self._show_detail_placeholder()

    def _show_detail_placeholder(self) -> None:
        self._set_text(self.event_detail, "Select an event above to see what happened, when, and whether a photo was taken.",
                       muted=True, color=self.p.text_subtle)

    def _build_protection(self) -> None:
        tab = self.protection_tab
        cards = ttk.Frame(tab, style="Page.TFrame")
        cards.pack(fill="x", pady=(0, self.px(12)))
        self.prot_card_vars: dict[str, tk.StringVar] = {}
        self.prot_card_labels: dict[str, tk.Label] = {}
        frames = []
        for key, title in (("edition", "System & Edition"), ("encryption", "Disk Encryption"),
                           ("tpm", "TPM Security Chip"), ("secure_boot", "Secure Boot")):
            var = tk.StringVar(value="Checking...")
            card, lbl = self._card(cards, title, var)
            frames.append(card)
            self.prot_card_vars[key] = var
            self.prot_card_labels[key] = lbl
        self._card_row(cards, frames)

        check_box, check_header = self._section(tab, "Protection checklist",
                                                "If someone takes this laptop, what can they get into?")
        self.protection_score_var = tk.StringVar(value="")
        tk.Label(check_header, textvariable=self.protection_score_var, bg=self.p.surface, fg=self.p.text,
                 font=F(11, "bold")).pack(side="right")
        self.checklist_frame = ttk.Frame(check_box)
        self.checklist_frame.pack(fill="x")
        ttk.Label(self.checklist_frame, text="Checking...", style="Sub.TLabel").pack(anchor="w")
        self._auto_wrap(ttk.Label(check_box, style="Hint.TLabel", wraplength=self.px(700), justify="left",
                  text=("Every fix opens its own window, checks again, and asks you to confirm. Each one is recorded, "
                        "so Settings > Undo changes can put it back. TripWire never changes the BIOS or your files.")
                  ), check_box, 40).pack(anchor="w", pady=(self.px(8), 0))

        next_box, _ = self._section(tab, "What this means")
        self.protection_next_var = tk.StringVar(value="Running read-only hardware and OS checks...")
        ttk.Label(next_box, textvariable=self.protection_next_var, wraplength=self.px(820), justify="left").pack(anchor="w")
        row = ttk.Frame(next_box)
        row.pack(fill="x", pady=(self.px(10), 0))
        ttk.Button(row, text="Refresh checks", command=self._refresh_protection).pack(side="left")
        ttk.Button(row, text="Manual BIOS / UEFI Checklist", command=self._show_boot_checklist).pack(side="left", padx=self.px(8))
        # Windows-only actions get their own line so the rows still fit with larger text on small screens.
        windows_row = ttk.Frame(next_box)
        if os.name == "nt":
            windows_row.pack(fill="x", pady=(self.px(8), 0))
        self.relaunch_admin_button = ttk.Button(windows_row, text="Relaunch as Administrator", command=self._relaunch_as_admin)
        self.bitlocker_button = ttk.Button(windows_row, text="Guided BitLocker Setup...", style="Accent.TButton", command=self._start_bitlocker)
        if os.name == "nt":
            self.relaunch_admin_button.pack(side="left")
            self.bitlocker_button.pack(side="left", padx=self.px(8))

        report_box, _ = self._section(tab, "Full read-only hardware report", expand=True, pady=(0, 0))
        self.protection_report = self._text_widget(report_box, height=10, mono=True)
        self.protection_report.pack(fill="both", expand=True)
        self._set_text(self.protection_report, "Checking this laptop...", muted=True, color=self.p.text_subtle)

    def _build_updates(self) -> None:
        tab = self.updates_tab
        cards = ttk.Frame(tab, style="Page.TFrame")
        cards.pack(fill="x", pady=(0, self.px(12)))
        self.current_version_var = tk.StringVar(value=f"v{__version__}")
        self.latest_version_var = tk.StringVar(value="Not checked yet")
        self.install_mode_var = tk.StringVar(value="Standalone app (.exe)" if is_frozen_executable() else "Python package")
        u1, _ = self._card(cards, "Installed Version", self.current_version_var)
        u2, self.latest_version_lbl = self._card(cards, "Latest GitHub Release", self.latest_version_var)
        u3, _ = self._card(cards, "Install Type", self.install_mode_var)
        self._card_row(cards, [u1, u2, u3])

        action_box, _ = self._section(tab, "Check and install")
        action_row = ttk.Frame(action_box)
        action_row.pack(fill="x")
        self.check_update_button = ttk.Button(action_row, text="Check for updates", command=self._check_updates)
        self.check_update_button.pack(side="left")
        self.install_update_button = ttk.Button(action_row, text="Download & install verified update", style="Accent.TButton",
                                                command=self._install_update, state="disabled")
        self.install_update_button.pack(side="left", padx=self.px(8))
        links_row = ttk.Frame(action_box)
        links_row.pack(fill="x", pady=(self.px(8), 0))
        ttk.Button(links_row, text="Releases Hub", command=lambda: webbrowser.open(PAGES_URL)).pack(side="left")
        ttk.Button(links_row, text="GitHub Releases", command=lambda: webbrowser.open(RELEASES_PAGE_URL)).pack(side="left", padx=self.px(8))
        self.update_status_var = tk.StringVar(value="TripWire checks GitHub for a new release shortly after it starts.")
        ttk.Label(action_box, textvariable=self.update_status_var, wraplength=self.px(820), justify="left").pack(anchor="w", pady=(self.px(10), 0))

        if self._is_windows_exe():
            self._build_windows_app_section(tab)

        notes_box, _ = self._section(tab, "Release notes and SHA-256 manifest", expand=True, pady=(0, 0))
        self.update_details = self._text_widget(notes_box, height=12, mono=True)
        self.update_details.pack(fill="both", expand=True)
        self._set_text(self.update_details, "Release notes and checksums appear here after TripWire checks GitHub for updates.",
                       muted=True, color=self.p.text_subtle)

    # ------------------------------------------------------------------
    # Settings page
    # ------------------------------------------------------------------

    def _segmented(self, parent: tk.Misc, key: str, options: list[tuple[str, str]]) -> ttk.Frame:
        """A row of joined buttons for one appearance setting; picking one applies it."""
        frame = ttk.Frame(parent)
        var = tk.StringVar(value=self.ui_settings[key])
        for value, label in options:
            ttk.Radiobutton(frame, text=label, value=value, variable=var, style="Segment.Toolbutton",
                            command=lambda v=var, k=key: self._on_segment(k, v)).pack(side="left")
        return frame

    def _on_segment(self, key: str, var: tk.StringVar) -> None:
        if not self._set_ui_setting(key, var.get()):
            var.set(self.ui_settings[key])

    def _build_settings(self) -> None:
        tab = self.settings_tab
        look, _ = self._section(tab, "Appearance", "Changes apply straight away.")
        look.columnconfigure(1, weight=1)

        def row(index: int, label: str, make: Callable[[tk.Misc], tk.Misc], hint: str = "") -> None:
            ttk.Label(look, text=label, style="Strong.TLabel").grid(row=index, column=0, sticky="nw",
                                                                   pady=self.px(8), padx=(0, self.px(18)))
            holder = ttk.Frame(look)
            holder.grid(row=index, column=1, sticky="w", pady=self.px(6))
            make(holder).pack(anchor="w")
            if hint:
                ttk.Label(holder, text=hint, style="Hint.TLabel").pack(anchor="w", pady=(self.px(4), 0))

        row(0, "Theme", lambda parent: self._segmented(parent, "theme", [("light", "Light"), ("dark", "Dark"),
                                                                         ("system", "System")]),
            "System follows your computer's light or dark setting.")
        row(1, "Accent colour", self._accent_swatches, "Used for buttons, links and the selected page.")
        row(2, "Text size", lambda parent: self._segmented(parent, "text_size", [(k, v[0]) for k, v in TEXT_SIZES.items()]),
            "Makes text and the whole layout bigger, like zooming in.")
        row(3, "Layout", lambda parent: self._segmented(parent, "density", [(k, v[0]) for k, v in DENSITIES.items()]),
            "Compact fits more on small laptop screens.")
        self._build_settings_rest(tab)

    def _accent_swatches(self, parent: tk.Misc) -> ttk.Frame:
        p = self.p
        swatches = ttk.Frame(parent)
        size = self.px(26)
        for key, preset in ACCENTS.items():
            cell = ttk.Frame(swatches)
            cell.pack(side="left", padx=(0, self.px(14)))
            colour = preset["dark" if p.name == "dark" else "light"]["accent"]
            chosen = key == self.ui_settings["accent"]
            canvas = tk.Canvas(cell, width=size + 6, height=size + 6, bg=p.surface, highlightthickness=0, cursor="hand2")
            if chosen:
                canvas.create_oval(1, 1, size + 5, size + 5, outline=p.text, width=2)
            canvas.create_oval(4, 4, size + 2, size + 2, fill=colour, outline=colour)
            if chosen:
                k = size / 26
                canvas.create_line(3 + 8 * k, 3 + 14 * k, 3 + 12 * k, 3 + 18 * k, 3 + 19 * k, 3 + 9 * k,
                                   fill="#ffffff", width=max(2, round(2 * k)), capstyle="round", joinstyle="round")
            canvas.pack()
            name = ttk.Label(cell, text=preset["label"], style="Strong.TLabel" if chosen else "Sub.TLabel", cursor="hand2")
            name.pack()
            for widget in (canvas, name):
                widget.bind("<Button-1>", lambda _e, accent=key: self._set_ui_setting("accent", accent))
        self.accent_swatches = swatches
        return swatches

    def _build_settings_rest(self, tab: tk.Misc) -> None:
        alerts, _ = self._section(tab, "Desktop alerts")
        self.desktop_alerts_var = tk.BooleanVar(value=self.config.alerts.desktop_notifications)
        ttk.Checkbutton(alerts, text="Show a notification when TripWire sees something risky",
                        variable=self.desktop_alerts_var, command=self._save_alert_setting).pack(anchor="w")
        ttk.Label(alerts, text=("Wrong passwords, sign-ins right after a wrong password, and USB drives plugged in while "
                                "the screen is locked. The background agent shows them, so they appear even when this "
                                "window is closed."),
                  style="Hint.TLabel", wraplength=self.px(760), justify="left").pack(anchor="w", pady=(self.px(4), self.px(10)))
        alert_row = ttk.Frame(alerts)
        alert_row.pack(anchor="w", fill="x")
        ttk.Button(alert_row, text="Send a test notification", command=self._send_test_notification).pack(side="left")
        self.alert_status_var = tk.StringVar(value="")
        ttk.Label(alert_row, textvariable=self.alert_status_var, style="Sub.TLabel").pack(side="left", padx=self.px(10))

        self._build_phone_alerts_section(tab)

        if tray_supported():
            window_box, _ = self._section(tab, "Window")
            self.close_to_tray_var = tk.BooleanVar(value=self.ui_settings["close_to_tray"])
            ttk.Checkbutton(window_box, text="Keep TripWire in the notification area when I close the window",
                            variable=self.close_to_tray_var,
                            command=lambda: self._set_ui_setting("close_to_tray", bool(self.close_to_tray_var.get()))
                            ).pack(anchor="w")
            ttk.Label(window_box, text=("Click the shield icon next to the clock to open TripWire again. Right-click it "
                                        "to start or stop the agent, or to quit."),
                      style="Hint.TLabel", wraplength=self.px(760), justify="left").pack(anchor="w", pady=(self.px(4), 0))

        self._build_changes_section(tab)

        help_box, _ = self._section(tab, "Help", pady=(0, 0))
        help_row = ttk.Frame(help_box)
        help_row.pack(anchor="w", fill="x", pady=(0, self.px(10)))
        ttk.Button(help_row, text="Open the setup guide", style="Accent.TButton",
                   command=self._open_setup_guide).pack(side="left")
        ttk.Button(help_row, text="About TripWire OS", command=self._open_about).pack(side="left", padx=self.px(8))
        mod = SHORTCUT_PREFIX
        shortcuts = [
            (f"{mod}1 to {mod}{len(NAV_PAGES)}", "Go to a page in the sidebar"),
            ("F5", "Refresh the current page"),
            (f"{mod}S", "Save Rules & Camera"),
            (f"{mod}F", "Search Evidence"),
        ]
        grid = ttk.Frame(help_box)
        grid.pack(anchor="w")
        ttk.Label(grid, text="Keyboard shortcuts", style="Strong.TLabel").grid(row=0, column=0, columnspan=2, sticky="w",
                                                                           pady=(0, self.px(4)))
        for index, (keys, action) in enumerate(shortcuts, start=1):
            ttk.Label(grid, text=keys, font=M(9)).grid(row=index, column=0, sticky="w", padx=(0, self.px(18)))
            ttk.Label(grid, text=action, style="Sub.TLabel").grid(row=index, column=1, sticky="w")

    def _build_changes_section(self, tab: tk.Misc) -> None:
        box, _ = self._section(tab, "Changes TripWire made to this computer",
                               "Everything can be put back")
        self.changes_var = tk.StringVar(value="")
        self._auto_wrap(ttk.Label(box, textvariable=self.changes_var, wraplength=self.px(700), justify="left"), box, 40).pack(anchor="w")
        row = ttk.Frame(box)
        row.pack(fill="x", pady=(self.px(10), 0))
        ttk.Button(row, text="Undo changes...", command=lambda: self._open_undo(uninstall=False)).pack(side="left")
        ttk.Button(row, text="Remove TripWire from this computer...",
                   command=lambda: self._open_undo(uninstall=True)).pack(side="left", padx=self.px(8))
        hint = ("Undo puts back every Windows setting TripWire changed and keeps disk encryption on unless you choose "
                "otherwise. Remove does the same and stops TripWire from starting. Your files and evidence are kept.")
        if os.name == "nt":
            hint += (" Even if the app is deleted, double-click C:\\ProgramData\\TripWire\\TripWire-Restore.cmd "
                     "to undo everything.")
        self._auto_wrap(ttk.Label(box, text=hint, style="Hint.TLabel", wraplength=self.px(700), justify="left"), box, 40).pack(
            anchor="w", pady=(self.px(8), 0))
        self.refresh_changes_list()

    def refresh_changes_list(self) -> None:
        if not hasattr(self, "changes_var"):
            return
        from ..core.changes import load_journal

        if os.name != "nt":
            self.changes_var.set("On this system TripWire changes no system settings. It only adds start at sign-in "
                                 "(if you turned it on) and keeps its settings and evidence in your user folder.")
            return
        journal = load_journal()
        lines = []
        if journal.error:
            lines.append(journal.error)
        for entry in journal.entries:
            if entry.status == "not_applied":
                continue
            lines.append(f"\u2022 {entry.description}: {entry.status_label}")
        if not lines:
            lines.append("None yet. TripWire has not changed any Windows settings on this computer.")
        self.changes_var.set("\n".join(lines))

    def _open_undo(self, *, uninstall: bool) -> None:
        from .undo import UndoDialog

        UndoDialog(self, uninstall=uninstall)

    def stop_agent_for_uninstall(self) -> None:
        """Stop every agent before its files are removed (safe to call from a worker thread)."""
        try:
            if agent_is_running(self.state_dir) or (self.agent_process is not None and self.agent_process.poll() is None):
                request_agent_stop(self.state_dir)
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and agent_is_running(self.state_dir):
                    time.sleep(0.3)
        except OSError:
            pass
        if self.agent_process is not None and self.agent_process.poll() is None:
            try:
                self.agent_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    self.agent_process.terminate()
                except OSError:
                    pass
        try:
            self._close_agent_log_handle()  # Windows cannot delete a log file that is still open
        except Exception:
            pass

    def quit_after_uninstall(self) -> None:
        if self._tray is not None:
            self._tray.stop()
            self._tray = None
        self._close_agent_log_handle()
        self.root.destroy()

    # ---- Phone alerts ----------------------------------------------------
    PHONE_STEPS = {
        "ntfy": ("1. Install the free ntfy app on your phone (Play Store or App Store).\n"
                 "2. In the app press +, and type the topic name below (or scan the QR code with your phone camera).\n"
                 "3. Press 'Send test alert'. Keep the topic name secret: anyone who knows it can read your alerts."),
        "telegram": ("1. In Telegram, open @BotFather, send /newbot and follow the steps. Copy the token it gives you.\n"
                     "2. Open your new bot and press Start (or send it 'hi').\n"
                     "3. Paste the token below, press 'Find my chat ID', then 'Send test alert'."),
        "email": ("Alerts arrive as emails, with the camera photo attached. For Gmail use smtp.gmail.com, port 587, "
                  "your Gmail address as the user name and an app password (Google Account, Security, App passwords). "
                  "Your normal password will not work."),
    }

    def _build_phone_alerts_section(self, tab: tk.Misc) -> None:
        settings = self.config.phone_alerts
        box, _ = self._section(tab, "Phone alerts", "Get alerts on the phone you carry, wherever you are.")
        self.phone_enabled_var = tk.BooleanVar(value=settings.enabled)
        self.phone_service_var = tk.StringVar(value=settings.service)
        self.phone_vars = {name: tk.StringVar(value=str(getattr(settings, name) or "")) for name in (
            "ntfy_server", "ntfy_topic", "ntfy_token", "telegram_bot_token", "telegram_chat_id", "email_smtp_host",
            "email_smtp_port", "email_username", "email_password", "email_from", "email_to")}
        self.phone_photo_var = tk.BooleanVar(value=settings.include_photo)
        self.phone_status_var = tk.StringVar(value="")

        ttk.Checkbutton(box, text="Send an alert to my phone when TripWire sees something risky",
                        variable=self.phone_enabled_var).pack(anchor="w")
        self._auto_wrap(ttk.Label(box, text=("This laptop sends the alert itself over the internet, so it reaches you "
                                             "anywhere. No Fleet Server is needed. Each person who uses TripWire sets up "
                                             "their own phone here."), style="Hint.TLabel", justify="left"),
                        box, margin=40).pack(anchor="w", fill="x", pady=(self.px(4), self.px(8)))
        service_row = ttk.Frame(box)
        service_row.pack(anchor="w", pady=(0, self.px(8)))
        ttk.Label(service_row, text="Send with:", style="Strong.TLabel").pack(side="left", padx=(0, self.px(10)))
        for value, label in (("ntfy", "ntfy app (free, easiest)"), ("telegram", "Telegram"), ("email", "Email")):
            ttk.Radiobutton(service_row, text=label, value=value, variable=self.phone_service_var, style="Segment.Toolbutton",
                            command=self._show_phone_service).pack(side="left")
        self.phone_steps_var = tk.StringVar(value="")
        self._auto_wrap(ttk.Label(box, textvariable=self.phone_steps_var, style="Sub.TLabel", justify="left"),
                        box, margin=40).pack(anchor="w", fill="x", pady=(0, self.px(8)))
        self.phone_forms_holder = ttk.Frame(box)
        self.phone_forms_holder.pack(fill="x")
        self.phone_forms: dict[str, ttk.Frame] = {}

        def form(service: str) -> ttk.Frame:
            frame = ttk.Frame(self.phone_forms_holder)
            frame.columnconfigure(2, weight=1)  # spare width goes to the right, so buttons sit next to their box
            self.phone_forms[service] = frame
            return frame

        def field(frame: ttk.Frame, row: int, label: str, key: str, width: int = 40, secret: bool = False,
                  button: tuple[str, Callable[[], None]] | None = None) -> None:
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(3))
            cell = ttk.Frame(frame)
            cell.grid(row=row, column=1, sticky="w", pady=self.px(3))
            ttk.Entry(cell, textvariable=self.phone_vars[key], width=width, show="*" if secret else "").pack(side="left")
            if button:
                ttk.Button(cell, text=button[0], command=button[1]).pack(side="left", padx=(self.px(8), 0))

        ntfy = form("ntfy")
        field(ntfy, 0, "Topic name", "ntfy_topic", 34)
        ttk.Button(ntfy, text="New topic name", command=self._new_ntfy_topic).grid(row=1, column=1, sticky="w",
                                                                                     pady=(0, self.px(4)))
        field(ntfy, 2, "Server", "ntfy_server", 34)
        field(ntfy, 3, "Token (private server only)", "ntfy_token", 34, secret=True)
        qr_row = ttk.Frame(ntfy)
        qr_row.grid(row=4, column=0, columnspan=3, sticky="w", pady=(self.px(6), 0))
        self.phone_qr_canvas = tk.Canvas(qr_row, width=1, height=1, bg="#ffffff", highlightthickness=0)
        self.phone_qr_canvas.pack(side="left")
        self.phone_qr_caption = ttk.Label(qr_row, text="", style="Hint.TLabel", justify="left", wraplength=self.px(300))
        self.phone_qr_caption.pack(side="left", padx=(self.px(12), 0))
        self.phone_vars["ntfy_topic"].trace_add("write", lambda *_: self._draw_ntfy_qr())
        self.phone_vars["ntfy_server"].trace_add("write", lambda *_: self._draw_ntfy_qr())

        tg = form("telegram")
        field(tg, 0, "Bot token", "telegram_bot_token", 40, secret=True)
        field(tg, 1, "Chat ID", "telegram_chat_id", 20, button=("Find my chat ID", self._find_telegram_chat))

        mail = form("email")
        field(mail, 0, "Mail server", "email_smtp_host", 30)
        field(mail, 1, "Port", "email_smtp_port", 6)
        field(mail, 2, "User name", "email_username", 30)
        field(mail, 3, "Password", "email_password", 30, secret=True)
        field(mail, 4, "Send alerts to", "email_to", 30)
        field(mail, 5, "From address (optional)", "email_from", 30)

        ttk.Checkbutton(box, text="Attach the camera photo when there is one", variable=self.phone_photo_var).pack(
            anchor="w", pady=(self.px(8), 0))
        actions = ttk.Frame(box)
        actions.pack(anchor="w", fill="x", pady=(self.px(8), 0))
        ttk.Button(actions, text="Save phone alerts", style="Accent.TButton", command=self._save_phone_alerts).pack(side="left")
        ttk.Button(actions, text="Send test alert", command=self._send_phone_test).pack(side="left", padx=(self.px(8), 0))
        self._auto_wrap(ttk.Label(box, textvariable=self.phone_status_var, style="Sub.TLabel", justify="left"),
                        box, margin=40).pack(anchor="w", fill="x", pady=(self.px(6), 0))
        self._show_phone_service()

    def _show_phone_service(self) -> None:
        service = self.phone_service_var.get()
        for name, frame in self.phone_forms.items():
            if name == service:
                frame.pack(fill="x")
            else:
                frame.pack_forget()
        self.phone_steps_var.set(self.PHONE_STEPS.get(service, ""))
        if service == "ntfy":
            self._draw_ntfy_qr()

    def _new_ntfy_topic(self) -> None:
        from ..core.phone_alerts import new_ntfy_topic

        self.phone_vars["ntfy_topic"].set(new_ntfy_topic())

    def _draw_ntfy_qr(self) -> None:
        from ..core.qr import QRCode

        canvas = self.phone_qr_canvas
        canvas.delete("all")
        topic = self.phone_vars["ntfy_topic"].get().strip()
        server = self.phone_vars["ntfy_server"].get().strip().rstrip("/") or "https://ntfy.sh"
        self.phone_qr_caption.configure(text="")
        if not topic:
            canvas.configure(width=1, height=1)
            return
        try:
            code = QRCode(f"{server}/{topic}")
        except ValueError:
            canvas.configure(width=1, height=1)
            return
        self.phone_qr_caption.configure(text=("Scan this with your phone camera to open your topic, then press "
                                              "Subscribe. Or type the topic name into the ntfy app."))
        cell = max(2, self.px(3))
        border = cell * 3
        side = code.size * cell + 2 * border
        canvas.configure(width=side, height=side)
        for y, row in enumerate(code.modules):
            for x, dark in enumerate(row):
                if dark:
                    canvas.create_rectangle(border + x * cell, border + y * cell, border + (x + 1) * cell,
                                            border + (y + 1) * cell, fill="#000000", outline="")

    def _phone_settings_from_form(self):
        import dataclasses

        values = {key: var.get().strip() for key, var in self.phone_vars.items()}
        try:
            port = int(values.pop("email_smtp_port") or 587)
        except ValueError:
            raise ConfigError("The mail server port must be a number, for example 587.") from None
        settings = dataclasses.replace(self.config.phone_alerts, enabled=bool(self.phone_enabled_var.get()),
                                       service=self.phone_service_var.get(), include_photo=bool(self.phone_photo_var.get()),
                                       email_smtp_port=port, **{key: value or None for key, value in values.items()})
        if not settings.ntfy_server:
            settings = dataclasses.replace(settings, ntfy_server="https://ntfy.sh")
        return settings

    def _save_phone_alerts(self) -> bool:
        from ..core.phone_alerts import describe_problem

        previous = self.config.phone_alerts
        try:
            self.config.phone_alerts = self._phone_settings_from_form()
            self._save_config()
        except (ConfigError, ValueError, OSError) as exc:
            self.config.phone_alerts = previous
            self.phone_status_var.set(f"Not saved: {exc}")
            return False
        problem = describe_problem(self.config.phone_alerts)
        running = self.agent_process is not None or self._agent_lock_held
        if not self.config.phone_alerts.enabled:
            message = "Saved. Phone alerts are off."
        elif problem:
            message = f"Saved, but not finished: {problem}"
        else:
            message = "Saved. Restart the agent so it starts sending alerts." if running else "Saved."
        self.phone_status_var.set(message)
        return True

    def _send_phone_test(self) -> None:
        from ..core.phone_alerts import PhoneAlertSender

        try:
            settings = self._phone_settings_from_form()
        except ConfigError as exc:
            self.phone_status_var.set(str(exc))
            return
        self.phone_status_var.set("Sending...")

        def worker() -> None:
            try:
                ok, message = PhoneAlertSender(settings, self.state_dir).send_test()
            except Exception as exc:
                ok, message = False, str(exc)
            self._ui_call(lambda: self.phone_status_var.set(message if ok else f"Problem: {message}"))

        threading.Thread(target=worker, daemon=True).start()

    def _find_telegram_chat(self) -> None:
        from ..core.phone_alerts import telegram_chat_ids

        token = self.phone_vars["telegram_bot_token"].get()
        self.phone_status_var.set("Asking Telegram...")

        def worker() -> None:
            try:
                chats, message = telegram_chat_ids(token)
            except Exception as exc:
                chats, message = [], str(exc)

            def finish() -> None:
                if chats:
                    chat_id, name = chats[-1]
                    self.phone_vars["telegram_chat_id"].set(chat_id)
                    self.phone_status_var.set(f"Found your chat{f' with {name}' if name else ''}. Now press 'Send test alert'.")
                else:
                    self.phone_status_var.set(message)

            self._ui_call(finish)

        threading.Thread(target=worker, daemon=True).start()

    def _ui_call(self, fn: Callable[[], None]) -> None:
        try:
            self.root.after(0, fn)
        except (RuntimeError, tk.TclError):
            pass

    def _save_alert_setting(self) -> None:
        self.config.alerts.desktop_notifications = bool(self.desktop_alerts_var.get())
        self._save_config()
        running = self.agent_process is not None or self._agent_lock_held
        self.alert_status_var.set("Saved. Restart the agent to apply." if running else "Saved.")

    @staticmethod
    def _is_windows_exe() -> bool:
        return os.name == "nt" and is_frozen_executable()

    def _build_windows_app_section(self, tab: tk.Misc) -> None:
        box, _ = self._section(tab, "This app on Windows",
                               "A Start menu shortcut lets you find TripWire OS by name in Windows Search.")
        self.app_path_var = tk.StringVar(value=f"Running from: {Path(sys.executable).resolve()}")
        ttk.Label(box, textvariable=self.app_path_var, style="Sub.TLabel", wraplength=self.px(820),
                  justify="left").pack(anchor="w", pady=(0, self.px(8)))
        row = ttk.Frame(box)
        row.pack(fill="x")
        self.shortcut_button = ttk.Button(row, command=self._add_start_menu_shortcut)
        self.shortcut_button.pack(side="left")
        ttk.Button(row, text="Show in folder", command=self._show_app_in_folder).pack(side="left", padx=self.px(8))
        self.shortcut_status_var = tk.StringVar(value="")
        ttk.Label(row, textvariable=self.shortcut_status_var, style="Sub.TLabel").pack(side="left", padx=self.px(8))
        self._refresh_shortcut_status()

    def _refresh_shortcut_status(self) -> None:
        from ..core.shortcut import start_menu_shortcut_path

        shortcut = start_menu_shortcut_path()
        exists = bool(shortcut and shortcut.exists())
        self.shortcut_button.configure(text="Update Start menu shortcut" if exists else "Add to Start menu")
        self.shortcut_status_var.set("In the Start menu" if exists else "Not in the Start menu yet")

    def _add_start_menu_shortcut(self) -> None:
        from ..core.shortcut import create_start_menu_shortcut

        self.shortcut_button.configure(state="disabled")

        def worker() -> None:
            ok, message = create_start_menu_shortcut(Path(sys.executable).resolve())
            self.root.after(0, lambda: self._on_shortcut_done(ok, message))

        threading.Thread(target=worker, daemon=True).start()

    def _on_shortcut_done(self, ok: bool, message: str) -> None:
        if not self.root.winfo_exists():
            return
        self.shortcut_button.configure(state="normal")
        self._refresh_shortcut_status()
        if ok:
            messagebox.showinfo("Start menu", message, parent=self.root)
        else:
            messagebox.showerror("Start menu", message, parent=self.root)

    def _show_app_in_folder(self) -> None:
        try:
            subprocess.Popen(["explorer.exe", f"/select,{Path(sys.executable).resolve()}"])
        except OSError as exc:
            messagebox.showerror("Show in folder", str(exc), parent=self.root)

    def _set_update_details(self, text: str) -> None:
        self._set_text(self.update_details, text)

    def _silent_update_check(self) -> None:
        if self._update_busy:
            return

        def worker() -> None:
            try:
                result = check_for_updates(__version__, timeout=8.0)
                self.root.after(0, lambda: self._on_update_check_done(result, None, silent=True))
            except UpdateError:
                self.root.after(0, lambda: self.latest_version_var.set("Check manually"))

        threading.Thread(target=worker, daemon=True).start()

    def _check_updates(self) -> None:
        if self._update_busy:
            return
        self._update_busy = True
        self.check_update_button.configure(state="disabled")
        self.install_update_button.configure(state="disabled")
        self.update_status_var.set("Checking GitHub Releases...")

        def worker() -> None:
            try:
                result = check_for_updates(__version__)
                self.root.after(0, lambda: self._on_update_check_done(result, None, silent=False))
            except UpdateError as exc:
                self.root.after(0, lambda err=exc: self._on_update_check_done(None, str(err), silent=False))

        threading.Thread(target=worker, daemon=True).start()

    def _on_update_check_done(self, result: UpdateCheckResult | None, error: str | None, *, silent: bool = False) -> None:
        self._update_busy = False
        self.check_update_button.configure(state="normal")
        if error or result is None:
            if not silent:
                self._latest_update = None
                self.latest_version_var.set("Check failed")
                self._set_card_tone(self.latest_version_lbl, "warn")
                self.update_status_var.set(error or "Could not check for updates.")
                self._set_update_details(f"Error: {error}\n\nReleases Hub: {PAGES_URL}\nGitHub Releases: {RELEASES_PAGE_URL}")
            return

        self._latest_update = result
        self.latest_version_var.set(result.tag_name)
        asset = select_asset_for_platform(result)
        lines = [
            f"Release:    {result.release_name} ({result.tag_name})",
            f"Published:  {result.published_at or 'unknown'}",
            f"GitHub URL: {result.html_url}",
            f"Web Hub:    {PAGES_URL}",
            f"Checksums:  {result.checksums_url or 'SHA256SUMS.txt not attached'}",
            "",
        ]
        if asset:
            lines.append(f"Matched asset: {asset.name} ({format_bytes_human(asset.size)})")
            lines.append(f"Asset SHA-256: {asset.sha256 or 'not listed in SHA256SUMS.txt'}")
            lines.append("")
        if result.body.strip():
            lines.append("Release notes:")
            lines.append(result.body.strip())
        self._set_update_details("\n".join(lines))

        if result.update_available:
            self._set_card_tone(self.latest_version_lbl, "ok")
            self.update_banner_button.configure(text=f"Update to {result.tag_name}")
            self.update_banner_button.pack(side="left", padx=(0, 8))
            if asset and asset.sha256:
                self.update_status_var.set(f"New release available: {result.tag_name}. SHA-256 checksum found; ready to download and install.")
                self.install_update_button.configure(state="normal")
            else:
                self.update_status_var.set(f"New release available: {result.tag_name}. Download manually from the Releases Hub.")
        else:
            self._set_card_tone(self.latest_version_lbl, "neutral")
            self.update_banner_button.pack_forget()
            self.update_status_var.set(f"You are up to date (v{__version__}).")

    def _finish_update_and_exit(self) -> None:
        # Stop tray icon and every agent (including one started by the sign-in task)
        # so the executable can be swapped cleanly and no old-version process keeps running.
        if self._tray is not None:
            self._tray.stop()
            self._tray = None
        if self._agent_running():
            try:
                request_agent_stop(self.state_dir)
            except OSError:
                pass
        if self.agent_process is not None and self.agent_process.poll() is None:
            try:
                self.agent_process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.agent_process.terminate()
        self._close_agent_log_handle()
        if self._pending_exe_update is not None:
            verified_file, relaunch = self._pending_exe_update
            self._pending_exe_update = None
            try:
                apply_update(verified_file, relaunch_args=relaunch, restart_agent_task=True)
            except UpdateError as exc:
                messagebox.showerror("Update failed", str(exc), parent=self.root)
                return
        self.root.destroy()

    def _install_update(self) -> None:
        if self._update_busy or self._latest_update is None:
            return
        result = self._latest_update
        asset = select_asset_for_platform(result)
        if asset is None or not asset.sha256:
            messagebox.showwarning("Cannot install automatically", "No SHA-256 verified release asset matched this platform. Open the Releases Hub to download manually.", parent=self.root)
            return

        self._update_busy = True
        self.check_update_button.configure(state="disabled")
        self.install_update_button.configure(state="disabled")
        dialog = UpdateProgressDialog(self.root, result, asset, on_restart=self._finish_update_and_exit, palette=self.p, scale=self.scale)

        def on_progress(downloaded: int, total: int) -> None:
            self.root.after(0, lambda d=downloaded, t=total: dialog.update_progress(d, t))

        def on_stage(stage: str) -> None:
            self.root.after(0, lambda s=stage: dialog.set_stage(s))

        def worker() -> None:
            try:
                download_dir = self.state_dir / "updates" / result.tag_name
                verified_file = download_and_verify_asset(
                    asset,
                    download_dir,
                    progress_callback=on_progress,
                    stage_callback=on_stage,
                )
                relaunch = ["gui", "--config", str(self.config_path)] if self.config_path else ["gui"]
                if is_frozen_executable() and os.name == "nt" and verified_file.suffix.casefold() == ".exe":
                    self._pending_exe_update = (verified_file, relaunch)
                    should_exit = True
                    message = (
                        f"Verified {verified_file.name}. TripWire OS will close, swap the executable, and relaunch."
                    )
                else:
                    should_exit, message = apply_update(verified_file, relaunch_args=relaunch, restart_agent_task=True)
                self.root.after(0, lambda: self._on_update_install_done(dialog, should_exit, message, None))
            except UpdateError as exc:
                self.root.after(0, lambda err=exc: self._on_update_install_done(dialog, False, "", str(err)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_update_install_done(
        self,
        dialog: UpdateProgressDialog,
        should_exit: bool,
        message: str,
        error: str | None,
    ) -> None:
        self._update_busy = False
        self.check_update_button.configure(state="normal")
        if error:
            self.update_status_var.set(f"Update failed: {error}")
            dialog.show_error(error)
            return
        self.update_status_var.set(message)
        dialog.show_ready_to_restart(should_exit, message)

    def _refresh_all(self) -> None:
        self._request_refresh()
        self._refresh_protection()
        self._update_overview()

    def _periodic_refresh(self) -> None:
        if not self.root.winfo_exists():
            return
        self._request_refresh()
        self.root.after(5000, self._periodic_refresh)

    def _request_refresh(self) -> None:
        """Gather vault, evidence and agent state on a worker thread, then apply it."""
        if self._refresh_busy:
            self._refresh_again = True
            return
        self._refresh_busy = True
        storage = self.storage
        state_dir = self.state_dir

        def worker() -> None:
            snapshot: dict[str, Any] = {}
            try:
                snapshot["status"] = storage.status()
                snapshot["records"] = storage.recent_records(limit=500)
            except Exception as exc:
                snapshot["records_error"] = str(exc)
            try:
                snapshot["lock_held"] = agent_is_running(state_dir)
            except OSError:
                snapshot["lock_held"] = False
            snapshot["heartbeat"] = read_agent_status(state_dir)
            try:
                self.root.after(0, lambda: self._apply_refresh(snapshot))
            except (RuntimeError, tk.TclError):
                pass  # window closed while the worker was running

        threading.Thread(target=worker, name="tripwire-ui-refresh", daemon=True).start()

    def _apply_refresh(self, snapshot: dict[str, Any]) -> None:
        self._refresh_busy = False
        if not self.root.winfo_exists():
            return
        if "status" in snapshot:
            self._last_status = snapshot["status"]
        if "records" in snapshot:
            self._last_records = snapshot["records"]
            self._records_loaded = True
        self._agent_lock_held = bool(snapshot.get("lock_held"))
        self._agent_heartbeat = snapshot.get("heartbeat")
        self._refresh_storage()
        self._refresh_agent_status()
        if "records_error" in snapshot:
            self.event_count_var.set("Could not read evidence records")
            self._show_events_empty(f"Could not read evidence records:\n{snapshot['records_error']}")
        else:
            self._render_events()
        self._update_overview()
        if self._refresh_again:
            self._refresh_again = False
            self._request_refresh()

    def _save_config(self) -> None:
        self.config.validate()
        self.config_path = save_config(self.config, self.config_path)
        self.storage = VaultStorage(self.config.storage, self.state_dir)

    def _save_rules_settings(self) -> None:
        errors = self._rules_errors()
        if errors:
            self._on_rules_changed()
            messagebox.showerror("Fix these settings first", "\n".join(sorted(set(errors.values()))), parent=self.root)
            return
        try:
            selected_triggers = [code for code, var in self.trigger_vars.items() if var.get()]
            if not selected_triggers:
                selected_triggers = ["LOGIN_FAILED"]
                self.trigger_vars["LOGIN_FAILED"].set(True)

            self.config.camera.enabled = bool(self.camera_enabled_var.get())
            self.config.camera.capture_on = selected_triggers
            self.config.camera.device_index = int(self.camera_index_var.get().strip())
            self.config.camera.allow_capture_without_external_storage = bool(self.local_fallback_var.get())

            self.config.agent.off_hours_start = self.off_start_var.get().strip()
            self.config.agent.off_hours_end = self.off_end_var.get().strip()
            self.config.agent.capture_cooldown_seconds = int(self.capture_cooldown_var.get().strip())
            self.config.agent.poll_interval_seconds = int(self.poll_interval_var.get().strip())
            self.config.agent.event_log_cooldown_seconds = int(self.burst_window_var.get().strip())

            self.config.monitors.windows_security = bool(self.mon_win_sec_var.get())
            self.config.monitors.windows_usb_storage = bool(self.mon_win_usb_var.get())
            self.config.monitors.linux_auth_log = bool(self.mon_lin_auth_var.get())
            self.config.monitors.linux_usb_storage = bool(self.mon_lin_usb_var.get())
            self.config.monitors.linux_external_mounts = bool(self.mon_lin_mnt_var.get())

            self._save_config()
            self._rules_snapshot = self._rules_values()
            self._rules_saved_message = ("Saved. Restart the agent to apply the new settings."
                                         if self._agent_running() else "Saved.")
            self._on_rules_changed()
            self._set_top_status("Rules & camera settings saved", "ok")
            self._update_overview()
        except Exception as exc:
            messagebox.showerror("Invalid settings", str(exc), parent=self.root)

    def _update_overview(self) -> None:
        self._draw_activity_chart()
        running = self._agent_running()
        warnings = self._agent_warnings() if running else {}
        if running and warnings:
            self.agent_card_var.set("Running with warnings")
            self._set_card_tone(self.agent_card_lbl, "warn")
        else:
            self.agent_card_var.set("Running" if running else "Stopped")
            self._set_card_tone(self.agent_card_lbl, "ok" if running else "warn")

        status = self._last_status
        self.vault_card_var.set("Connected & Ready" if status.available else "Not Connected")
        self._set_card_tone(self.vault_card_lbl, "ok" if status.available else "warn")

        self.camera_card_var.set("Enabled" if self.config.camera.enabled else "Off (safe default)")
        self._set_card_tone(self.camera_card_lbl, "ok" if self.config.camera.enabled else "neutral")

        prot_done = False
        if self.profile:
            cards = protection_card_states(self.profile)
            enc_text, enc_tone = cards["encryption"]
            self.protection_card_var.set(enc_text)
            self._set_card_tone(self.protection_card_lbl, enc_tone)
            prot_done = enc_tone == "ok"

        done = {"vault": status.available, "camera": self.config.camera.enabled, "agent": running, "protection": prot_done}
        for key, value in done.items():
            self._set_badge(key, value)
        complete = all(done.values())
        self.checklist_summary_var.set("All done" if complete else f"{sum(done.values())} of {len(done)} done")
        self.checklist_summary_lbl.configure(fg=self.p.ok if complete else self.p.warn)
        body = self._checklist_body
        header = body.header  # type: ignore[attr-defined]
        if complete and body.winfo_manager():
            body.pack_forget()
            header.pack_configure(pady=(self.px(12), self.px(12)))
        elif not complete and not body.winfo_manager():
            header.pack_configure(pady=(self.px(12), 0))
            body.pack(fill="both", expand=True)

        if status.available:
            free = f" ({status.free_mb:.0f} MB free)" if status.free_mb is not None else ""
            self._set_top_status(f"USB vault ready{free}", "ok")
        else:
            self._set_top_status("USB vault not connected", "warn")

        if running and warnings:
            self._set_dot("agent", "Agent running with warnings", "warn")
        else:
            self._set_dot("agent", "Agent running" if running else "Agent stopped", "ok" if running else "warn")
        self._set_dot("vault", "USB vault ready" if status.available else "Saving to local queue", "ok" if status.available else "warn")

        system = {"Darwin": "macOS"}.get(platform.system(), platform.system())
        triggers_text = ", ".join(friendly_event_name(t) for t in self.config.camera.capture_on) or "None"
        camera_text = f"photos on {triggers_text}" if self.config.camera.enabled else "photos off"
        self.coverage_var.set(
            f"{system}  |  {camera_text}  |  {self.config.agent.capture_cooldown_seconds}s between photos  |  "
            f"off-hours {self.config.agent.off_hours_start} to {self.config.agent.off_hours_end}"
        )
        self._render_recent_activity()

    def _render_recent_activity(self) -> None:
        if not hasattr(self, "recent_tree"):
            return
        tree = self.recent_tree
        tree.delete(*tree.get_children())
        rows = recent_activity_rows(self._last_records)
        for row_id, values, tone in rows:
            if not tree.exists(row_id):
                tree.insert("", "end", iid=row_id, values=values, tags=(tone,) if tone else ())
        empty = not rows and self._records_loaded
        if empty and not self.recent_empty.winfo_manager():
            tree.pack_forget()
            self.recent_empty.pack(fill="both", expand=True, pady=self.px(10))
        elif not empty and self.recent_empty.winfo_manager():
            self.recent_empty.pack_forget()
            tree.pack(fill="both", expand=True)

    def _agent_running(self) -> bool:
        """True if this window's agent or any other agent for this user is running."""
        own = self.agent_process is not None and self.agent_process.poll() is None
        return own or self._agent_lock_held

    def _agent_warnings(self) -> dict[str, str]:
        heartbeat = self._agent_heartbeat or {}
        errors = heartbeat.get("monitor_errors") if heartbeat.get("running") else None
        return {str(k): str(v) for k, v in errors.items()} if isinstance(errors, dict) else {}

    def _refresh_agent_status(self) -> None:
        exited_code = None
        if self.agent_process is not None and self.agent_process.poll() is not None:
            exited_code = self.agent_process.returncode
            self.agent_process = None
            self._close_agent_log_handle()
        own = self.agent_process is not None
        running = self._agent_running()
        # One primary button: Start while stopped, Stop while running.
        show, hide = (self.stop_button, self.start_button) if running else (self.start_button, self.stop_button)
        if hide.winfo_manager():
            hide.pack_forget()
        if not show.winfo_manager():
            show.pack(side="left", padx=(0, self.px(8)), before=self._agent_button_anchor)
        if self._stop_deadline is None:
            self.stop_button.configure(state="normal", text="Stop agent")
        if own:
            message = f"Agent is running quietly in the background (PID {self.agent_process.pid})."
        elif running:
            pid = (self._agent_heartbeat or {}).get("pid")
            message = ("An agent started outside this window (for example by auto-start at sign-in) is running"
                       + (f" (PID {pid})." if pid else ".") + " 'Stop agent' asks it to stop cleanly.")
        elif exited_code == 3:
            message = "Another TripWire agent was already running, so the new one exited. Refreshing status..."
        elif exited_code is not None:
            message = f"Agent exited (code {exited_code}). Click 'Open agent log' to see permission or monitor details."
        else:
            message = "The agent is stopped. Click 'Start agent' to begin monitoring" + (
                ", or set it to start automatically when you sign in." if os.name == "nt" else ".")
        warnings = self._agent_warnings() if running else {}
        if warnings:
            message += "\n\nWarning: " + "\n".join(f"{name}: {text}" for name, text in warnings.items())
        self.agent_status_var.set(message)
        self._refresh_agent_log()

    def _refresh_agent_log(self) -> None:
        if not hasattr(self, "agent_log_var"):
            return
        snippets: list[str] = []
        for log_path in (self.state_dir / "agent.log", self.state_dir / "agent-console.log"):
            try:
                lines = VaultStorage._tail_lines(log_path, 4)
                if lines:
                    snippets.append(f"{log_path.name}:\n" + "\n".join(lines).strip())
            except OSError:
                continue
        self.agent_log_var.set("\n\n".join(snippets) if snippets else "Recent agent status messages will appear here once started.")

    def _open_agent_log(self) -> None:
        log_path = self.state_dir / "agent.log"
        if not log_path.exists():
            log_path = self.state_dir / "agent-console.log"
        if not log_path.exists():
            messagebox.showinfo("No agent log yet", "Start the agent first; logs are stored in your local TripWire state folder.", parent=self.root)
            return
        self._open_path(log_path)

    def _close_agent_log_handle(self) -> None:
        handle, self.agent_log_handle = self.agent_log_handle, None
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass

    def _start_agent(self) -> None:
        if self._agent_running():
            messagebox.showinfo("Agent already running", "A TripWire agent is already running for this account.", parent=self.root)
            return
        try:
            self._save_config()
            self.state_dir.mkdir(parents=True, exist_ok=True)
            clear_stop_request(self.state_dir)
            self._close_agent_log_handle()
            log_path = self.state_dir / "agent-console.log"
            self.agent_log_handle = log_path.open("a", encoding="utf-8")
            env = clean_pyinstaller_env()
            if is_frozen_executable():
                command = [sys.executable, "agent", "--config", str(self.config_path)] if self.config_path else [sys.executable, "agent"]
            else:
                source_root = Path(__file__).resolve().parents[2]
                previous = env.get("PYTHONPATH", "")
                env["PYTHONPATH"] = str(source_root) + (os.pathsep + previous if previous else "")
                command = [sys.executable, "-m", "tripwire", "agent", "--config", str(self.config_path)] if self.config_path else [sys.executable, "-m", "tripwire", "agent"]
            flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            self.agent_process = subprocess.Popen(
                command,
                stdout=self.agent_log_handle,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                env=env,
                creationflags=flags,
            )
            self._refresh_agent_status()
            self._update_overview()
            self.root.after(1500, self._request_refresh)
        except (OSError, ValueError) as exc:
            self._close_agent_log_handle()
            messagebox.showerror("Could not start agent", str(exc), parent=self.root)

    def _stop_agent(self) -> None:
        """Ask any running agent to stop cleanly through the shared stop file.

        A clean stop lets the agent flush its pending failed-login summary and
        close its monitors. An agent started by this window is terminated only
        if it has not exited after a grace period.
        """
        if not self._agent_running():
            return
        try:
            request_agent_stop(self.state_dir)
        except OSError as exc:
            messagebox.showerror("Could not stop agent", str(exc), parent=self.root)
            return
        self.stop_button.configure(state="disabled", text="Stopping...")
        self.agent_status_var.set("Stopping agent...")
        self._stop_deadline = time.monotonic() + 8.0
        self.root.after(500, self._check_agent_stopped)

    def _check_agent_stopped(self) -> None:
        own_alive = self.agent_process is not None and self.agent_process.poll() is None
        try:
            lock_held = agent_is_running(self.state_dir)
        except OSError:
            lock_held = False
        self._agent_lock_held = lock_held
        if not own_alive and not lock_held:
            self._stop_deadline = None
            clear_stop_request(self.state_dir)
            self._refresh_agent_status()
            self._update_overview()
            return
        if self._stop_deadline is not None and time.monotonic() >= self._stop_deadline:
            self._stop_deadline = None
            if own_alive:
                try:
                    self.agent_process.terminate()
                except OSError:
                    pass
            else:
                messagebox.showwarning(
                    "Agent still running",
                    "The agent did not stop within a few seconds. It may be busy; check again shortly or stop the TripWireAgent scheduled task.",
                    parent=self.root,
                )
            self.root.after(700, self._request_refresh)
            return
        self.root.after(500, self._check_agent_stopped)

    def _resource_script(self, name: str) -> Path:
        if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
            bundled = Path(getattr(sys, "_MEIPASS")) / "tripwire" / "scripts" / name
            if bundled.is_file():
                return bundled
        try:
            return Path(str(resources.files("tripwire").joinpath("scripts", name)))
        except Exception as exc:
            raise FileNotFoundError(f"Could not locate packaged helper {name}: {exc}") from exc

    def _launch_task_script(self, name: str, script_parameters: list[str] | None = None) -> None:
        if os.name != "nt":
            messagebox.showinfo("Windows only", "Scheduled Task helpers are Windows-only.", parent=self.root)
            return
        try:
            script = self._resource_script(name)
            powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"
            args = subprocess.list2cmdline(["-NoLogo", "-NoProfile", "-NoExit", "-ExecutionPolicy", "Bypass", "-File", str(script), *(script_parameters or [])])
            import ctypes

            result = ctypes.windll.shell32.ShellExecuteW(None, "open", powershell, args, None, 1)
            if result <= 32:
                raise OSError(f"Windows ShellExecute failed with code {result}.")
        except (OSError, FileNotFoundError) as exc:
            messagebox.showerror("Could not launch helper", str(exc), parent=self.root)

    def _install_task(self) -> None:
        self._save_config()
        target_flag = "-ExecutablePath" if is_frozen_executable() else "-PythonPath"
        if self.config_path:
            self._launch_task_script("install-agent-task.ps1", [target_flag, sys.executable, "-ConfigPath", str(self.config_path)])
        else:
            self._launch_task_script("install-agent-task.ps1", [target_flag, sys.executable])

    def _remove_task(self) -> None:
        self._launch_task_script("uninstall-agent-task.ps1")

    def _verify_task(self) -> None:
        if os.name != "nt":
            return
        try:
            result = subprocess.run(
                ["schtasks.exe", "/Query", "/TN", "TripWireAgent", "/FO", "LIST"],
                capture_output=True, text=True, timeout=10, check=False,
                **hidden_subprocess_kwargs(),
            )
            text = result.stdout.strip() or result.stderr.strip() or "No TripWireAgent scheduled task found."
            messagebox.showinfo("Auto-start task status", text, parent=self.root)
        except (OSError, subprocess.TimeoutExpired) as exc:
            messagebox.showerror("Task query failed", str(exc), parent=self.root)

    def _refresh_events(self) -> None:
        """Reload evidence records in the background (Refresh button and after writes)."""
        self._request_refresh()

    def _show_events_empty(self, text: str | None) -> None:
        if text:
            self.events_empty.configure(text=text)
            self.events_empty.place(relx=0.5, rely=0.45, anchor="center")
        else:
            self.events_empty.place_forget()

    def _render_events(self) -> None:
        if not hasattr(self, "events_tree"):
            return
        records = self._last_records
        event_filter = self._filter_map.get(self.event_filter_var.get(), "ALL")
        query = self.search_var.get().strip()
        date_text = self.date_filter_var.get().strip()
        date_problem = ""
        day = None
        if date_text:
            try:
                day = parse_day(date_text)
            except ValueError:
                date_problem = "  (type the day as YYYY-MM-DD)"
        previous_selection = self.events_tree.selection()
        wanted = self._select_after_refresh or (previous_selection[0] if previous_selection else None)
        self.events_tree.delete(*self.events_tree.get_children())
        self._events_by_id = {}
        shown = 0
        for record in records:
            event_type = str(record.get("event_type", "UNKNOWN"))
            timestamp = str(record.get("timestamp", ""))
            if event_filter == "RISKY":
                if not is_risky(record):
                    continue
            elif event_filter != "ALL" and event_type != event_filter:
                continue
            if day and not in_date_range(record, day, day):
                continue
            if query and not record_matches(record, query, friendly_event_name):
                continue
            event_id = str(record.get("event_id") or f"row-{shown}")
            if event_id in self._events_by_id:
                continue
            self._events_by_id[event_id] = record
            tone = event_row_tone(record)
            image = self._thumb_cache.get(str(record.get("file_path") or ""), "")
            self.events_tree.insert("", "end", iid=event_id, tags=(tone,) if tone else (), image=image, values=(
                format_local_time(timestamp),
                friendly_event_name(event_type),
                record.get("username") or "-",
                camera_cell(record),
                friendly_risk_flags(record.get("risk_flags")) if record.get("risk_flags") else "-",
            ))
            shown += 1
        if wanted and wanted in self._events_by_id:
            self.events_tree.selection_set(wanted)
            if wanted == self._select_after_refresh:
                self.events_tree.see(wanted)
                self._on_select_event()
            self._select_after_refresh = None
        elif previous_selection and not self.events_tree.selection():
            self._show_detail_placeholder()
        filtered = event_filter != "ALL" or bool(day) or bool(query)
        if shown:
            self._show_events_empty(None)
            self.event_count_var.set(f"{shown} event{'s' if shown != 1 else ''}" + (" match" if filtered else "")
                                     + date_problem)
            self._queue_thumbnails()
        elif not self._records_loaded:
            self._show_events_empty(None)
            self.event_count_var.set("Loading events...")
        elif filtered:
            self._show_events_empty("No events match this search.\nClick Clear to show everything.")
            self.event_count_var.set("0 events" + date_problem)
        else:
            self._show_events_empty(
                "No events recorded yet.\n\nEvents appear here when the agent sees a login, an unlock or a drive change. "
                "Click Send Test Alert to check that logging works."
            )
            self.event_count_var.set("0 events")

    def _clear_filters(self) -> None:
        self.event_filter_var.set("All Events")
        self.search_var.set("")
        self.date_filter_var.set("")
        self._render_events()

    def _schedule_render_events(self) -> None:
        """Re-filter shortly after typing stops, so the list stays responsive."""
        if getattr(self, "_search_job", None):
            self.root.after_cancel(self._search_job)
        self._search_job = self.root.after(180, self._run_scheduled_render)

    def _run_scheduled_render(self) -> None:
        self._search_job = None
        self._render_events()

    def _placeholder_entry(self, parent: tk.Misc, variable: tk.StringVar, placeholder: str, *, width: int) -> ttk.Entry:
        """An entry showing grey hint text while it is empty. The entry's master is its holder frame."""
        holder = ttk.Frame(parent, style="Page.TFrame")
        entry = ttk.Entry(holder, textvariable=variable, width=width)
        entry.pack(fill="x", expand=True)
        hint = tk.Label(holder, text=placeholder, bg=self.p.input_bg, fg=self.p.text_subtle, font=F(9), cursor="xterm")
        hint.bind("<Button-1>", lambda _event: entry.focus_set())

        def update(*_args) -> None:
            if variable.get():
                hint.place_forget()
            else:
                hint.place(x=self.px(7), rely=0.5, anchor="w")

        variable.trace_add("write", update)
        update()
        return entry

    def _focus_search(self) -> None:
        self._show_page("evidence")
        if hasattr(self, "search_entry"):
            self.search_entry.focus_set()
            self.search_entry.select_range(0, "end")

    # Thumbnails: resolved and shrunk on a worker thread, turned into Tk images here.
    def _queue_thumbnails(self) -> None:
        if not getattr(self, "_thumbs_enabled", False) or self._thumb_busy:
            return
        wanted = []
        for record in self._events_by_id.values():
            key = str(record.get("file_path") or "")
            if key and key not in self._thumb_cache and key not in self._thumb_failed and key not in wanted:
                wanted.append(key)
        if not wanted:
            return
        self._thumb_busy = True
        storage, size = self.storage, (self.px(THUMB_SIZE[0]), self.px(THUMB_SIZE[1]))
        batch = wanted[:100]

        def worker() -> None:
            results: list[tuple[str, Any]] = []
            for key in batch:
                image = None
                try:
                    from PIL import Image  # type: ignore[import-not-found]

                    path = storage.resolve_capture(key)
                    if path:
                        with Image.open(path) as source:
                            source.thumbnail(size)
                            image = source.convert("RGB")
                except Exception:
                    image = None
                results.append((key, image))
            try:
                self.root.after(0, lambda: self._apply_thumbnails(results))
            except (RuntimeError, tk.TclError):
                pass

        threading.Thread(target=worker, name="tripwire-thumbnails", daemon=True).start()

    def _apply_thumbnails(self, results: list[tuple[str, Any]]) -> None:
        self._thumb_busy = False
        try:
            if not self.root.winfo_exists() or not self.events_tree.winfo_exists():
                return
        except tk.TclError:
            return
        from PIL import ImageTk  # type: ignore[import-not-found]

        for key, image in results:
            if image is None:
                self._thumb_failed.add(key)
            else:
                self._thumb_cache[key] = ImageTk.PhotoImage(image)
        for iid, record in self._events_by_id.items():
            photo = self._thumb_cache.get(str(record.get("file_path") or ""))
            if photo is not None and self.events_tree.exists(iid):
                self.events_tree.item(iid, image=photo)
        self._queue_thumbnails()

    def _on_event_double_click(self, event) -> str | None:
        if self.events_tree.identify_region(event.x, event.y) == "heading":
            return None
        record = self._selected_record()
        if record and record.get("file_path"):
            self._open_selected_capture()
        return "break"

    def _send_test_alert(self) -> None:
        event = TripWireEvent(
            event_type="TEST_ALERT",
            source="TripWire desktop test button",
            details={"synthetic": True, "note": "Manual test alert to verify logging and viewer."},
        )
        event.camera_status = "not_requested"
        saved, message = self.storage.record_event(event)
        self._select_after_refresh = event.event_id
        self._refresh_events()
        messagebox.showinfo(
            "Test alert recorded",
            f"Test alert {'saved to USB vault' if saved else 'queued locally'}.\n{message}",
            parent=self.root,
        )

    def _on_select_event(self, _event=None) -> None:
        selection = self.events_tree.selection()
        if not selection:
            return
        record = self._events_by_id.get(selection[0])
        if not record:
            return
        if self.show_raw_json_var.get():
            text = json.dumps(record, indent=2, ensure_ascii=False, default=str)
            self.event_detail.configure(font=M(9))
        else:
            text = format_event_summary(record)
            self.event_detail.configure(font=M(9))
        self._set_text(self.event_detail, text)
        self._show_preview(record)

    def _show_preview(self, record: dict[str, Any]) -> None:
        path = self.storage.resolve_capture(record.get("file_path"))
        if not path:
            self.preview_label.configure(text="No photo saved\nfor this event.", image="", fg=self.p.text_subtle)
            self._preview_image = None
            return
        try:
            from PIL import Image, ImageTk  # type: ignore[import-not-found]

            image = Image.open(path)
            image.thumbnail((self.px(240), self.px(150)))
            self._preview_image = ImageTk.PhotoImage(image)
            self.preview_label.configure(image=self._preview_image, text="")
        except ImportError:
            self.preview_label.configure(text=f"Photo saved:\n{path.name}\nClick View photo to open it.", image="")
            self._preview_image = None
        except Exception as exc:
            self.preview_label.configure(text=f"Could not preview photo:\n{exc}", image="")
            self._preview_image = None

    def _selected_record(self) -> dict[str, Any] | None:
        selection = self.events_tree.selection()
        return self._events_by_id.get(selection[0]) if selection else None

    def _open_selected_capture(self) -> None:
        record = self._selected_record()
        path = self.storage.resolve_capture(record.get("file_path") if record else None)
        if not path:
            messagebox.showinfo("No photo", "The selected event does not have a photo file available right now.", parent=self.root)
            return
        if not pillow_available():
            self._open_path(path)
            return
        items: list[dict[str, Any]] = []
        index = 0
        for iid in self.events_tree.get_children():
            row = self._events_by_id.get(iid)
            if row and row.get("file_path"):
                if row is record:
                    index = len(items)
                items.append(row)
        if record not in items:
            items, index = [record], 0
        if self._viewer is not None and self._viewer.winfo_exists():
            self._viewer.destroy()
        self._viewer = PhotoViewer(self, items, index, self._describe_photo,
                                   lambda row: self.storage.resolve_capture(row.get("file_path")))

    @staticmethod
    def _describe_photo(record: dict[str, Any]) -> str:
        account = record.get("username")
        text = f"{friendly_event_name(str(record.get('event_type', '')))}  ·  {format_local_time(record.get('timestamp'))}"
        return text + (f"  ·  {account}" if account else "")

    # Export
    EXPORT_HEADERS = ("Time (local)", "What happened", "Account", "Source", "Camera", "Risk flags", "Photo file",
                      "Event ID")

    def _export_row(self, record: dict[str, Any]) -> list[str]:
        flags = record.get("risk_flags")
        return [
            format_local_time(record.get("timestamp")),
            friendly_event_name(str(record.get("event_type", ""))),
            str(record.get("username") or ""),
            str(record.get("source") or ""),
            friendly_camera_status(record.get("camera_status")),
            friendly_risk_flags(flags) if flags else "",
            str(record.get("file_path") or ""),
            str(record.get("event_id") or ""),
        ]

    def _center_dialog(self, win: tk.Toplevel) -> None:
        """Place a dialog over the middle of the main window."""
        win.update_idletasks()
        width = win.winfo_width() if win.winfo_width() > 1 else win.winfo_reqwidth()
        height = win.winfo_height() if win.winfo_height() > 1 else win.winfo_reqheight()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - width) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - height) // 3
        win.geometry(f"+{max(0, x)}+{max(0, y)}")

    def _open_export_dialog(self) -> None:
        if self._export_dialog is not None and self._export_dialog.winfo_exists():
            self._export_dialog.lift()
            return
        today = datetime.now().astimezone().date()
        dialog = tk.Toplevel(self.root)
        self._export_dialog = dialog
        dialog.title("Export evidence")
        dialog.configure(bg=self.p.bg)
        dialog.transient(self.root)
        dialog.resizable(False, False)
        body = tk.Frame(dialog, bg=self.p.bg)
        body.pack(fill="both", expand=True, padx=self.px(20), pady=self.px(16))
        tk.Label(body, text="Export evidence", bg=self.p.bg, fg=self.p.text, font=F(13, "bold")).pack(anchor="w")
        tk.Label(body, text="Save the events from a date range as a spreadsheet (CSV) or a printable report (PDF).",
                 bg=self.p.bg, fg=self.p.text_muted, font=F(9), wraplength=self.px(420), justify="left"
                 ).pack(anchor="w", pady=(self.px(2), self.px(12)))

        start_var = tk.StringVar(value=(today - timedelta(days=29)).isoformat())
        end_var = tk.StringVar(value=today.isoformat())
        dates = tk.Frame(body, bg=self.p.bg)
        dates.pack(fill="x")
        for column, (label, variable) in enumerate((("From", start_var), ("To", end_var))):
            tk.Label(dates, text=label, bg=self.p.bg, fg=self.p.text, font=F(9, "bold")).grid(
                row=0, column=column * 2, sticky="w", padx=(0 if column == 0 else self.px(14), self.px(6)))
            ttk.Entry(dates, textvariable=variable, width=12).grid(row=0, column=column * 2 + 1, sticky="w")
        tk.Label(dates, text="YYYY-MM-DD", bg=self.p.bg, fg=self.p.text_subtle, font=F(9)).grid(
            row=0, column=4, sticky="w", padx=(self.px(10), 0))

        quick = tk.Frame(body, bg=self.p.bg)
        quick.pack(fill="x", pady=(self.px(8), self.px(12)))
        tk.Label(quick, text="Quick pick:", bg=self.p.bg, fg=self.p.text_muted, font=F(9)).pack(side="left")

        def pick(days: int | None) -> None:
            start_var.set("" if days is None else (today - timedelta(days=days - 1)).isoformat())
            end_var.set("" if days is None else today.isoformat())

        for text, days in (("Today", 1), ("Last 7 days", 7), ("Last 30 days", 30), ("Everything", None)):
            ttk.Button(quick, text=text, command=lambda d=days: pick(d)).pack(side="left", padx=(self.px(6), 0))

        format_var = tk.StringVar(value="csv")
        formats = tk.Frame(body, bg=self.p.bg)
        formats.pack(fill="x")
        tk.Label(formats, text="Format", bg=self.p.bg, fg=self.p.text, font=F(9, "bold")).pack(side="left")
        ttk.Radiobutton(formats, text="CSV spreadsheet", value="csv", variable=format_var, style="Page.TRadiobutton").pack(side="left", padx=(self.px(10), 0))
        ttk.Radiobutton(formats, text="PDF report", value="pdf", variable=format_var, style="Page.TRadiobutton").pack(side="left", padx=(self.px(14), 0))

        status_var = tk.StringVar(value="Leave both dates empty to export everything.")
        tk.Label(body, textvariable=status_var, bg=self.p.bg, fg=self.p.text_muted, font=F(9), wraplength=self.px(420),
                 justify="left").pack(anchor="w", pady=(self.px(12), 0))
        buttons = tk.Frame(body, bg=self.p.bg)
        buttons.pack(fill="x", pady=(self.px(14), 0))
        ttk.Button(buttons, text="Cancel", command=dialog.destroy).pack(side="right")
        export_button = ttk.Button(buttons, text="Export...", style="Accent.TButton")
        export_button.pack(side="right", padx=(0, self.px(8)))

        def run() -> None:
            try:
                start, end = parse_day(start_var.get()), parse_day(end_var.get())
            except ValueError:
                status_var.set("Type each date as YYYY-MM-DD, for example 2026-12-01.")
                return
            if start and end and start > end:
                status_var.set("The From date must be on or before the To date.")
                return
            extension = format_var.get()
            stamp = today.strftime("%Y%m%d")
            target = filedialog.asksaveasfilename(
                parent=dialog, title="Save evidence export", defaultextension=f".{extension}",
                initialfile=f"tripwire-evidence-{stamp}.{extension}",
                filetypes=[("CSV spreadsheet", "*.csv")] if extension == "csv" else [("PDF document", "*.pdf")])
            if not target:
                return
            export_button.state(["disabled"])
            status_var.set("Exporting...")
            self._run_export(Path(target), extension, start, end, dialog, status_var, export_button)

        export_button.configure(command=run)
        dialog.bind("<Escape>", lambda _event: dialog.destroy())
        self._center_dialog(dialog)
        dialog.grab_set()

    def _run_export(self, target: Path, kind: str, start, end, dialog: tk.Toplevel, status_var: tk.StringVar,
                    button: ttk.Button) -> None:
        storage = self.storage

        def worker() -> None:
            try:
                records = [record for record in storage.recent_records(limit=100000)
                           if in_date_range(record, start, end)]
                records.sort(key=lambda record: str(record.get("timestamp", "")))
                rows = [self._export_row(record) for record in records]
                if kind == "pdf":
                    span = f"{start or 'first event'} to {end or 'latest event'}"
                    subtitle = (f"{len(rows)} event{'s' if len(rows) != 1 else ''}, {span}. Generated "
                                f"{datetime.now().astimezone().strftime('%Y-%m-%d %H:%M')} by TripWire OS {__version__}.")
                    write_pdf(target, "TripWire OS evidence report", subtitle, self.EXPORT_HEADERS, rows)
                else:
                    write_csv(target, self.EXPORT_HEADERS, rows)
                outcome: tuple[str, Any] = ("ok", len(rows))
            except Exception as exc:
                outcome = ("error", exc)
            try:
                self.root.after(0, lambda: self._on_export_done(outcome, target, dialog, status_var, button))
            except (RuntimeError, tk.TclError):
                pass

        threading.Thread(target=worker, name="tripwire-export", daemon=True).start()

    def _on_export_done(self, outcome: tuple[str, Any], target: Path, dialog: tk.Toplevel, status_var: tk.StringVar,
                        button: ttk.Button) -> None:
        kind, value = outcome
        if not dialog.winfo_exists():
            return
        button.state(["!disabled"])
        if kind == "error":
            status_var.set(f"Export failed: {value}")
            return
        dialog.destroy()
        count = f"{value} event{'s' if value != 1 else ''}"
        if messagebox.askyesno("Export saved", f"Saved {count} to:\n{target}\n\nOpen the file now?", parent=self.root):
            self._open_path(target)

    def _open_vault(self) -> None:
        status = self.storage.status()
        path = Path(status.vault_path) if status.available and status.vault_path else None
        if not path or not path.exists():
            messagebox.showwarning("Vault unavailable", status.reason, parent=self.root)
            return
        self._open_path(path)

    @staticmethod
    def _open_path(path: Path) -> None:
        try:
            if os.name == "nt":
                os.startfile(str(path))  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(path)])
            else:
                subprocess.Popen(["xdg-open", str(path)])
        except OSError as exc:
            messagebox.showerror("Could not open path", str(exc))

    def _browse_mount(self) -> None:
        initial = self.mount_path_var.get() or str(Path.home())
        selected = filedialog.askdirectory(title="Select mounted external drive root", initialdir=initial, parent=self.root)
        if selected:
            self.mount_path_var.set(selected)

    def _scan_candidates(self) -> None:
        """Enumerate drives on a worker thread (findmnt/diskutil can be slow)."""
        self.candidate_var.set("Scanning drives...")

        def worker() -> None:
            try:
                candidates = candidate_mounts()
            except Exception:
                candidates = []
            try:
                self.root.after(0, lambda: self._apply_candidates(candidates))
            except (RuntimeError, tk.TclError):
                pass

        threading.Thread(target=worker, name="tripwire-drive-scan", daemon=True).start()

    def _apply_candidates(self, candidates: list[dict[str, str]]) -> None:
        self._candidate_items = candidates
        values = [
            f"{item.get('mount_path')}  ({item.get('label') or 'no label'}, {item.get('kind') or 'external drive'})"
            for item in candidates
        ]
        self.candidate_combo["values"] = values
        if candidates:
            self.candidate_combo.current(0)
            if not self.mount_path_var.get().strip():
                self._select_candidate()
        else:
            self.candidate_var.set("No external USB drives found. Plug one in and click Rescan drives.")

    def _select_candidate(self, _event=None) -> None:
        selection = self.candidate_combo.current()
        if selection < 0 or selection >= len(self._candidate_items):
            return
        candidate = self._candidate_items[selection]
        self.mount_path_var.set(candidate.get("mount_path", ""))
        self.label_var.set(candidate.get("label", ""))
        self.uuid_var.set(candidate.get("uuid", ""))

    def _quick_setup_storage(self) -> None:
        selection = self.candidate_combo.current()
        if selection >= 0 and selection < len(self._candidate_items):
            self._select_candidate()
        if not self.mount_path_var.get().strip():
            messagebox.showwarning("No drive selected", "Plug in a USB drive, click 'Rescan drives', and select it first (or browse manually below).", parent=self.root)
            return
        self.config.storage.mount_path = self.mount_path_var.get().strip() or None
        self.config.storage.expected_label = self.label_var.get().strip() or None
        self.config.storage.expected_uuid = self.uuid_var.get().strip() or None
        if not self.config.storage.expected_label and not self.config.storage.expected_uuid:
            self.config.storage.allow_unverified_mount = True
            self.unverified_var.set(True)
        else:
            self.config.storage.allow_unverified_mount = bool(self.unverified_var.get())
        try:
            self._save_config()
            status = self.storage.initialize()
            if not status.available:
                self._show_storage_status(status)
                messagebox.showerror("Vault setup failed", status.reason, parent=self.root)
                return
            ok, write_msg = self.storage.test_write()
            self._show_storage_status(status)
            if ok:
                messagebox.showinfo(
                    "External vault ready",
                    f"TripWire_Vault is set up and verified!\n\nVault folder:\n{status.vault_path}\n\nWrite test: {write_msg}",
                    parent=self.root,
                )
            else:
                messagebox.showwarning("Vault created, write test failed", write_msg, parent=self.root)
        except Exception as exc:
            messagebox.showerror("Could not set up vault", str(exc), parent=self.root)

    def _save_vault_and_server_settings(self) -> None:
        try:
            self.config.storage.mode = self.storage_mode_var.get()
            self.config.storage.retention_days = int(self.retention_days_var.get().strip() or "0")
            self.config.storage.max_captures_mb = int(self.max_captures_mb_var.get().strip() or "0")
            self.config.server.enabled = bool(self.server_enabled_var.get())
            self.config.server.url = self.server_url_var.get().strip().rstrip("/") or None
            self.config.server.device_id = self.server_device_id_var.get().strip() or None
            self.config.server.device_token = self.server_token_var.get().strip() or None
            self.config.server.upload_images = bool(self.server_upload_images_var.get())
            self.config.server.allow_remote_lock = bool(self.server_remote_lock_var.get())
            self.config.server.allow_insecure_http = bool(self.server_insecure_http_var.get())
            self.config.server.allow_remote_alarm = bool(self.server_alarm_var.get())
            self.config.server.share_location = bool(self.server_location_var.get())
            self._save_config()
            self._request_refresh()
            messagebox.showinfo(
                "Vault & Fleet settings saved",
                "Saved storage mode, retention limits, and Fleet Server settings. Restart the background agent if it is already running.",
                parent=self.root,
            )
        except Exception as exc:
            messagebox.showerror("Could not save settings", str(exc), parent=self.root)

    def _paste_connect_command(self) -> None:
        """Fill the Fleet Server fields from the command the web dashboard shows after enrolling."""
        try:
            text = self.root.clipboard_get()
        except tk.TclError:
            text = ""
        parsed = parse_connect_command(text)
        if not parsed:
            messagebox.showinfo(
                "No connect command found",
                "Copy the command the Fleet Console shows after '+ Enroll Laptop' (it starts with "
                "'tripwire server'), then press this button again.",
                parent=self.root,
            )
            return
        if parsed.get("pairing_code"):
            self.server_insecure_http_var.set(parsed["allow_insecure_http"])
            for var, key in ((self.server_remote_lock_var, "allow_remote_lock"), (self.server_alarm_var, "allow_remote_alarm"),
                             (self.server_location_var, "share_location")):
                if parsed.get(key):
                    var.set(True)
            self._pair_with_code(parsed["url"], parsed["pairing_code"])
            return
        self.server_enabled_var.set(True)
        self.server_url_var.set(parsed["url"])
        self.server_device_id_var.set(parsed["device_id"])
        self.server_token_var.set(parsed["token"])
        self.server_remote_lock_var.set(parsed["allow_remote_lock"])
        self.server_insecure_http_var.set(parsed["allow_insecure_http"])
        self.server_test_var.set("Filled in from the pasted command. Press Test connection, then Save.")

    def _current_server_settings(self):
        from ..config import ServerSettings

        return ServerSettings(
            enabled=True,
            url=self.server_url_var.get().strip().rstrip("/") or None,
            device_id=self.server_device_id_var.get().strip() or None,
            device_token=self.server_token_var.get().strip() or None,
            upload_images=bool(self.server_upload_images_var.get()),
            allow_remote_lock=bool(self.server_remote_lock_var.get()),
            allow_insecure_http=bool(self.server_insecure_http_var.get()),
            allow_remote_alarm=bool(self.server_alarm_var.get()),
            share_location=bool(self.server_location_var.get()),
            verify_tls=self.config.server.verify_tls,
            ca_file=self.config.server.ca_file,
            sync_interval_seconds=self.config.server.sync_interval_seconds,
        )

    def _pair_with_code(self, url: str, code: str, on_done: Callable[[bool, str], None] | None = None) -> None:
        """Swap a pairing code for this laptop's ID and token, then save them straight away."""
        from ..core.sync import FleetSyncClient

        url = url.strip().rstrip("/")
        if url and not url.startswith(("http://", "https://")):
            url = "http://" + url
        self.server_url_var.set(url)
        settings = self._current_server_settings()
        self.server_test_var.set("Pairing...")

        def worker() -> None:
            try:
                client = FleetSyncClient(settings, state_dir=self.state_dir)
                ok, message = client.pair(code)
                if ok:
                    tested, test_message = client.test_connection()
                    message = f"{message} {test_message}" if tested else f"{message} But: {test_message}"
            except Exception as exc:  # keep the UI responsive whatever happens
                ok, message = False, str(exc)

            def finish() -> None:
                if ok:
                    self.server_enabled_var.set(True)
                    self.server_device_id_var.set(settings.device_id or "")
                    self.server_token_var.set(settings.device_token or "")
                    try:
                        self.config.server = settings
                        self._save_config()
                        message_shown = message + " Saved. Restart the background agent if it is already running."
                    except Exception as exc:
                        message_shown = f"{message} But the settings could not be saved: {exc}"
                else:
                    message_shown = message
                self.server_test_var.set(("OK: " if ok else "Problem: ") + message_shown)
                if on_done:
                    on_done(ok, message_shown)

            try:
                self.root.after(0, finish)
            except (RuntimeError, tk.TclError):
                pass

        threading.Thread(target=worker, name="tripwire-pair", daemon=True).start()

    def _open_pair_dialog(self) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title("Pair with the Fleet Server")
        dialog.transient(self.root)
        dialog.configure(bg=self.p.surface)
        body = ttk.Frame(dialog, padding=self.px(16))
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="In the Fleet Console press '+ Enroll Laptop' (or 'Pair again'). Type what it shows:",
                  wraplength=self.px(420), justify="left").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, self.px(10)))
        url_var = tk.StringVar(value=self.server_url_var.get())
        code_var = tk.StringVar()
        status_var = tk.StringVar()
        ttk.Label(body, text="Server address").grid(row=1, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(3))
        url_entry = ttk.Entry(body, textvariable=url_var, width=36)
        url_entry.grid(row=1, column=1, sticky="ew", pady=self.px(3))
        ttk.Label(body, text="Pairing code").grid(row=2, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(3))
        code_entry = ttk.Entry(body, textvariable=code_var, width=16, font=M(14))
        code_entry.grid(row=2, column=1, sticky="w", pady=self.px(3))
        ttk.Label(body, textvariable=status_var, style="Hint.TLabel", wraplength=self.px(420), justify="left").grid(
            row=3, column=0, columnspan=2, sticky="w", pady=(self.px(6), 0))
        buttons = ttk.Frame(body)
        buttons.grid(row=4, column=0, columnspan=2, sticky="e", pady=(self.px(10), 0))

        def done(ok: bool, message: str) -> None:
            if ok:
                dialog.destroy()
                messagebox.showinfo("Paired", message, parent=self.root)
            else:
                status_var.set(message)
                pair_button.state(["!disabled"])

        def go() -> None:
            if not url_var.get().strip() or len("".join(ch for ch in code_var.get() if ch.isalnum())) != 8:
                status_var.set("Type the server address and the 8-character code.")
                return
            status_var.set("Pairing...")
            pair_button.state(["disabled"])
            if url_var.get().strip().lower().startswith("http://"):
                # Typing an http:// address is the consent, as with the QR code. Public addresses stay refused.
                self.server_insecure_http_var.set(True)
            self._pair_with_code(url_var.get(), code_var.get(), on_done=done)

        ttk.Button(buttons, text="Cancel", command=dialog.destroy).pack(side="right")
        pair_button = ttk.Button(buttons, text="Pair", style="Accent.TButton", command=go)
        pair_button.pack(side="right", padx=(0, self.px(8)))
        body.columnconfigure(1, weight=1)
        dialog.bind("<Return>", lambda _e: go())
        (code_entry if url_var.get() else url_entry).focus_set()
        self._pair_dialog = dialog

    def _scan_pair_qr(self) -> None:
        from ..core.qr import scan_qr_with_webcam, webcam_scanner_available

        if not webcam_scanner_available():
            messagebox.showinfo("Scanner not installed",
                                "Scanning needs the camera add-on (OpenCV). Press 'Pair with code...' and type the code instead.",
                                parent=self.root)
            return
        self.server_test_var.set("Hold the QR code from the Fleet Console up to the webcam (30 seconds)...")
        index = self.config.camera.device_index

        def worker() -> None:
            text, message = scan_qr_with_webcam(index)

            def finish() -> None:
                parsed = parse_connect_command(text or "")
                if parsed and parsed.get("pairing_code"):
                    self.server_insecure_http_var.set(parsed["allow_insecure_http"])
                    self._pair_with_code(parsed["url"], parsed["pairing_code"])
                elif text:
                    self.server_test_var.set("Problem: that QR code is not a TripWire pairing code.")
                else:
                    self.server_test_var.set("Problem: " + message)

            try:
                self.root.after(0, finish)
            except (RuntimeError, tk.TclError):
                pass

        threading.Thread(target=worker, name="tripwire-qr-scan", daemon=True).start()

    def _test_server_connection(self) -> None:
        from ..core.sync import FleetSyncClient

        settings = self._current_server_settings()
        self.server_test_var.set("Testing the connection...")

        def worker() -> None:
            try:
                ok, message = FleetSyncClient(settings, state_dir=self.state_dir).test_connection()
            except Exception as exc:  # keep the UI responsive whatever happens
                ok, message = False, str(exc)
            try:
                self.root.after(0, lambda: self.server_test_var.set(("OK: " if ok else "Problem: ") + message))
            except (RuntimeError, tk.TclError):
                pass

        threading.Thread(target=worker, name="tripwire-server-test", daemon=True).start()

    def _verify_vault_integrity(self) -> None:
        ok, count, message = self.storage.verify_hash_chain()
        if ok:
            messagebox.showinfo("Log integrity verified", f"{message} ({count} checked).", parent=self.root)
        else:
            messagebox.showwarning("Log integrity check failed", message, parent=self.root)

    def _save_storage_settings(self) -> None:
        self.config.storage.mount_path = self.mount_path_var.get().strip() or None
        self.config.storage.expected_label = self.label_var.get().strip() or None
        self.config.storage.expected_uuid = self.uuid_var.get().strip() or None
        self.config.storage.allow_unverified_mount = bool(self.unverified_var.get())
        try:
            self._save_config()
            self._request_refresh()
            messagebox.showinfo("Storage settings saved", "Drive identity settings saved. Click 'Create / verify vault folders' next if needed.", parent=self.root)
        except Exception as exc:
            messagebox.showerror("Could not save storage settings", str(exc), parent=self.root)

    def _show_storage_status(self, status: VolumeStatus) -> None:
        """Apply a status the UI just obtained, then reload everything in the background."""
        self._last_status = status
        self._refresh_storage()
        self._update_overview()
        self._request_refresh()

    def _refresh_storage(self) -> None:
        if not hasattr(self, "storage_status_var"):
            return
        status = self._last_status
        if status.available:
            free = f" ({status.free_mb:.1f} MB free)" if status.free_mb is not None else ""
            self.storage_status_var.set(
                f"Ready: {status.reason}\nDrive: {status.mount_path}{free}\nVault folder: {status.vault_path}\n"
                f"Label: {status.label or 'not reported'}  |  ID: {status.uuid or 'not reported'}"
            )
            self.storage_status_label.configure(fg=self.p.ok)
        else:
            self.storage_status_var.set(
                f"Not connected: {status.reason}\nEvents are kept safely on this laptop at {self.storage.pending_path} "
                "until the vault is connected.\nPhotos are skipped while it is unplugged, unless you allow local photos in Rules & Camera."
            )
            self.storage_status_label.configure(fg=self.p.warn)

    def _test_storage(self) -> None:
        status = self.storage.status()
        if not status.available:
            messagebox.showwarning("Drive not ready", status.reason, parent=self.root)
            return
        ok, message = self.storage.test_write()
        if ok:
            messagebox.showinfo("Write test passed", message, parent=self.root)
        else:
            messagebox.showerror("Write test failed", message, parent=self.root)

    def _initialize_vault(self) -> None:
        status = self.storage.initialize()
        if status.available:
            messagebox.showinfo("Vault ready", f"Created and verified:\n{status.vault_path}", parent=self.root)
        else:
            messagebox.showerror("Could not initialize vault", status.reason, parent=self.root)
        self._show_storage_status(status)

    def _test_camera(self) -> None:
        status = self.storage.status()
        allow_local = bool(self.local_fallback_var.get()) if hasattr(self, "local_fallback_var") else self.config.camera.allow_capture_without_external_storage
        if not status.available and not allow_local:
            messagebox.showwarning(
                "External USB vault required",
                "Connect and set up your external USB drive in the Storage tab first, OR check 'Allow saving photos locally' in Rules & Camera.",
                parent=self.root,
            )
            return
        if not messagebox.askyesno(
            "Webcam test confirmation",
            "This will access the webcam once and save a test photo. Make sure the OS camera light stays visible and you consent to this test. Continue?",
            parent=self.root,
        ):
            return
        try:
            dev_idx = int(self.camera_index_var.get().strip())
        except Exception:
            dev_idx = self.config.camera.device_index
        storage = self.storage
        self._set_top_status("Testing webcam...", "info")

        def worker() -> None:
            # Opening a camera can take several seconds; keep the window responsive.
            event_id = f"test-{datetime.now().strftime('%Y%m%d%H%M%S')}"
            target, logical = storage.capture_target(event_id, allow_local)
            if target is None:
                self.root.after(0, lambda: messagebox.showerror("No photo destination", "No safe photo destination is available.", parent=self.root))
                return
            result = CameraCapture().capture(target, dev_idx, writer=storage.write_capture)
            event = TripWireEvent("TEST_CAMERA_CAPTURE", source="TripWire desktop webcam test", details={"synthetic": True})
            event.camera_status = result.status
            if result.success:
                event.file_path = logical
            else:
                try:
                    storage.remove_capture(target)
                except OSError:
                    pass
            saved, storage_message = storage.record_event(event)

            def finish() -> None:
                self._select_after_refresh = event.event_id
                self._refresh_events()
                if result.success:
                    messagebox.showinfo("Webcam test complete", f"Photo saved: {logical}\nRecord: {'saved to USB vault' if saved else 'queued locally'}\n{storage_message}", parent=self.root)
                else:
                    messagebox.showwarning("Webcam unavailable", f"{result.message or result.status}\nThe test attempt was logged.", parent=self.root)

            self.root.after(0, finish)

        threading.Thread(target=worker, name="tripwire-camera-test", daemon=True).start()

    def _relaunch_as_admin(self) -> None:
        if os.name != "nt":
            return
        if not messagebox.askyesno(
            "Relaunch as Administrator",
            "Windows requires Administrator rights to read full BitLocker, TPM, and Secure Boot status. Open an elevated TripWire OS window now?",
            parent=self.root,
        ):
            return
        try:
            import ctypes

            if is_frozen_executable():
                exe = sys.executable
                params = subprocess.list2cmdline(["gui", "--config", str(self.config_path)] if self.config_path else ["gui"])
            else:
                exe = sys.executable
                params = subprocess.list2cmdline(["-m", "tripwire", "gui", "--config", str(self.config_path)] if self.config_path else ["-m", "tripwire", "gui"])
            result = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
            if result <= 32:
                raise OSError(f"Elevation request failed (code {result}).")
        except Exception as exc:
            messagebox.showerror("Could not relaunch as Administrator", str(exc), parent=self.root)

    def _refresh_protection(self) -> None:
        """Run the read-only host checks (PowerShell can take seconds) off the UI thread."""
        if self._protection_busy:
            return
        self._protection_busy = True
        self.protection_next_var.set("Running read-only hardware and OS checks...")

        def worker() -> None:
            try:
                profile: HostProtectionProfile | None = inspect_host()
                error = None
            except Exception as exc:
                profile, error = None, str(exc)
            try:
                self.root.after(0, lambda: self._apply_protection(profile, error))
            except (RuntimeError, tk.TclError):
                pass

        threading.Thread(target=worker, name="tripwire-protection-check", daemon=True).start()

    def _apply_protection(self, profile: HostProtectionProfile | None, error: str | None) -> None:
        self._protection_busy = False
        if not self.root.winfo_exists():
            return
        self.profile = profile
        self._render_protection(profile, error)
        self._update_overview()

    def _render_protection(self, profile: HostProtectionProfile | None, error: str | None) -> None:
        if profile is not None:
            report = profile.summary()
            can_enable = (
                profile.os_name == "Windows"
                and profile.bitlocker_supported is True
                and profile.tpm_present is True
                and profile.tpm_ready is True
                and (profile.bitlocker_state or "").casefold() == "fullydecrypted"
                and (profile.bitlocker_protection or "").casefold() != "on"
            )
            self.bitlocker_button.configure(state="normal" if can_enable else "disabled")
            for key, (text, tone) in protection_card_states(profile).items():
                if key in self.prot_card_vars:
                    self.prot_card_vars[key].set(text)
                    self._set_card_tone(self.prot_card_labels[key], tone)
            self.protection_next_var.set(protection_next_step_text(profile, can_enable))
            self._render_checklist(profile)
            if os.name == "nt":
                self.relaunch_admin_button.configure(state="disabled" if profile.administrator else "normal")
        else:
            self.bitlocker_button.configure(state="disabled")
            self.protection_next_var.set("Hardware checks failed; BitLocker setup stays disabled until checks succeed.")
            report = f"Could not inspect this laptop: {error}"
        self._set_text(self.protection_report, report)

    def _start_bitlocker(self) -> None:
        if os.name != "nt":
            messagebox.showinfo("Not applicable", "BitLocker is Windows-only. Follow the OS guidance shown in this tab.", parent=self.root)
            return
        if not self.profile:
            messagebox.showinfo("Checks still running", "The read-only protection checks have not finished yet. Try again in a moment.", parent=self.root)
            self._refresh_protection()
            return
        if (not self.profile or self.profile.os_name != "Windows" or self.profile.bitlocker_supported is not True
                or self.profile.tpm_present is not True or self.profile.tpm_ready is not True
                or (self.profile.bitlocker_state or "").casefold() != "fullydecrypted"
                or (self.profile.bitlocker_protection or "").casefold() == "on"):
            messagebox.showwarning("Pre-flight not ready", "Edition, TPM, and decrypted-volume checks must all pass before launching BitLocker setup. No command was run.", parent=self.root)
            return
        message = (
            "TripWire will open a separate elevated PowerShell window and run fresh edition, TPM, volume, and recovery-path checks.\n\n"
            "It refuses unsupported editions, an unready TPM, an already encrypted drive, or a recovery key path on the Windows system drive. "
            "It asks for two typed confirmations, saves your recovery key BEFORE starting encryption, and displays the key clearly.\n\n"
            "Keep a second copy of your recovery key somewhere safe off this laptop. Continue to choose where to save the recovery key?"
        )
        if not messagebox.askyesno("BitLocker safety pre-flight", message, icon="warning", parent=self.root):
            return
        path = filedialog.asksaveasfilename(
            title="Save BitLocker recovery key on a separate USB drive",
            defaultextension=".txt",
            filetypes=[("Text file", "*.txt"), ("All files", "*.*")],
            parent=self.root,
        )
        if not path:
            return
        if Path(path).exists():
            messagebox.showerror("Refusing to overwrite", "Choose a new file name for the recovery key. Existing files are never overwritten.", parent=self.root)
            return
        if not messagebox.askyesno("Final launch confirmation", f"Launch the guarded BitLocker helper with this key destination?\n\n{path}\n\nYou will still type two confirmations inside PowerShell before encryption begins.", icon="warning", parent=self.root):
            return
        try:
            launch_bitlocker_setup(path)
            messagebox.showinfo("PowerShell opened", "Review the pre-flight output in the elevated PowerShell window. Encryption will not start unless all checks pass and both typed confirmations match.", parent=self.root)
        except HardeningError as exc:
            messagebox.showerror("Could not launch BitLocker helper", str(exc), parent=self.root)

    def _show_boot_checklist(self) -> None:
        checklist = (
            "Physical boot-protection checklist (manual, device-specific)\n\n"
            "1. Read your laptop manufacturer's UEFI/BIOS guide and confirm you have a tested recovery path.\n"
            "2. Set a unique UEFI/BIOS supervisor password (do not reuse your Windows login password) and store it safely off-device.\n"
            "3. Keep Secure Boot enabled when supported by your OS.\n"
            "4. Restrict USB/external boot order only after preparing and testing recovery media.\n"
            "5. Confirm TPM is enabled and ready; never clear TPM as a troubleshooting shortcut.\n"
            "6. Verify BitLocker, FileVault, or LUKS recovery keys from a separate device before relying on them.\n"
            "7. Set an automatic screen-lock timeout so walk-away sessions stay protected.\n\n"
            "TripWire never modifies firmware settings automatically."
        )
        messagebox.showinfo("Manual BIOS / UEFI checklist", checklist, parent=self.root)

    def _render_checklist(self, profile: HostProtectionProfile) -> None:
        for child in self.checklist_frame.winfo_children():
            child.destroy()
        checklist = build_checklist(profile)
        score = checklist.score
        self.protection_score_var.set(f"{checklist.grade()}  {score}/100" if score is not None else checklist.grade())
        p = self.p
        tones = {OK: (p.ok, "OK"), WARN: (p.warn, "Improve"), BAD: (p.bad, "Fix"), UNKNOWN: (p.text_subtle, "Unknown")}
        self.checklist_frame.columnconfigure(1, weight=1)
        for index, check in enumerate(checklist.checks):
            colour, word = tones.get(check.status, (p.text_subtle, check.status))
            tk.Label(self.checklist_frame, text=word, bg=p.surface, fg=colour, font=F(9, "bold"), width=8,
                     anchor="w").grid(row=index, column=0, sticky="nw", pady=self.px(4))
            text = ttk.Frame(self.checklist_frame)
            text.grid(row=index, column=1, sticky="ew", pady=self.px(4))
            ttk.Label(text, text=check.title, style="Strong.TLabel").pack(anchor="w")
            self._auto_wrap(ttk.Label(text, text=check.detail, style="Sub.TLabel", wraplength=self.px(480), justify="left"),
                            text).pack(anchor="w", fill="x")
            if check.fix and check.fix_label and (check.fix == FIX_GUIDE or os.name == "nt"):
                ttk.Button(self.checklist_frame, text=check.fix_label,
                           style="Accent.TButton" if check.status == BAD and check.fix != FIX_GUIDE else "TButton",
                           command=lambda c=check: self._run_protection_fix(c)).grid(
                    row=index, column=2, sticky="ne", padx=(self.px(8), 0), pady=self.px(4))

    def _run_protection_fix(self, check: Check) -> None:
        if check.fix == FIX_GUIDE:
            messagebox.showinfo(check.title, guide_text(check), parent=self.root)
        elif check.fix == FIX_BITLOCKER:
            self._start_bitlocker()
        elif check.fix == FIX_PIN:
            self._start_pin()
        elif check.fix == FIX_LOCKOUT:
            self._start_hardening(
                "LockoutPolicy", "Turn on wrong password lockout?",
                "After 10 wrong passwords in a row, Windows pauses sign-in for 15 minutes. It never locks you out for good.\n\n"
                "Windows will ask for permission, then a window asks you to type LOCKOUT to confirm.")
        elif check.fix == FIX_IDLE:
            self._start_hardening(
                "IdleLock", "Lock the screen when idle?",
                "Windows locks the screen after 5 minutes without use. Nothing is closed; you sign in again to carry on.\n\n"
                "Windows will ask for permission, then a window asks you to type IDLE LOCK to confirm.")

    def _start_hardening(self, action: str, title: str, message: str) -> None:
        if not messagebox.askyesno(title, message + "\n\nYou can undo it any time in Settings > Undo changes.", parent=self.root):
            return
        try:
            launch_hardening(action)
        except HardeningError as exc:
            messagebox.showerror("Could not start", str(exc), parent=self.root)
            return
        self.root.after(15000, self._refresh_protection)

    def _start_pin(self) -> None:
        profile = self.profile
        if os.name != "nt" or profile is None:
            return
        if profile.is_tablet:
            messagebox.showwarning("Startup PIN", "This is a tablet. The PIN screen has no on-screen keyboard, so TripWire "
                                   "will not add a PIN.", parent=self.root)
            return
        message = (
            "With a startup PIN, Windows asks for it before it loads, every time the laptop starts.\n\n"
            "Before you start, have your 48-digit BitLocker recovery key ready (aka.ms/myrecoverykey, a saved file "
            "or paper). You will type its first 6 digits to prove you have it. If you ever forget the PIN, press Esc "
            "at the PIN screen and type the recovery key.\n\n"
            "Do you want to save a fresh copy of the recovery key to a USB drive first? (Recommended)"
        )
        answer = messagebox.askyesnocancel("Add a startup PIN", message, parent=self.root)
        if answer is None:
            return
        backup: str | None = None
        if answer:
            backup = filedialog.asksaveasfilename(
                title="Save the recovery key on a USB drive (not the Windows drive)",
                defaultextension=".txt", initialfile="BitLocker recovery key.txt",
                filetypes=[("Text file", "*.txt")], parent=self.root,
            ) or None
            if not backup:
                return
            if Path(backup).exists():
                messagebox.showerror("Choose a new name", "That file already exists. Choose a new file name.", parent=self.root)
                return
        try:
            launch_pin_setup(backup)
        except HardeningError as exc:
            messagebox.showerror("Could not start", str(exc), parent=self.root)
            return
        messagebox.showinfo("Startup PIN", "Follow the steps in the window that opened. Nothing changes until you type "
                            "ADD PIN at the end.", parent=self.root)
        self.root.after(20000, self._refresh_protection)

    # ------------------------------------------------------------------
    # Setup guide
    # ------------------------------------------------------------------

    def _needs_setup_guide(self) -> bool:
        """First run of an unconfigured install (no vault chosen, guide never finished)."""
        return not self.ui_settings.get("setup_done") and not self.config.storage.mount_path

    def _open_setup_guide(self) -> None:
        existing = getattr(self, "_guide", None)
        if existing is not None:
            try:
                existing.win.lift()
                return
            except tk.TclError:
                pass
        from .guide import SetupGuide

        def closed() -> None:
            self._guide = None
            self._update_overview()

        self._guide = SetupGuide(self, on_close=closed)

    # ------------------------------------------------------------------
    # About dialog
    # ------------------------------------------------------------------

    def _diagnostics_text(self) -> str:
        cfg = self.config
        status = self._last_status
        heartbeat = self._agent_heartbeat or {}
        install = "Standalone app (.exe)" if is_frozen_executable() else "Python package"
        sections = [
            ("TripWire OS", [
                ("Version", __version__),
                ("Install type", install),
                ("Program", Path(sys.executable).resolve()),
            ]),
            ("System", [
                ("Operating system", platform.platform()),
                ("Python", platform.python_version()),
                ("Tk", self.root.tk.call("info", "patchlevel")),
                ("Display scale", f"{self.scale:.2f}"),
            ]),
            ("Appearance", [
                ("Theme", self.ui_settings["theme"]),
                ("Accent", self.ui_settings["accent"]),
                ("Text size", self.ui_settings["text_size"]),
                ("Layout", self.ui_settings["density"]),
                ("Close to notification area", self.ui_settings["close_to_tray"]),
            ]),
            ("Agent", [
                ("Running", self._agent_running()),
                ("Started by this window", self.agent_process is not None and self.agent_process.poll() is None),
                ("Monitor warnings", ", ".join(sorted(self._agent_warnings())) or "none"),
                ("Last poll", heartbeat.get("last_poll_at")),
                ("Desktop alerts", cfg.alerts.desktop_notifications),
            ]),
            ("Detection", [
                ("Poll interval (s)", cfg.agent.poll_interval_seconds),
                ("Quiet hours", f"{cfg.agent.off_hours_start} to {cfg.agent.off_hours_end}"),
                ("Webcam capture", cfg.camera.enabled),
                ("Capture on", ", ".join(cfg.camera.capture_on)),
                ("Monitors on", ", ".join(k for k in MonitorSettings.__dataclass_fields__ if getattr(cfg.monitors, k))),
            ]),
            ("Storage", [
                ("Vault ready", status.available),
                ("Vault folder", cfg.storage.mount_path),
                ("Vault status", status.reason),
                ("Events loaded", len(self._last_records)),
            ]),
            ("Folders", [
                ("Settings file", self.config_path or default_config_path()),
                ("State and logs", self.state_dir),
            ]),
        ]
        return build_diagnostics(sections)

    def _open_about(self) -> None:
        p = self.p
        win = tk.Toplevel(self.root)
        win.title("About TripWire OS")
        win.configure(bg=p.surface)
        win.resizable(False, False)
        win.transient(self.root)
        set_window_icon(win)
        body = tk.Frame(win, bg=p.surface, padx=self.px(24), pady=self.px(20))
        body.pack(fill="both", expand=True)
        head = tk.Frame(body, bg=p.surface)
        head.pack(fill="x")
        logo = _asset_path("tripwire-256.png")
        if logo is not None:
            try:
                image = tk.PhotoImage(file=str(logo))
                factor = max(1, image.width() // self.px(56))
                image = image.subsample(factor, factor)
                tk.Label(head, image=image, bg=p.surface).pack(side="left", padx=(0, self.px(14)))
                win._logo = image  # type: ignore[attr-defined]
            except tk.TclError:
                pass
        names = tk.Frame(head, bg=p.surface)
        names.pack(side="left", fill="x")
        tk.Label(names, text="TripWire OS", bg=p.surface, fg=p.text, font=F(16, "bold")).pack(anchor="w")
        tk.Label(names, text=f"Version {__version__}  \u00b7  MIT License", bg=p.surface, fg=p.text_muted,
                 font=F(10)).pack(anchor="w")
        tk.Label(body, text=("Laptop intrusion detection: logs wrong passwords, unlocks and USB drives, can take a "
                             "webcam photo, and keeps the evidence on a USB vault."),
                 bg=p.surface, fg=p.text_muted, font=F(9), wraplength=self.px(440), justify="left").pack(
                     anchor="w", pady=(self.px(12), self.px(12)))
        info = tk.Frame(body, bg=p.surface)
        info.pack(fill="x")
        rows = [
            ("Settings file", str(self.config_path or default_config_path())),
            ("Logs and state", str(self.state_dir)),
            ("Program", str(Path(sys.executable).resolve())),
        ]
        for index, (label, value) in enumerate(rows):
            tk.Label(info, text=label, bg=p.surface, fg=p.text_subtle, font=F(9, "bold")).grid(
                row=index, column=0, sticky="nw", padx=(0, self.px(12)), pady=self.px(2))
            tk.Label(info, text=value, bg=p.surface, fg=p.text, font=M(8), wraplength=self.px(330),
                     justify="left").grid(row=index, column=1, sticky="w", pady=self.px(2))
        status_var = tk.StringVar(value="")
        buttons = tk.Frame(body, bg=p.surface)
        buttons.pack(fill="x", pady=(self.px(16), 0))

        def copy_diagnostics() -> None:
            self.root.clipboard_clear()
            self.root.clipboard_append(self._diagnostics_text())
            status_var.set("Copied. Paste it into your bug report; your user name is replaced with ~.")

        ttk.Button(buttons, text="Copy diagnostics", style="Accent.TButton", command=copy_diagnostics).pack(side="left")
        ttk.Button(buttons, text="Open logs folder", command=lambda: self._open_path(self.state_dir)).pack(
            side="left", padx=self.px(8))
        ttk.Button(buttons, text="Releases Hub", command=lambda: webbrowser.open(PAGES_URL)).pack(side="left")
        ttk.Button(buttons, text="Close", command=win.destroy).pack(side="right")
        tk.Label(body, textvariable=status_var, bg=p.surface, fg=p.ok, font=F(9), wraplength=self.px(440),
                 justify="left").pack(anchor="w", pady=(self.px(8), 0))
        win.bind("<Escape>", lambda _e: win.destroy())
        self._center_dialog(win)
        win.focus_set()
        self._about_window = win

    # ------------------------------------------------------------------
    # Notification area (Windows) and desktop alerts
    # ------------------------------------------------------------------

    def _on_close(self) -> None:
        """The window's close button: hide to the notification area when chosen, else quit."""
        if self.ui_settings.get("close_to_tray") and tray_supported() and self._hide_to_tray():
            return
        self._quit()

    def _tray_menu(self) -> list:
        running = self._agent_running()
        return [
            ("Open TripWire OS", lambda: self.root.after(0, self._restore_from_tray), True),
            ("Start agent", lambda: self.root.after(0, self._start_agent), not running),
            ("Stop agent", lambda: self.root.after(0, self._stop_agent), running),
            None,
            ("Quit TripWire OS", lambda: self.root.after(0, self._quit_from_tray), True),
        ]

    def _hide_to_tray(self) -> bool:
        if self._tray is None or not self._tray.running:
            self._tray = TrayIcon("TripWire OS", asset_path("tripwire.ico"),
                                  on_activate=lambda: self.root.after(0, self._restore_from_tray),
                                  menu=self._tray_menu)
            if not self._tray.start():
                self._tray.stop()
                self._tray = None
                return False
        self.root.withdraw()
        if not self._tray_hint_shown:
            self._tray_hint_shown = True
            self._tray.notify("TripWire OS is still running",
                              "Click the shield icon to open it again, or right-click it to quit.")
        return True

    def _restore_from_tray(self) -> None:
        if self._tray is not None:
            self._tray.stop()
            self._tray = None
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def _quit_from_tray(self) -> None:
        self.root.deiconify()
        self._quit()

    def _send_test_notification(self) -> None:
        self.alert_status_var.set("Sending...")

        def worker() -> None:
            if self._tray is not None and self._tray.running:
                shown = self._tray.notify("TripWire OS test", "Desktop alerts are working.")
            else:
                shown = send_desktop_notification("TripWire OS test", "Desktop alerts are working.", linger_seconds=8)
            self.root.after(0, lambda: self._on_test_notification(shown))

        threading.Thread(target=worker, daemon=True).start()

    def _on_test_notification(self, shown: bool) -> None:
        if not hasattr(self, "alert_status_var"):
            return
        if shown:
            self.alert_status_var.set("Sent. If nothing appeared, check that notifications are on for this app.")
        elif sys.platform.startswith("linux"):
            self.alert_status_var.set("Could not send it. Install notify-send (libnotify) to get desktop alerts.")
        else:
            self.alert_status_var.set("Could not send it. Check your notification settings.")

    def _quit(self) -> None:
        if self._tray is not None:
            self._tray.stop()
            self._tray = None
        if self.agent_process is not None and self.agent_process.poll() is None:
            if messagebox.askyesno("Agent still running", "Stop the background agent started by this window before closing?", parent=self.root):
                try:
                    request_agent_stop(self.state_dir)
                    self.agent_process.wait(timeout=8)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        self.agent_process.terminate()
                    except OSError:
                        pass
        self._close_agent_log_handle()
        self.root.destroy()


def run_app(config_path: str | Path | None = None) -> None:
    """Start the desktop companion."""
    enable_dpi_awareness()
    set_app_user_model_id()
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        raise RuntimeError(f"Tkinter could not start a desktop display: {exc}") from exc
    TripWireApp(root, config_path)
    root.mainloop()

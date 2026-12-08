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
from datetime import datetime
from importlib import resources
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

from .. import __version__
from ..config import default_state_dir, load_config, save_config
from ..core.camera import CameraCapture
from ..core.instance import agent_is_running, clear_stop_request, read_agent_status, request_agent_stop
from ..core.process import clean_pyinstaller_env, hidden_subprocess_kwargs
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
from ..hardening.bitlocker import HardeningError, launch_bitlocker_setup
from ..hardening.profile import HostProtectionProfile, inspect_host
from ..models import TripWireEvent
from ..storage.vault import VaultStorage
from ..storage.volume import VolumeStatus, candidate_mounts

EVENT_LABELS: dict[str, str] = {
    "LOGIN_FAILED": "Wrong Password Attempt",
    "EVENT_BURST_SUMMARY": "Repeated Wrong Passwords",
    "LOGIN_SUCCEEDED": "Login Succeeded",
    "SESSION_UNLOCKED": "Screen Unlocked",
    "SESSION_LOCKED": "Screen Locked",
    "USB_STORAGE_CONNECTED": "USB Drive Connected",
    "USB_STORAGE_DISCONNECTED": "USB Drive Removed",
    "EXTERNAL_MOUNT_ADDED": "External Drive Mounted",
    "EXTERNAL_MOUNT_REMOVED": "External Drive Ejected",
    "TEST_CAMERA_CAPTURE": "Webcam Test Photo",
    "TEST_ALERT": "Test Alert",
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
    timestamp = str(record.get("timestamp", "")).replace("T", " ").replace("Z", " UTC")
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


class UpdateProgressDialog:
    """Dedicated modal installer dialog with live progress bar, transfer speed, and SHA-256 verification."""

    def __init__(
        self,
        parent: tk.Tk,
        release: UpdateCheckResult,
        asset: ReleaseAsset,
        on_restart: Callable[[], None],
    ) -> None:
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
        self.win.geometry("540x360")
        self.win.resizable(False, False)
        self.win.configure(bg="#ffffff")
        self.win.transient(parent)
        self.win.grab_set()
        self.win.protocol("WM_DELETE_WINDOW", self._on_close_attempt)
        self._center_on_parent()

        header = tk.Frame(self.win, bg="#0f172a", padx=20, pady=16)
        header.pack(fill="x")
        tk.Label(
            header,
            text=f"Updating TripWire OS to {release.tag_name}",
            bg="#0f172a",
            fg="#ffffff",
            font=("Segoe UI", 13, "bold"),
        ).pack(anchor="w")
        size_hint = f" ({format_bytes_human(asset.size)})" if asset.size else ""
        tk.Label(
            header,
            text=f"{asset.name}{size_hint}",
            bg="#0f172a",
            fg="#94a3b8",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(2, 0))

        body = tk.Frame(self.win, bg="#ffffff", padx=22, pady=18)
        body.pack(fill="both", expand=True)

        steps_row = tk.Frame(body, bg="#ffffff")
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
                bg="#f1f5f9",
                fg="#64748b",
                font=("Segoe UI", 9, "bold"),
                padx=10,
                pady=6,
            )
            lbl.pack(side="left", fill="x", expand=True, padx=(0 if idx == 0 else 6, 0))
            self._step_labels[key] = lbl

        self.status_var = tk.StringVar(value="Connecting to GitHub Releases...")
        tk.Label(
            body,
            textvariable=self.status_var,
            bg="#ffffff",
            fg="#0f172a",
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        self.progress = ttk.Progressbar(body, mode="determinate", maximum=100.0, value=0.0, style="Update.Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(0, 8))

        metrics = tk.Frame(body, bg="#ffffff")
        metrics.pack(fill="x", pady=(0, 14))
        self.bytes_var = tk.StringVar(value="Preparing download...")
        self.speed_var = tk.StringVar(value="")
        tk.Label(metrics, textvariable=self.bytes_var, bg="#ffffff", fg="#475569", font=("Segoe UI", 9)).pack(side="left")
        tk.Label(metrics, textvariable=self.speed_var, bg="#ffffff", fg="#0369a1", font=("Segoe UI", 9, "bold")).pack(side="right")

        sha_box = tk.Frame(body, bg="#f8fafc", highlightbackground="#e2e8f0", highlightthickness=1, padx=12, pady=10)
        sha_box.pack(fill="x", pady=(0, 16))
        self.sha_status_var = tk.StringVar(value="SHA-256 Checksum: Waiting for download...")
        self.sha_status_lbl = tk.Label(
            sha_box,
            textvariable=self.sha_status_var,
            bg="#f8fafc",
            fg="#475569",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        )
        self.sha_status_lbl.pack(fill="x")
        short_sha = asset.sha256 or "missing"
        tk.Label(
            sha_box,
            text=short_sha,
            bg="#f8fafc",
            fg="#64748b",
            font=("Consolas", 8),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        footer = tk.Frame(body, bg="#ffffff")
        footer.pack(fill="x", side="bottom")
        self.action_button = ttk.Button(footer, text="Downloading...", state="disabled")
        self.action_button.pack(side="right")

    def _center_on_parent(self) -> None:
        self.win.update_idletasks()
        px = self.parent.winfo_rootx() + (self.parent.winfo_width() - 540) // 2
        py = self.parent.winfo_rooty() + (self.parent.winfo_height() - 360) // 2
        self.win.geometry(f"540x360+{max(40, px)}+{max(40, py)}")

    def _on_close_attempt(self) -> None:
        if self._finished:
            self.win.destroy()

    def _set_step(self, key: str, state: str) -> None:
        lbl = self._step_labels.get(key)
        if not lbl:
            return
        if state == "active":
            lbl.configure(bg="#e0f2fe", fg="#0369a1")
        elif state == "done":
            lbl.configure(bg="#dcfce7", fg="#166534")
        elif state == "error":
            lbl.configure(bg="#fee2e2", fg="#b91c1c")
        else:
            lbl.configure(bg="#f1f5f9", fg="#64748b")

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
            self.sha_status_lbl.configure(fg="#0369a1")
        elif stage == "verified":
            self._set_step("verify", "done")
            self._set_step("apply", "active")
            self.status_var.set("SHA-256 verified! Staging update...")
            self.sha_status_var.set("SHA-256 Checksum: Verified (exact match)")
            self.sha_status_lbl.configure(fg="#15803d")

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
        self.sha_status_lbl.configure(fg="#b91c1c")
        self.action_button.configure(text="Close", state="normal", command=self.win.destroy)


class TripWireApp:
    """Modern Desktop UI with sidebar navigation and professional SHA-256 update flow."""

    TONE_COLORS: dict[str, str] = {
        "ok": "#15803d",
        "warn": "#b45309",
        "bad": "#b91c1c",
        "neutral": "#0f172a",
    }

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
        self._latest_update: UpdateCheckResult | None = None
        self._update_busy = False
        self._candidate_items: list[dict[str, Any]] = []
        self._pages: dict[str, ttk.Frame] = {}
        self._nav_buttons: dict[str, tuple[tk.Frame, tk.Frame, tk.Label]] = {}
        self._current_page = "overview"
        # Results of the last background refresh; the UI thread never blocks on
        # disk, findmnt/diskutil or PowerShell calls during periodic refreshes.
        self._last_status: VolumeStatus = VolumeStatus(False, None, None, reason="Checking vault...")
        self._last_records: list[dict[str, Any]] = []
        self._agent_lock_held = False
        self._agent_heartbeat: dict[str, Any] | None = None
        self._refresh_busy = False
        self._refresh_again = False
        self._select_after_refresh: str | None = None
        self._protection_busy = False
        self._stop_deadline: float | None = None

        self.root.title(f"TripWire OS v{__version__}")
        self.root.geometry("1160x790")
        self.root.minsize(960, 660)
        self._configure_style()
        self._build_shell()
        self._show_page("overview")
        self._refresh_all()
        self.root.after(1800, self._silent_update_check)
        self.root.after(5000, self._periodic_refresh)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        self.root.configure(bg="#f8fafc")
        style.configure("TFrame", background="#f8fafc")
        style.configure("Card.TFrame", background="#ffffff", relief="solid", borderwidth=1)
        style.configure("TLabel", background="#f8fafc", foreground="#0f172a", font=("Segoe UI", 10))
        style.configure("Sub.TLabel", foreground="#475569", font=("Segoe UI", 9))
        style.configure("CardTitle.TLabel", background="#ffffff", foreground="#64748b", font=("Segoe UI", 8, "bold"))
        style.configure("CardValue.TLabel", background="#ffffff", foreground="#0f172a", font=("Segoe UI", 12, "bold"))
        style.configure("TButton", padding=(11, 6), font=("Segoe UI", 9))
        style.configure("Accent.TButton", background="#0284c7", foreground="#ffffff", font=("Segoe UI", 9, "bold"))
        style.map("Accent.TButton", background=[("active", "#0369a1"), ("disabled", "#cbd5e1")])
        style.configure("UpdatePill.TButton", background="#15803d", foreground="#ffffff", font=("Segoe UI", 9, "bold"))
        style.map("UpdatePill.TButton", background=[("active", "#166534")])
        style.configure("Update.Horizontal.TProgressbar", troughcolor="#e2e8f0", background="#0284c7", thickness=14)
        style.configure("Treeview", rowheight=28, font=("Segoe UI", 9), background="#ffffff", fieldbackground="#ffffff")
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"), background="#f1f5f9", foreground="#334155")
        style.configure("TLabelframe", background="#f8fafc", borderwidth=1, relief="solid")
        style.configure("TLabelframe.Label", background="#f8fafc", font=("Segoe UI", 10, "bold"), foreground="#0f172a")

    def _build_shell(self) -> None:
        shell = tk.Frame(self.root, bg="#f8fafc")
        shell.pack(fill="both", expand=True)

        # Left dark navigation sidebar
        sidebar = tk.Frame(shell, bg="#0f172a", width=224)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        brand_box = tk.Frame(sidebar, bg="#0f172a", padx=18, pady=20)
        brand_box.pack(fill="x")
        badge = tk.Canvas(brand_box, width=34, height=34, bg="#0f172a", highlightthickness=0)
        badge.create_polygon(17, 2, 31, 7, 29, 22, 17, 32, 5, 22, 3, 7, fill="#0284c7", outline="#38bdf8", width=1)
        badge.create_text(17, 17, text="TW", fill="#ffffff", font=("Segoe UI", 9, "bold"))
        badge.pack(side="left", padx=(0, 10))

        brand_text = tk.Frame(brand_box, bg="#0f172a")
        brand_text.pack(side="left", fill="x")
        tk.Label(brand_text, text="TripWire OS", bg="#0f172a", fg="#ffffff", font=("Segoe UI", 13, "bold")).pack(anchor="w")
        tk.Label(brand_text, text=f"v{__version__}", bg="#0f172a", fg="#38bdf8", font=("Segoe UI", 8, "bold")).pack(anchor="w")

        tk.Frame(sidebar, bg="#1e293b", height=1).pack(fill="x", padx=14, pady=(0, 12))

        nav_container = tk.Frame(sidebar, bg="#0f172a")
        nav_container.pack(fill="both", expand=True)

        for key, title, _subtitle in NAV_PAGES:
            row = tk.Frame(nav_container, bg="#0f172a", cursor="hand2")
            row.pack(fill="x", padx=10, pady=2)
            accent = tk.Frame(row, bg="#0f172a", width=4)
            accent.pack(side="left", fill="y")
            lbl = tk.Label(
                row,
                text=title,
                bg="#0f172a",
                fg="#cbd5e1",
                font=("Segoe UI", 10),
                anchor="w",
                padx=12,
                pady=10,
                cursor="hand2",
            )
            lbl.pack(side="left", fill="x", expand=True)
            for widget in (row, accent, lbl):
                widget.bind("<Button-1>", lambda _e, page_key=key: self._show_page(page_key))
                widget.bind("<Enter>", lambda _e, page_key=key: self._on_nav_hover(page_key, True))
                widget.bind("<Leave>", lambda _e, page_key=key: self._on_nav_hover(page_key, False))
            self._nav_buttons[key] = (row, accent, lbl)

        sidebar_footer = tk.Frame(sidebar, bg="#1e293b", padx=14, pady=12)
        sidebar_footer.pack(fill="x", side="bottom")
        self.sidebar_status_var = tk.StringVar(value="Checking system...")
        tk.Label(
            sidebar_footer,
            textvariable=self.sidebar_status_var,
            bg="#1e293b",
            fg="#e2e8f0",
            font=("Segoe UI", 8),
            wraplength=190,
            justify="left",
            anchor="w",
        ).pack(fill="x")
        hub_link = tk.Label(
            sidebar_footer,
            text="Open Releases Hub ->",
            bg="#1e293b",
            fg="#38bdf8",
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
            anchor="w",
        )
        hub_link.pack(fill="x", pady=(6, 0))
        hub_link.bind("<Button-1>", lambda _e: webbrowser.open(PAGES_URL))

        # Right main area: crisp white header + swappable page stack
        main_col = tk.Frame(shell, bg="#f8fafc")
        main_col.pack(side="left", fill="both", expand=True)

        topbar = tk.Frame(main_col, bg="#ffffff", padx=24, pady=14)
        topbar.pack(fill="x")
        title_col = tk.Frame(topbar, bg="#ffffff")
        title_col.pack(side="left", fill="x", expand=True)
        self.page_title_var = tk.StringVar(value="Overview")
        self.page_subtitle_var = tk.StringVar(value="")
        tk.Label(title_col, textvariable=self.page_title_var, bg="#ffffff", fg="#0f172a", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        tk.Label(title_col, textvariable=self.page_subtitle_var, bg="#ffffff", fg="#64748b", font=("Segoe UI", 9)).pack(anchor="w", pady=(1, 0))

        right_bar = tk.Frame(topbar, bg="#ffffff")
        right_bar.pack(side="right", anchor="e")
        self.update_banner_button = ttk.Button(
            right_bar,
            text="Update available",
            style="UpdatePill.TButton",
            command=lambda: self._show_page("updates"),
        )
        self.top_status = tk.StringVar(value="Checking laptop and USB vault...")
        tk.Label(right_bar, textvariable=self.top_status, bg="#f1f5f9", fg="#0369a1", font=("Segoe UI", 8, "bold"), padx=10, pady=5).pack(side="right", padx=(10, 0))

        tk.Frame(main_col, bg="#e2e8f0", height=1).pack(fill="x")

        self.page_stack = ttk.Frame(main_col, padding=(20, 16, 20, 16))
        self.page_stack.pack(fill="both", expand=True)
        self.page_stack.grid_rowconfigure(0, weight=1)
        self.page_stack.grid_columnconfigure(0, weight=1)

        for key, _title, _subtitle in NAV_PAGES:
            frame = ttk.Frame(self.page_stack)
            frame.grid(row=0, column=0, sticky="nsew")
            self._pages[key] = frame

        self.overview_tab = self._pages["overview"]
        self.rules_tab = self._pages["rules"]
        self.storage_tab = self._pages["storage"]
        self.evidence_tab = self._pages["evidence"]
        self.protection_tab = self._pages["protection"]
        self.updates_tab = self._pages["updates"]

        self._build_overview()
        self._build_rules()
        self._build_storage()
        self._build_evidence()
        self._build_protection()
        self._build_updates()

    def _on_nav_hover(self, key: str, entering: bool) -> None:
        if key == self._current_page:
            return
        row, accent, lbl = self._nav_buttons[key]
        bg = "#1e293b" if entering else "#0f172a"
        row.configure(bg=bg)
        accent.configure(bg=bg)
        lbl.configure(bg=bg, fg="#ffffff" if entering else "#cbd5e1")

    def _show_page(self, key: str) -> None:
        if key not in self._pages:
            return
        self._current_page = key
        self._pages[key].tkraise()
        for page_key, title, subtitle in NAV_PAGES:
            row, accent, lbl = self._nav_buttons[page_key]
            if page_key == key:
                self.page_title_var.set(title)
                self.page_subtitle_var.set(subtitle)
                row.configure(bg="#1e293b")
                accent.configure(bg="#38bdf8")
                lbl.configure(bg="#1e293b", fg="#ffffff", font=("Segoe UI", 10, "bold"))
            else:
                row.configure(bg="#0f172a")
                accent.configure(bg="#0f172a")
                lbl.configure(bg="#0f172a", fg="#cbd5e1", font=("Segoe UI", 10))

    @staticmethod
    def _card(parent: ttk.Frame, title: str, value_var: tk.StringVar) -> tuple[ttk.Frame, ttk.Label]:
        card = ttk.Frame(parent, style="Card.TFrame", padding=14)
        ttk.Label(card, text=title.upper(), style="CardTitle.TLabel").pack(anchor="w")
        value_label = ttk.Label(card, textvariable=value_var, style="CardValue.TLabel", wraplength=220)
        value_label.pack(anchor="w", pady=(6, 2))
        return card, value_label

    def _build_overview(self) -> None:
        cards = ttk.Frame(self.overview_tab)
        cards.pack(fill="x", pady=(0, 14))
        self.agent_card_var = tk.StringVar(value="Stopped")
        self.vault_card_var = tk.StringVar(value="Not set up")
        self.camera_card_var = tk.StringVar(value="Off (safe default)")
        self.protection_card_var = tk.StringVar(value="Checking...")

        c1, self.agent_card_lbl = self._card(cards, "Monitoring Agent", self.agent_card_var)
        c2, self.vault_card_lbl = self._card(cards, "USB Evidence Vault", self.vault_card_var)
        c3, self.camera_card_lbl = self._card(cards, "Face Capture", self.camera_card_var)
        c4, self.protection_card_lbl = self._card(cards, "Disk Protection", self.protection_card_var)
        c1.pack(side="left", fill="both", expand=True, padx=(0, 8))
        c2.pack(side="left", fill="both", expand=True, padx=4)
        c3.pack(side="left", fill="both", expand=True, padx=4)
        c4.pack(side="left", fill="both", expand=True, padx=(8, 0))

        checklist = ttk.LabelFrame(self.overview_tab, text="Quick Setup Checklist (start here)", padding=14)
        checklist.pack(fill="x", pady=(0, 14))
        self._step_badges: dict[str, ttk.Label] = {}
        self._step_texts: dict[str, tk.StringVar] = {}
        steps = [
            ("vault", "1. Connect a USB drive and set up TripWire_Vault", "Open Storage", lambda: self._show_page("storage")),
            ("camera", "2. Turn on face capture for wrong password attempts", "Open Rules & Camera", lambda: self._show_page("rules")),
            ("agent", "3. Start the background monitoring agent", "Start Agent", self._start_agent),
            ("protection", "4. Check disk encryption (BitLocker / FileVault / LUKS)", "Open Protection", lambda: self._show_page("protection")),
        ]
        for row_idx, (key, default_text, btn_label, callback) in enumerate(steps):
            badge = ttk.Label(checklist, text="TODO", width=7, anchor="center", font=("Segoe UI", 8, "bold"))
            badge.grid(row=row_idx, column=0, sticky="w", padx=(0, 10), pady=5)
            text_var = tk.StringVar(value=default_text)
            ttk.Label(checklist, textvariable=text_var, wraplength=600).grid(row=row_idx, column=1, sticky="w", pady=5)
            ttk.Button(checklist, text=btn_label, command=callback).grid(row=row_idx, column=2, sticky="e", padx=(10, 0), pady=5)
            self._step_badges[key] = badge
            self._step_texts[key] = text_var
        checklist.columnconfigure(1, weight=1)

        agent_box = ttk.LabelFrame(self.overview_tab, text="Background Monitoring Controls", padding=14)
        agent_box.pack(fill="both", expand=True)
        self.agent_status_var = tk.StringVar(value="Agent is stopped.")
        ttk.Label(agent_box, textvariable=self.agent_status_var, wraplength=840).pack(anchor="w", pady=(0, 10))
        button_row = ttk.Frame(agent_box)
        button_row.pack(anchor="w")
        self.start_button = ttk.Button(button_row, text="Start agent", style="Accent.TButton", command=self._start_agent)
        self.start_button.pack(side="left", padx=(0, 8))
        self.stop_button = ttk.Button(button_row, text="Stop agent", command=self._stop_agent, state="disabled")
        self.stop_button.pack(side="left", padx=5)
        self.task_install_button = ttk.Button(button_row, text="Auto-start at sign-in...", command=self._install_task)
        self.task_install_button.pack(side="left", padx=5)
        self.task_verify_button = ttk.Button(button_row, text="Verify auto-start", command=self._verify_task)
        self.task_verify_button.pack(side="left", padx=5)
        self.task_remove_button = ttk.Button(button_row, text="Remove auto-start...", command=self._remove_task)
        self.task_remove_button.pack(side="left", padx=5)
        ttk.Button(button_row, text="Open agent log", command=self._open_agent_log).pack(side="left", padx=5)
        if os.name != "nt":
            for button in (self.task_install_button, self.task_verify_button, self.task_remove_button):
                button.configure(state="disabled")

        self.agent_log_var = tk.StringVar(value="Recent agent status messages will appear here once started.")
        ttk.Label(agent_box, textvariable=self.agent_log_var, style="Sub.TLabel", wraplength=840, justify="left").pack(anchor="w", pady=(10, 6))
        self.coverage_var = tk.StringVar(value="")
        ttk.Label(agent_box, textvariable=self.coverage_var, style="Sub.TLabel", wraplength=840, justify="left").pack(anchor="w", pady=(4, 0))

    def _build_rules(self) -> None:
        cam_box = ttk.LabelFrame(self.rules_tab, text="Webcam Capture Rules", padding=14)
        cam_box.pack(fill="x", pady=(0, 12))
        self.camera_enabled_var = tk.BooleanVar(value=self.config.camera.enabled)
        ttk.Checkbutton(
            cam_box,
            text="Enable webcam photo capture when selected events occur",
            variable=self.camera_enabled_var,
        ).pack(anchor="w")

        triggers_frame = ttk.Frame(cam_box)
        triggers_frame.pack(fill="x", pady=(10, 6))
        ttk.Label(triggers_frame, text="Take a photo on:", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(0, 4))
        configured_triggers = {item.upper() for item in self.config.camera.capture_on}
        self.trigger_vars: dict[str, tk.BooleanVar] = {}
        for event_code, label in CAPTURE_TRIGGER_CHOICES:
            var = tk.BooleanVar(value=event_code in configured_triggers)
            self.trigger_vars[event_code] = var
            ttk.Checkbutton(triggers_frame, text=label, variable=var).pack(anchor="w", padx=(14, 0), pady=1)

        cam_opts = ttk.Frame(cam_box)
        cam_opts.pack(fill="x", pady=(8, 4))
        ttk.Label(cam_opts, text="Webcam device index:").pack(side="left")
        self.camera_index_var = tk.StringVar(value=str(self.config.camera.device_index))
        ttk.Spinbox(cam_opts, from_=0, to=10, textvariable=self.camera_index_var, width=5).pack(side="left", padx=(8, 12))
        ttk.Label(cam_opts, text="(Use 0 for default webcam; try 1 if 0 is an IR camera)", style="Sub.TLabel").pack(side="left")

        self.local_fallback_var = tk.BooleanVar(value=self.config.camera.allow_capture_without_external_storage)
        ttk.Checkbutton(
            cam_box,
            text="Allow saving photos locally on this laptop if the external USB drive is unplugged",
            variable=self.local_fallback_var,
        ).pack(anchor="w", pady=(6, 8))

        ttk.Button(cam_box, text="Test webcam now (saves one test photo)", command=self._test_camera).pack(anchor="w")

        timing_box = ttk.LabelFrame(self.rules_tab, text="Timing, Quiet Hours, and Monitors", padding=14)
        timing_box.pack(fill="x", pady=(0, 12))

        self.off_start_var = tk.StringVar(value=self.config.agent.off_hours_start)
        self.off_end_var = tk.StringVar(value=self.config.agent.off_hours_end)
        self.capture_cooldown_var = tk.StringVar(value=str(self.config.agent.capture_cooldown_seconds))
        self.poll_interval_var = tk.StringVar(value=str(self.config.agent.poll_interval_seconds))
        self.burst_window_var = tk.StringVar(value=str(self.config.agent.event_log_cooldown_seconds))

        ttk.Label(timing_box, text="Off-hours alert window (24h HH:MM):").grid(row=0, column=0, sticky="w", pady=4)
        hours_row = ttk.Frame(timing_box)
        hours_row.grid(row=0, column=1, sticky="w", padx=(10, 0), pady=4)
        ttk.Entry(hours_row, textvariable=self.off_start_var, width=8).pack(side="left")
        ttk.Label(hours_row, text=" to ").pack(side="left")
        ttk.Entry(hours_row, textvariable=self.off_end_var, width=8).pack(side="left")
        ttk.Label(hours_row, text="  (Flags logins during these hours)", style="Sub.TLabel").pack(side="left")

        ttk.Label(timing_box, text="Wait between photos (seconds):").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(timing_box, textvariable=self.capture_cooldown_var, width=10).grid(row=1, column=1, sticky="w", padx=(10, 0), pady=4)

        ttk.Label(timing_box, text="Check interval (seconds):").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(timing_box, textvariable=self.poll_interval_var, width=10).grid(row=2, column=1, sticky="w", padx=(10, 0), pady=4)

        ttk.Label(timing_box, text="Group repeated wrong passwords (seconds):").grid(row=3, column=0, sticky="w", pady=4)
        burst_row = ttk.Frame(timing_box)
        burst_row.grid(row=3, column=1, sticky="w", padx=(10, 0), pady=4)
        ttk.Entry(burst_row, textvariable=self.burst_window_var, width=10).pack(side="left")
        ttk.Label(burst_row, text="  (Set to 0 to log every attempt separately)", style="Sub.TLabel").pack(side="left")

        self.mon_win_sec_var = tk.BooleanVar(value=self.config.monitors.windows_security)
        self.mon_win_usb_var = tk.BooleanVar(value=self.config.monitors.windows_usb_storage)
        self.mon_lin_auth_var = tk.BooleanVar(value=self.config.monitors.linux_auth_log)
        self.mon_lin_usb_var = tk.BooleanVar(value=self.config.monitors.linux_usb_storage)
        self.mon_lin_mnt_var = tk.BooleanVar(value=self.config.monitors.linux_external_mounts)

        mon_row = ttk.Frame(timing_box)
        mon_row.grid(row=4, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Label(mon_row, text="Active monitors:", font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 10))
        if platform.system() == "Windows":
            ttk.Checkbutton(mon_row, text="Windows login & unlock events", variable=self.mon_win_sec_var).pack(side="left", padx=(0, 12))
            ttk.Checkbutton(mon_row, text="USB storage connections", variable=self.mon_win_usb_var).pack(side="left")
        elif platform.system() == "Linux":
            ttk.Checkbutton(mon_row, text="Linux auth logs", variable=self.mon_lin_auth_var).pack(side="left", padx=(0, 12))
            ttk.Checkbutton(mon_row, text="USB storage devices", variable=self.mon_lin_usb_var).pack(side="left", padx=(0, 12))
            ttk.Checkbutton(mon_row, text="External mounts", variable=self.mon_lin_mnt_var).pack(side="left")
        else:
            ttk.Checkbutton(mon_row, text="External drive mounts", variable=self.mon_lin_mnt_var).pack(side="left")

        save_row = ttk.Frame(self.rules_tab)
        save_row.pack(fill="x", pady=(4, 0))
        ttk.Button(save_row, text="Save Rules & Camera Settings", style="Accent.TButton", command=self._save_rules_settings).pack(side="left")
        self.rules_status_var = tk.StringVar(value="")
        ttk.Label(save_row, textvariable=self.rules_status_var, style="Sub.TLabel").pack(side="left", padx=(12, 0))

    def _build_storage(self) -> None:
        quick_box = ttk.LabelFrame(self.storage_tab, text="1. Quick External Drive Setup (Recommended)", padding=14)
        quick_box.pack(fill="x", pady=(0, 12))
        self.candidate_var = tk.StringVar(value="")
        picker_row = ttk.Frame(quick_box)
        picker_row.pack(fill="x")
        self.candidate_combo = ttk.Combobox(picker_row, textvariable=self.candidate_var, state="readonly", width=64)
        self.candidate_combo.pack(side="left", fill="x", expand=True)
        self.candidate_combo.bind("<<ComboboxSelected>>", self._select_candidate)
        ttk.Button(picker_row, text="Rescan drives", command=self._scan_candidates).pack(side="left", padx=(8, 0))

        quick_actions = ttk.Frame(quick_box)
        quick_actions.pack(anchor="w", pady=(10, 0))
        ttk.Button(
            quick_actions,
            text="Use Selected Drive & Set Up Vault",
            style="Accent.TButton",
            command=self._quick_setup_storage,
        ).pack(side="left")
        ttk.Button(quick_actions, text="Open Vault Folder", command=self._open_vault).pack(side="left", padx=8)
        ttk.Button(quick_actions, text="Run Write Test", command=self._test_storage).pack(side="left", padx=4)

        status_box = ttk.LabelFrame(self.storage_tab, text="2. Current Vault Status", padding=14)
        status_box.pack(fill="x", pady=(0, 12))
        self.storage_status_var = tk.StringVar(value="Not checked yet.")
        self.storage_status_label = ttk.Label(status_box, textvariable=self.storage_status_var, wraplength=840, justify="left")
        self.storage_status_label.pack(anchor="w")

        form = ttk.LabelFrame(self.storage_tab, text="3. Advanced Volume Identity (Auto-filled)", padding=14)
        form.pack(fill="both", expand=True)
        self.mount_path_var = tk.StringVar(value=self.config.storage.mount_path or "")
        self.label_var = tk.StringVar(value=self.config.storage.expected_label or "")
        self.uuid_var = tk.StringVar(value=self.config.storage.expected_uuid or "")
        self.unverified_var = tk.BooleanVar(value=self.config.storage.allow_unverified_mount)

        ttk.Label(form, text="Drive root (e.g. E:\\)").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=4)
        ttk.Entry(form, textvariable=self.mount_path_var, width=54).grid(row=0, column=1, sticky="ew", pady=4)
        ttk.Button(form, text="Browse...", command=self._browse_mount).grid(row=0, column=2, padx=(8, 0), pady=4)

        ttk.Label(form, text="Volume label").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=4)
        ttk.Entry(form, textvariable=self.label_var, width=40).grid(row=1, column=1, sticky="w", pady=4)

        ttk.Label(form, text="Volume UUID / serial").grid(row=2, column=0, sticky="w", padx=(0, 8), pady=4)
        ttk.Entry(form, textvariable=self.uuid_var, width=40).grid(row=2, column=1, sticky="w", pady=4)

        ttk.Checkbutton(
            form,
            text="Allow an unverified mounted drive (only if your USB has no label or serial)",
            variable=self.unverified_var,
        ).grid(row=3, column=1, sticky="w", pady=(4, 8))
        form.columnconfigure(1, weight=1)

        adv_buttons = ttk.Frame(form)
        adv_buttons.grid(row=4, column=1, sticky="w", pady=(4, 0))
        ttk.Button(adv_buttons, text="Save manual settings", command=self._save_storage_settings).pack(side="left")
        ttk.Button(adv_buttons, text="Create / verify vault folders", command=self._initialize_vault).pack(side="left", padx=8)
        self._scan_candidates()

    def _build_evidence(self) -> None:
        filter_row = ttk.Frame(self.evidence_tab)
        filter_row.pack(fill="x", pady=(0, 10))
        ttk.Label(filter_row, text="Filter:").pack(side="left")
        self.event_filter_var = tk.StringVar(value="All Events")
        self._filter_map: dict[str, str] = {"All Events": "ALL"}
        for code in (
            "LOGIN_FAILED",
            "EVENT_BURST_SUMMARY",
            "LOGIN_SUCCEEDED",
            "SESSION_UNLOCKED",
            "SESSION_LOCKED",
            "USB_STORAGE_CONNECTED",
            "USB_STORAGE_DISCONNECTED",
            "EXTERNAL_MOUNT_ADDED",
            "EXTERNAL_MOUNT_REMOVED",
            "TEST_CAMERA_CAPTURE",
            "TEST_ALERT",
        ):
            self._filter_map[friendly_event_name(code)] = code
        self.event_filter = ttk.Combobox(
            filter_row,
            textvariable=self.event_filter_var,
            state="readonly",
            width=24,
            values=list(self._filter_map.keys()),
        )
        self.event_filter.pack(side="left", padx=(6, 12))
        self.event_filter.bind("<<ComboboxSelected>>", lambda _event: self._render_events())

        ttk.Label(filter_row, text="Date:").pack(side="left")
        self.date_filter_var = tk.StringVar(value="")
        date_entry = ttk.Entry(filter_row, textvariable=self.date_filter_var, width=12)
        date_entry.pack(side="left", padx=6)
        date_entry.bind("<Return>", lambda _event: self._render_events())
        ttk.Button(filter_row, text="Apply", command=self._render_events).pack(side="left", padx=3)
        ttk.Button(filter_row, text="Clear", command=self._clear_filters).pack(side="left", padx=3)
        ttk.Button(filter_row, text="Open vault folder", command=self._open_vault).pack(side="right")
        ttk.Button(filter_row, text="Send Test Alert", command=self._send_test_alert).pack(side="right", padx=(0, 8))

        table_frame = ttk.Frame(self.evidence_tab)
        table_frame.pack(fill="both", expand=True)
        columns = ("timestamp", "event_type", "username", "camera", "risk")
        self.events_tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse", height=12)
        headings = {
            "timestamp": "Time (UTC)",
            "event_type": "What Happened",
            "username": "Account",
            "camera": "Camera",
            "risk": "Risk Flags",
        }
        widths = {"timestamp": 165, "event_type": 200, "username": 110, "camera": 155, "risk": 200}
        for column in columns:
            self.events_tree.heading(column, text=headings[column])
            self.events_tree.column(column, width=widths[column], stretch=column in {"risk", "event_type"})
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.events_tree.yview)
        self.events_tree.configure(yscrollcommand=scroll.set)
        self.events_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.events_tree.bind("<<TreeviewSelect>>", self._on_select_event)

        details_frame = ttk.LabelFrame(self.evidence_tab, text="Selected Event Details", padding=10)
        details_frame.pack(fill="x", pady=(10, 0))
        content = ttk.Frame(details_frame)
        content.pack(fill="x")
        self.event_detail = tk.Text(
            content,
            height=8,
            wrap="word",
            state="disabled",
            font=("Segoe UI", 9),
            relief="flat",
            bg="#ffffff",
        )
        self.event_detail.pack(side="left", fill="both", expand=True, padx=(0, 12))
        self.preview_label = ttk.Label(
            content,
            text="Select an event with a photo\nto preview it here.\n(Double-click to open)",
            width=30,
            anchor="center",
            justify="center",
            relief="solid",
        )
        self.preview_label.pack(side="right", fill="y", ipadx=8, ipady=8)
        self.preview_label.bind("<Double-Button-1>", lambda _event: self._open_selected_capture())

        detail_buttons = ttk.Frame(details_frame)
        detail_buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(detail_buttons, text="Open selected photo", command=self._open_selected_capture).pack(side="left")
        ttk.Button(detail_buttons, text="Refresh", command=self._refresh_events).pack(side="left", padx=8)
        self.show_raw_json_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            detail_buttons,
            text="Show raw JSON",
            variable=self.show_raw_json_var,
            command=self._on_select_event,
        ).pack(side="left", padx=8)
        self.event_count_var = tk.StringVar(value="No events yet. Click 'Send Test Alert' to verify logging.")
        ttk.Label(detail_buttons, textvariable=self.event_count_var, style="Sub.TLabel").pack(side="right")

    def _build_protection(self) -> None:
        cards = ttk.Frame(self.protection_tab)
        cards.pack(fill="x", pady=(0, 12))
        self.prot_card_vars: dict[str, tk.StringVar] = {}
        self.prot_card_labels: dict[str, ttk.Label] = {}
        for idx, (key, title) in enumerate([
            ("edition", "System & Edition"),
            ("encryption", "Disk Encryption"),
            ("tpm", "TPM Security Chip"),
            ("secure_boot", "Secure Boot"),
        ]):
            var = tk.StringVar(value="Checking...")
            card, lbl = self._card(cards, title, var)
            padx = (0, 8) if idx == 0 else (8, 0) if idx == 3 else 4
            card.pack(side="left", fill="both", expand=True, padx=padx)
            self.prot_card_vars[key] = var
            self.prot_card_labels[key] = lbl

        next_box = ttk.LabelFrame(self.protection_tab, text="What This Means & Recommended Next Step", padding=12)
        next_box.pack(fill="x", pady=(0, 12))
        self.protection_next_var = tk.StringVar(value="Running read-only hardware and OS checks...")
        ttk.Label(next_box, textvariable=self.protection_next_var, wraplength=840, justify="left").pack(anchor="w")

        row = ttk.Frame(self.protection_tab)
        row.pack(fill="x", pady=(0, 10))
        ttk.Button(row, text="Refresh checks", command=self._refresh_protection).pack(side="left")
        self.relaunch_admin_button = ttk.Button(row, text="Relaunch as Administrator", command=self._relaunch_as_admin)
        if os.name == "nt":
            self.relaunch_admin_button.pack(side="left", padx=(8, 0))
        self.bitlocker_button = ttk.Button(row, text="Guided BitLocker Setup...", style="Accent.TButton", command=self._start_bitlocker)
        self.bitlocker_button.pack(side="left", padx=8)
        ttk.Button(row, text="Manual BIOS / UEFI Checklist", command=self._show_boot_checklist).pack(side="left", padx=4)

        report_box = ttk.LabelFrame(self.protection_tab, text="Full Read-Only Hardware Report", padding=12)
        report_box.pack(fill="both", expand=True)
        self.protection_report = tk.Text(report_box, wrap="word", height=12, state="disabled", font=("Consolas", 9), relief="flat", bg="#ffffff")
        self.protection_report.pack(fill="both", expand=True)

    def _build_updates(self) -> None:
        cards = ttk.Frame(self.updates_tab)
        cards.pack(fill="x", pady=(0, 14))
        self.current_version_var = tk.StringVar(value=f"v{__version__}")
        self.latest_version_var = tk.StringVar(value="Checking...")
        self.install_mode_var = tk.StringVar(value="Standalone app (.exe)" if is_frozen_executable() else "Python package")
        u1, _ = self._card(cards, "Installed Version", self.current_version_var)
        u2, self.latest_version_lbl = self._card(cards, "Latest GitHub Release", self.latest_version_var)
        u3, _ = self._card(cards, "Install Type", self.install_mode_var)
        u1.pack(side="left", fill="both", expand=True, padx=(0, 8))
        u2.pack(side="left", fill="both", expand=True, padx=4)
        u3.pack(side="left", fill="both", expand=True, padx=(8, 0))

        action_row = ttk.Frame(self.updates_tab)
        action_row.pack(fill="x", pady=(0, 10))
        self.check_update_button = ttk.Button(action_row, text="Check for updates", command=self._check_updates)
        self.check_update_button.pack(side="left")
        self.install_update_button = ttk.Button(
            action_row,
            text="Download & install verified update",
            style="Accent.TButton",
            command=self._install_update,
            state="disabled",
        )
        self.install_update_button.pack(side="left", padx=8)
        ttk.Button(action_row, text="Open Releases Hub", command=lambda: webbrowser.open(PAGES_URL)).pack(side="right")
        ttk.Button(action_row, text="Open GitHub Releases", command=lambda: webbrowser.open(RELEASES_PAGE_URL)).pack(side="right", padx=(0, 8))

        self.update_status_var = tk.StringVar(value="Checking GitHub Releases and SHA-256 checksums...")
        ttk.Label(self.updates_tab, textvariable=self.update_status_var, wraplength=840).pack(anchor="w", pady=(0, 10))

        notes_box = ttk.LabelFrame(self.updates_tab, text="Release Notes & SHA-256 Manifest", padding=12)
        notes_box.pack(fill="both", expand=True)
        self.update_details = tk.Text(notes_box, wrap="word", height=14, state="disabled", font=("Consolas", 9), relief="flat", bg="#ffffff")
        self.update_details.pack(fill="both", expand=True)

    def _set_card_tone(self, label: ttk.Label, tone: str) -> None:
        label.configure(foreground=self.TONE_COLORS.get(tone, self.TONE_COLORS["neutral"]))

    def _set_badge(self, key: str, done: bool) -> None:
        badge = self._step_badges.get(key)
        if not badge:
            return
        if done:
            badge.configure(text="DONE", background="#dcfce7", foreground="#166534")
        else:
            badge.configure(text="TODO", background="#fef3c7", foreground="#92400e")

    def _set_update_details(self, text: str) -> None:
        self.update_details.configure(state="normal")
        self.update_details.delete("1.0", "end")
        self.update_details.insert("1.0", text)
        self.update_details.configure(state="disabled")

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
        # Stop every agent (including one started by the sign-in task) so the
        # executable can be swapped and no old-version agent keeps running.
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
        dialog = UpdateProgressDialog(self.root, result, asset, on_restart=self._finish_update_and_exit)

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
                relaunch = ["--config", str(self.config_path)] if self.config_path else []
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
        self._agent_lock_held = bool(snapshot.get("lock_held"))
        self._agent_heartbeat = snapshot.get("heartbeat")
        self._refresh_storage()
        self._refresh_agent_status()
        if "records_error" in snapshot:
            self.event_count_var.set(f"Could not read evidence records: {snapshot['records_error']}")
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
            self.rules_status_var.set("Saved! Restart the agent if it is running to apply new timings.")
            self.top_status.set("Rules & camera settings saved")
            self._update_overview()
        except Exception as exc:
            messagebox.showerror("Invalid settings", str(exc), parent=self.root)

    def _update_overview(self) -> None:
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

        self._set_badge("vault", status.available)
        self._set_badge("camera", self.config.camera.enabled)
        self._set_badge("agent", running)
        self._set_badge("protection", prot_done)

        if status.available:
            self.top_status.set(f"USB Vault Ready ({status.free_mb:.0f} MB free)" if status.free_mb is not None else "USB Vault Ready")
        else:
            self.top_status.set("USB Vault not connected")

        agent_state = "Agent running" if running else "Agent stopped"
        vault_state = "USB vault ready" if status.available else "Local queue active"
        self.sidebar_status_var.set(f"{agent_state}\n{vault_state}")

        system = platform.system()
        triggers_text = ", ".join(friendly_event_name(t) for t in self.config.camera.capture_on) or "None"
        self.coverage_var.set(
            f"Host OS: {system}  |  Photo triggers: {triggers_text}  |  Photo cooldown: {self.config.agent.capture_cooldown_seconds}s  |  Quiet hours: {self.config.agent.off_hours_start} to {self.config.agent.off_hours_end}"
        )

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
        self.start_button.configure(state="disabled" if running else "normal")
        self.stop_button.configure(state="normal" if running else "disabled")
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
            message = "Agent is stopped. Click 'Start agent' to begin monitoring this session, or click 'Auto-start at sign-in' on Windows."
        warnings = self._agent_warnings() if running else {}
        if warnings:
            message += "\n\nWarning: " + " | ".join(f"{name}: {text}" for name, text in warnings.items())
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
        self.stop_button.configure(state="disabled")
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

    def _render_events(self) -> None:
        if not hasattr(self, "events_tree"):
            return
        records = self._last_records
        selected_filter_label = self.event_filter_var.get() if hasattr(self, "event_filter_var") else "All Events"
        event_filter = self._filter_map.get(selected_filter_label, "ALL")
        date_filter = self.date_filter_var.get().strip() if hasattr(self, "date_filter_var") else ""
        if date_filter:
            try:
                datetime.strptime(date_filter, "%Y-%m-%d")
            except ValueError:
                self.event_count_var.set("Date filter must be YYYY-MM-DD")
                return
        previous_selection = self.events_tree.selection()
        wanted = self._select_after_refresh or (previous_selection[0] if previous_selection else None)
        for item in self.events_tree.get_children():
            self.events_tree.delete(item)
        self._events_by_id = {}
        shown = 0
        for record in records:
            event_type = str(record.get("event_type", "UNKNOWN"))
            timestamp = str(record.get("timestamp", ""))
            if event_filter != "ALL" and event_type != event_filter:
                continue
            if date_filter and not timestamp.startswith(date_filter):
                continue
            event_id = str(record.get("event_id") or f"row-{shown}")
            if event_id in self._events_by_id:
                continue
            self._events_by_id[event_id] = record
            self.events_tree.insert("", "end", iid=event_id, values=(
                timestamp.replace("T", " ").replace("Z", " UTC"),
                friendly_event_name(event_type),
                record.get("username") or "-",
                friendly_camera_status(record.get("camera_status")),
                friendly_risk_flags(record.get("risk_flags")),
            ))
            shown += 1
        if wanted and wanted in self._events_by_id:
            self.events_tree.selection_set(wanted)
            if wanted == self._select_after_refresh:
                self.events_tree.see(wanted)
                self._on_select_event()
            self._select_after_refresh = None
        if shown == 0:
            self.event_count_var.set("No matching events yet. Click 'Send Test Alert' to verify logging.")
        else:
            self.event_count_var.set(f"Showing {shown} event(s). Saved on USB vault when connected, otherwise queued locally.")

    def _clear_filters(self) -> None:
        self.event_filter_var.set("All Events")
        self.date_filter_var.set("")
        self._render_events()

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
            self.event_detail.configure(font=("Consolas", 9))
        else:
            text = format_event_summary(record)
            self.event_detail.configure(font=("Segoe UI", 9))
        self.event_detail.configure(state="normal")
        self.event_detail.delete("1.0", "end")
        self.event_detail.insert("1.0", text)
        self.event_detail.configure(state="disabled")
        self._show_preview(record)

    def _show_preview(self, record: dict[str, Any]) -> None:
        path = self.storage.resolve_capture(record.get("file_path"))
        if not path:
            self.preview_label.configure(text="No photo saved\nfor this event.", image="")
            self._preview_image = None
            return
        try:
            from PIL import Image, ImageTk  # type: ignore[import-not-found]

            image = Image.open(path)
            image.thumbnail((240, 155))
            self._preview_image = ImageTk.PhotoImage(image)
            self.preview_label.configure(image=self._preview_image, text="")
        except ImportError:
            self.preview_label.configure(text=f"Photo saved:\n{path.name}\nClick 'Open selected photo' to view.", image="")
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
        self._open_path(path)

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
            self.candidate_var.set("No external USB drives detected - plug one in and click Rescan")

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
                f"READY - {status.reason}\nDrive: {status.mount_path}{free}\nVault folder: {status.vault_path}\nLabel: {status.label or 'not reported'}  |  ID: {status.uuid or 'not reported'}"
            )
            self.storage_status_label.configure(foreground="#15803d")
        else:
            self.storage_status_var.set(
                f"NOT CONNECTED - {status.reason}\nEvents are safely queued locally at: {self.storage.pending_path}\nPhotos are skipped while disconnected unless local fallback is turned on in Rules & Camera."
            )
            self.storage_status_label.configure(foreground="#b45309")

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
        self.top_status.set("Testing webcam...")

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
        if profile is not None:
            self.profile = profile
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
            if os.name == "nt" and hasattr(self, "relaunch_admin_button"):
                self.relaunch_admin_button.configure(state="disabled" if profile.administrator else "normal")
        else:
            self.profile = None
            self.bitlocker_button.configure(state="disabled")
            self.protection_next_var.set("Hardware checks failed; BitLocker setup stays disabled until checks succeed.")
            report = f"Could not inspect this laptop: {error}"
        self.protection_report.configure(state="normal")
        self.protection_report.delete("1.0", "end")
        self.protection_report.insert("1.0", report)
        self.protection_report.configure(state="disabled")
        self._update_overview()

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

    def _on_close(self) -> None:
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
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        raise RuntimeError(f"Tkinter could not start a desktop display: {exc}") from exc
    TripWireApp(root, config_path)
    root.mainloop()

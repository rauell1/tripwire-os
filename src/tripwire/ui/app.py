"""Practical Tkinter control center for the TripWire agent, vault and hardening checks."""

from __future__ import annotations

import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import threading
import tkinter as tk
import webbrowser
from datetime import datetime
from importlib import resources
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from .. import __version__
from ..config import AppConfig, default_state_dir, load_config, save_config
from ..core.camera import CameraCapture
from ..core.updater import (
    PAGES_URL,
    RELEASES_PAGE_URL,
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
from ..storage.volume import candidate_mounts


class TripWireApp:
    """Desktop UI. Camera use and encryption changes are always explicit actions."""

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

        self.root.title(f"TripWire OS · {__version__}")
        self.root.geometry("1080x760")
        self.root.minsize(880, 620)
        self._configure_style()
        self._build_shell()
        self._refresh_all()
        self.root.after(5000, self._periodic_refresh)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        self.root.configure(bg="#f2f5f8")
        style.configure("TFrame", background="#f2f5f8")
        style.configure("Card.TFrame", background="#ffffff", relief="solid", borderwidth=1)
        style.configure("TLabel", background="#f2f5f8", foreground="#152536", font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 21, "bold"), foreground="#102a43")
        style.configure("Sub.TLabel", foreground="#536878", font=("Segoe UI", 10))
        style.configure("CardTitle.TLabel", background="#ffffff", foreground="#1e4058", font=("Segoe UI", 10, "bold"))
        style.configure("CardValue.TLabel", background="#ffffff", foreground="#102a43", font=("Segoe UI", 13, "bold"))
        style.configure("TButton", padding=(10, 6), font=("Segoe UI", 9))
        style.configure("Accent.TButton", background="#176b87", foreground="#ffffff", font=("Segoe UI", 9, "bold"))
        style.map("Accent.TButton", background=[("active", "#0f526c")])
        style.configure("Treeview", rowheight=26, font=("Segoe UI", 9), background="#ffffff", fieldbackground="#ffffff")
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        style.configure("TNotebook", background="#f2f5f8", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(16, 9), font=("Segoe UI", 9, "bold"))
        style.configure("TLabelframe", background="#f2f5f8")
        style.configure("TLabelframe.Label", background="#f2f5f8", font=("Segoe UI", 10, "bold"), foreground="#176b87")

    def _build_shell(self) -> None:
        header = ttk.Frame(self.root, padding=(24, 18, 24, 8))
        header.pack(fill="x")
        brand = ttk.Frame(header)
        brand.pack(side="left", fill="x", expand=True)
        ttk.Label(brand, text="TripWire OS", style="Title.TLabel").pack(anchor="w")
        ttk.Label(brand, text="Laptop intrusion detection · evidence vault · physical hardening", style="Sub.TLabel").pack(anchor="w", pady=(2, 0))
        self.top_status = tk.StringVar(value="Checking host and vault…")
        ttk.Label(header, textvariable=self.top_status, font=("Segoe UI", 9, "bold"), foreground="#176b87").pack(side="right", padx=(10, 0))

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=20, pady=(8, 18))
        self.overview_tab = ttk.Frame(self.notebook, padding=18)
        self.evidence_tab = ttk.Frame(self.notebook, padding=14)
        self.storage_tab = ttk.Frame(self.notebook, padding=18)
        self.protection_tab = ttk.Frame(self.notebook, padding=18)
        self.updates_tab = ttk.Frame(self.notebook, padding=18)
        self.notebook.add(self.overview_tab, text="Overview")
        self.notebook.add(self.evidence_tab, text="Evidence")
        self.notebook.add(self.storage_tab, text="Storage")
        self.notebook.add(self.protection_tab, text="Protection")
        self.notebook.add(self.updates_tab, text="Updates")
        self._build_overview()
        self._build_evidence()
        self._build_storage()
        self._build_protection()
        self._build_updates()

    @staticmethod
    def _card(parent: ttk.Frame, title: str, value_var: tk.StringVar) -> ttk.Frame:
        card = ttk.Frame(parent, style="Card.TFrame", padding=16)
        ttk.Label(card, text=title.upper(), style="CardTitle.TLabel").pack(anchor="w")
        ttk.Label(card, textvariable=value_var, style="CardValue.TLabel", wraplength=260).pack(anchor="w", pady=(8, 3))
        return card

    def _build_overview(self) -> None:
        cards = ttk.Frame(self.overview_tab)
        cards.pack(fill="x", pady=(0, 14))
        self.agent_card_var = tk.StringVar(value="Not running")
        self.vault_card_var = tk.StringVar(value="Not configured")
        self.camera_card_var = tk.StringVar(value="Off by default")
        self._card(cards, "Agent", self.agent_card_var).pack(side="left", fill="both", expand=True, padx=(0, 10))
        self._card(cards, "Evidence vault", self.vault_card_var).pack(side="left", fill="both", expand=True, padx=5)
        self._card(cards, "Camera", self.camera_card_var).pack(side="left", fill="both", expand=True, padx=(10, 0))

        agent_box = ttk.LabelFrame(self.overview_tab, text="Monitoring agent", padding=14)
        agent_box.pack(fill="x", pady=(0, 12))
        self.agent_status_var = tk.StringVar(value="Agent process is stopped.")
        ttk.Label(agent_box, textvariable=self.agent_status_var, wraplength=900).pack(anchor="w", pady=(0, 10))
        button_row = ttk.Frame(agent_box)
        button_row.pack(anchor="w")
        self.start_button = ttk.Button(button_row, text="Start agent", style="Accent.TButton", command=self._start_agent)
        self.start_button.pack(side="left", padx=(0, 8))
        self.stop_button = ttk.Button(button_row, text="Stop agent", command=self._stop_agent, state="disabled")
        self.stop_button.pack(side="left", padx=8)
        self.task_install_button = ttk.Button(button_row, text="Run at sign-in…", command=self._install_task)
        self.task_install_button.pack(side="left", padx=8)
        self.task_verify_button = ttk.Button(button_row, text="Verify task", command=self._verify_task)
        self.task_verify_button.pack(side="left", padx=8)
        self.task_remove_button = ttk.Button(button_row, text="Remove task…", command=self._remove_task)
        self.task_remove_button.pack(side="left", padx=8)
        self.agent_log_var = tk.StringVar(value="Agent output/health will appear here after startup.")
        ttk.Label(agent_box, textvariable=self.agent_log_var, style="Sub.TLabel", wraplength=920, justify="left").pack(anchor="w", pady=(10, 4))
        ttk.Button(agent_box, text="Open agent log", command=self._open_agent_log).pack(anchor="w")
        if os.name != "nt":
            for button in (self.task_install_button, self.task_verify_button, self.task_remove_button):
                button.configure(state="disabled")

        privacy = ttk.LabelFrame(self.overview_tab, text="Camera privacy & capture", padding=14)
        privacy.pack(fill="x", pady=(0, 12))
        self.camera_enabled_var = tk.BooleanVar(value=self.config.camera.enabled)
        ttk.Checkbutton(privacy, text="Enable opt-in webcam capture for configured event types", variable=self.camera_enabled_var,
                       command=self._save_camera_setting).pack(anchor="w")
        ttk.Label(privacy, text="Camera is off by default. Capture requires OpenCV, OS permission, a user session, and a verified external vault (unless local fallback is explicitly enabled). Historical events discovered before the agent starts are logged but not photographed later; this user-session agent does not cover pre-logon startup.",
                  wraplength=940, style="Sub.TLabel").pack(anchor="w", pady=(5, 10))
        ttk.Button(privacy, text="Test webcam (writes one test image)", command=self._test_camera).pack(anchor="w")

        bottom = ttk.Frame(self.overview_tab)
        bottom.pack(fill="both", expand=True)
        notes = ttk.LabelFrame(bottom, text="Coverage and health", padding=14)
        notes.pack(fill="both", expand=True)
        self.coverage_var = tk.StringVar(value="")
        ttk.Label(notes, textvariable=self.coverage_var, justify="left", wraplength=950).pack(anchor="w")
        ttk.Label(notes, text="TripWire is a local-first detector, not a guarantee of clean access. Missing OS audit permissions or disabled auditing can leave gaps.",
                  foreground="#8a4b08", wraplength=950).pack(anchor="w", pady=(12, 0))

    def _build_evidence(self) -> None:
        filter_row = ttk.Frame(self.evidence_tab)
        filter_row.pack(fill="x", pady=(0, 10))
        ttk.Label(filter_row, text="Event type").pack(side="left")
        self.event_filter_var = tk.StringVar(value="All")
        self.event_filter = ttk.Combobox(filter_row, textvariable=self.event_filter_var, state="readonly", width=25,
                                         values=["All", "LOGIN_FAILED", "EVENT_BURST_SUMMARY", "LOGIN_SUCCEEDED", "SESSION_UNLOCKED", "SESSION_LOCKED", "USB_STORAGE_CONNECTED", "USB_STORAGE_DISCONNECTED"])
        self.event_filter.pack(side="left", padx=(8, 18))
        self.event_filter.bind("<<ComboboxSelected>>", lambda _event: self._refresh_events())
        ttk.Label(filter_row, text="Date (YYYY-MM-DD)").pack(side="left")
        self.date_filter_var = tk.StringVar(value="")
        date_entry = ttk.Entry(filter_row, textvariable=self.date_filter_var, width=16)
        date_entry.pack(side="left", padx=8)
        date_entry.bind("<Return>", lambda _event: self._refresh_events())
        ttk.Button(filter_row, text="Filter", command=self._refresh_events).pack(side="left", padx=4)
        ttk.Button(filter_row, text="Clear", command=self._clear_filters).pack(side="left", padx=4)
        ttk.Button(filter_row, text="Open vault folder", command=self._open_vault).pack(side="right")

        table_frame = ttk.Frame(self.evidence_tab)
        table_frame.pack(fill="both", expand=True)
        columns = ("timestamp", "event_type", "username", "camera", "risk")
        self.events_tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse", height=13)
        headings = {"timestamp": "Timestamp (UTC)", "event_type": "Event", "username": "User", "camera": "Camera", "risk": "Risk flags"}
        widths = {"timestamp": 190, "event_type": 190, "username": 130, "camera": 150, "risk": 240}
        for column in columns:
            self.events_tree.heading(column, text=headings[column])
            self.events_tree.column(column, width=widths[column], stretch=column in {"risk", "event_type"})
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.events_tree.yview)
        self.events_tree.configure(yscrollcommand=scroll.set)
        self.events_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.events_tree.bind("<<TreeviewSelect>>", self._on_select_event)

        details_frame = ttk.LabelFrame(self.evidence_tab, text="Selected event & evidence", padding=10)
        details_frame.pack(fill="x", pady=(10, 0))
        content = ttk.Frame(details_frame)
        content.pack(fill="x")
        self.event_detail = tk.Text(content, height=7, wrap="word", state="disabled", font=("Consolas", 9), relief="flat", bg="#ffffff")
        self.event_detail.pack(side="left", fill="both", expand=True, padx=(0, 12))
        self.preview_label = ttk.Label(content, text="Select an event with a capture to preview it.", width=30, anchor="center", relief="solid")
        self.preview_label.pack(side="right", fill="y", ipadx=8, ipady=8)
        detail_buttons = ttk.Frame(details_frame)
        detail_buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(detail_buttons, text="Open selected image", command=self._open_selected_capture).pack(side="left")
        ttk.Button(detail_buttons, text="Refresh", command=self._refresh_events).pack(side="left", padx=8)
        self.event_count_var = tk.StringVar(value="No events loaded")
        ttk.Label(detail_buttons, textvariable=self.event_count_var, style="Sub.TLabel").pack(side="right")

    def _build_storage(self) -> None:
        intro = ttk.Label(self.storage_tab, text="Choose a mounted external volume root, not the TripWire_Vault subfolder. Identity checks prevent silent writes to an unplugged or wrong disk. Evidence files are not encrypted by TripWire; use an encrypted volume for sensitive images/logs.",
                          style="Sub.TLabel", wraplength=940)
        intro.pack(anchor="w", pady=(0, 14))
        form = ttk.LabelFrame(self.storage_tab, text="External volume", padding=14)
        form.pack(fill="x")
        self.mount_path_var = tk.StringVar(value=self.config.storage.mount_path or "")
        self.label_var = tk.StringVar(value=self.config.storage.expected_label or "")
        self.uuid_var = tk.StringVar(value=self.config.storage.expected_uuid or "")
        self.unverified_var = tk.BooleanVar(value=self.config.storage.allow_unverified_mount)
        ttk.Label(form, text="Mount root").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=5)
        ttk.Entry(form, textvariable=self.mount_path_var, width=68).grid(row=0, column=1, sticky="ew", pady=5)
        ttk.Button(form, text="Browse…", command=self._browse_mount).grid(row=0, column=2, padx=(8, 0), pady=5)
        ttk.Label(form, text="Expected volume label").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=5)
        ttk.Entry(form, textvariable=self.label_var, width=40).grid(row=1, column=1, sticky="w", pady=5)
        ttk.Label(form, text="Expected volume UUID/serial").grid(row=2, column=0, sticky="w", padx=(0, 8), pady=5)
        ttk.Entry(form, textvariable=self.uuid_var, width=40).grid(row=2, column=1, sticky="w", pady=5)
        ttk.Checkbutton(form, text="Allow an unverified mounted volume (advanced; identity check is bypassed)", variable=self.unverified_var).grid(row=3, column=1, sticky="w", pady=(5, 8))
        form.columnconfigure(1, weight=1)

        detected = ttk.LabelFrame(self.storage_tab, text="Detected candidate volumes", padding=14)
        detected.pack(fill="x", pady=(12, 0))
        self.candidate_var = tk.StringVar(value="")
        self.candidate_combo = ttk.Combobox(detected, textvariable=self.candidate_var, state="readonly", width=86)
        self.candidate_combo.pack(side="left", fill="x", expand=True)
        self.candidate_combo.bind("<<ComboboxSelected>>", self._select_candidate)
        ttk.Button(detected, text="Rescan", command=self._scan_candidates).pack(side="left", padx=(8, 0))

        status_box = ttk.LabelFrame(self.storage_tab, text="Vault status", padding=14)
        status_box.pack(fill="both", expand=True, pady=(12, 0))
        self.storage_status_var = tk.StringVar(value="Not checked")
        ttk.Label(status_box, textvariable=self.storage_status_var, wraplength=900, justify="left").pack(anchor="w")
        row = ttk.Frame(status_box)
        row.pack(anchor="w", pady=(14, 0))
        ttk.Button(row, text="Save storage settings", style="Accent.TButton", command=self._save_storage_settings).pack(side="left")
        ttk.Button(row, text="Write test", command=self._test_storage).pack(side="left", padx=8)
        ttk.Button(row, text="Create / verify vault", command=self._initialize_vault).pack(side="left", padx=8)
        ttk.Button(row, text="Open folder", command=self._open_vault).pack(side="left", padx=8)
        self._scan_candidates()

    def _build_protection(self) -> None:
        intro = ttk.Label(self.protection_tab, text="Read-only device/OS checks first. BitLocker enablement is a separate, elevated, interactive workflow; firmware settings are never changed automatically.",
                          style="Sub.TLabel", wraplength=940)
        intro.pack(anchor="w", pady=(0, 12))
        report_box = ttk.LabelFrame(self.protection_tab, text="Host capability report", padding=12)
        report_box.pack(fill="both", expand=True)
        self.protection_report = tk.Text(report_box, wrap="word", height=17, state="disabled", font=("Consolas", 9), relief="flat", bg="#ffffff")
        self.protection_report.pack(fill="both", expand=True)
        row = ttk.Frame(self.protection_tab)
        row.pack(fill="x", pady=(10, 0))
        ttk.Button(row, text="Refresh read-only checks", command=self._refresh_protection).pack(side="left")
        self.bitlocker_button = ttk.Button(row, text="Guided BitLocker setup…", style="Accent.TButton", command=self._start_bitlocker)
        self.bitlocker_button.pack(side="left", padx=10)
        ttk.Button(row, text="Open manual boot-protection checklist", command=self._show_boot_checklist).pack(side="left", padx=4)
        self.protection_status_var = tk.StringVar(value="")
        ttk.Label(self.protection_tab, textvariable=self.protection_status_var, style="Sub.TLabel", wraplength=900).pack(anchor="w", pady=(9, 0))

    def _build_updates(self) -> None:
        intro = ttk.Label(
            self.updates_tab,
            text="Check GitHub Releases directly from TripWire OS. Every downloaded release asset is verified against its published SHA256SUMS.txt checksum before installation.",
            style="Sub.TLabel",
            wraplength=940,
        )
        intro.pack(anchor="w", pady=(0, 14))

        cards = ttk.Frame(self.updates_tab)
        cards.pack(fill="x", pady=(0, 12))
        self.current_version_var = tk.StringVar(value=f"v{__version__}")
        self.latest_version_var = tk.StringVar(value="Not checked yet")
        self.install_mode_var = tk.StringVar(value="Standalone app (.exe)" if is_frozen_executable() else "Python package")
        self._card(cards, "Installed version", self.current_version_var).pack(side="left", fill="both", expand=True, padx=(0, 10))
        self._card(cards, "Latest GitHub release", self.latest_version_var).pack(side="left", fill="both", expand=True, padx=5)
        self._card(cards, "Install type", self.install_mode_var).pack(side="left", fill="both", expand=True, padx=(10, 0))

        action_row = ttk.Frame(self.updates_tab)
        action_row.pack(fill="x", pady=(0, 10))
        self.check_update_button = ttk.Button(action_row, text="Check for updates", style="Accent.TButton", command=self._check_updates)
        self.check_update_button.pack(side="left")
        self.install_update_button = ttk.Button(action_row, text="Download & install verified update", command=self._install_update, state="disabled")
        self.install_update_button.pack(side="left", padx=8)
        ttk.Button(action_row, text="Open Releases Hub", command=lambda: webbrowser.open(PAGES_URL)).pack(side="right")
        ttk.Button(action_row, text="Open GitHub Releases", command=lambda: webbrowser.open(RELEASES_PAGE_URL)).pack(side="right", padx=(0, 8))

        self.update_status_var = tk.StringVar(value="Click 'Check for updates' to query GitHub Releases and SHA-256 checksums.")
        ttk.Label(self.updates_tab, textvariable=self.update_status_var, wraplength=940).pack(anchor="w", pady=(0, 10))

        notes_box = ttk.LabelFrame(self.updates_tab, text="Release details & SHA-256 verification", padding=12)
        notes_box.pack(fill="both", expand=True)
        self.update_details = tk.Text(notes_box, wrap="word", height=14, state="disabled", font=("Consolas", 9), relief="flat", bg="#ffffff")
        self.update_details.pack(fill="both", expand=True)

    def _set_update_details(self, text: str) -> None:
        self.update_details.configure(state="normal")
        self.update_details.delete("1.0", "end")
        self.update_details.insert("1.0", text)
        self.update_details.configure(state="disabled")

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
                self.root.after(0, lambda: self._on_update_check_done(result, None))
            except UpdateError as exc:
                self.root.after(0, lambda err=exc: self._on_update_check_done(None, str(err)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_update_check_done(self, result: UpdateCheckResult | None, error: str | None) -> None:
        self._update_busy = False
        self.check_update_button.configure(state="normal")
        if error or result is None:
            self._latest_update = None
            self.latest_version_var.set("Check failed")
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
            lines.append(f"Matched asset: {asset.name}")
            lines.append(f"Asset SHA-256: {asset.sha256 or 'not listed in SHA256SUMS.txt'}")
            lines.append("")
        if result.body.strip():
            lines.append("Release notes:")
            lines.append(result.body.strip())
        self._set_update_details("\n".join(lines))

        if result.update_available:
            if asset and asset.sha256:
                self.update_status_var.set(f"Update available: {result.tag_name}. SHA-256 checksum found; ready to download and install.")
                self.install_update_button.configure(state="normal")
            else:
                self.update_status_var.set(f"Update available: {result.tag_name}. Download manually from the Releases Hub (no verified platform asset matched).")
        else:
            self.update_status_var.set(f"Up to date. You are running v{__version__} (latest release is {result.tag_name}).")

    def _install_update(self) -> None:
        if self._update_busy or self._latest_update is None:
            return
        result = self._latest_update
        asset = select_asset_for_platform(result)
        if asset is None or not asset.sha256:
            messagebox.showwarning("Cannot install automatically", "No SHA-256 verified release asset matched this platform. Open the Releases Hub to download manually.", parent=self.root)
            return
        if not messagebox.askyesno(
            "Install verified update",
            f"Download {asset.name} ({result.tag_name}), verify its SHA-256 checksum, and install it now?\n\nExpected SHA-256:\n{asset.sha256}",
            parent=self.root,
        ):
            return
        self._update_busy = True
        self.check_update_button.configure(state="disabled")
        self.install_update_button.configure(state="disabled")
        self.update_status_var.set(f"Downloading and verifying {asset.name}...")

        def worker() -> None:
            try:
                download_dir = self.state_dir / "updates" / result.tag_name
                verified_file = download_and_verify_asset(asset, download_dir)
                relaunch = ["--config", str(self.config_path)] if self.config_path else []
                should_exit, message = apply_update(verified_file, relaunch_args=relaunch)
                self.root.after(0, lambda: self._on_update_install_done(should_exit, message, None))
            except UpdateError as exc:
                self.root.after(0, lambda err=exc: self._on_update_install_done(False, "", str(err)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_update_install_done(self, should_exit: bool, message: str, error: str | None) -> None:
        self._update_busy = False
        self.check_update_button.configure(state="normal")
        if error:
            self.update_status_var.set(f"Update failed: {error}")
            messagebox.showerror("Update failed", error, parent=self.root)
            return
        self.update_status_var.set(message)
        messagebox.showinfo("Update ready", message, parent=self.root)
        if should_exit:
            if self.agent_process is not None and self.agent_process.poll() is None:
                self._stop_agent()
            self.root.destroy()

    def _refresh_all(self) -> None:
        self._refresh_storage()
        self._refresh_agent_status()
        self._refresh_events()
        self._refresh_protection()
        self._update_overview()

    def _periodic_refresh(self) -> None:
        if not self.root.winfo_exists():
            return
        self._refresh_storage()
        self._refresh_agent_status()
        self._refresh_events()
        self._update_overview()
        self.root.after(5000, self._periodic_refresh)

    def _save_config(self) -> None:
        self.config.validate()
        self.config_path = save_config(self.config, self.config_path)
        self.storage = VaultStorage(self.config.storage, self.state_dir)

    def _save_camera_setting(self) -> None:
        previous = self.config.camera.enabled
        self.config.camera.enabled = bool(self.camera_enabled_var.get())
        try:
            self._save_config()
            self.camera_card_var.set("Enabled · opt-in" if self.config.camera.enabled else "Off by default")
            self.top_status.set("Settings saved")
        except Exception as exc:
            self.config.camera.enabled = previous
            self.camera_enabled_var.set(previous)
            messagebox.showerror("Could not save", str(exc), parent=self.root)

    def _update_overview(self) -> None:
        running = self.agent_process is not None and self.agent_process.poll() is None
        self.agent_card_var.set("Running in this session" if running else "Stopped in this session")
        status = self.storage.status()
        self.vault_card_var.set("Ready" if status.available else "Not ready")
        self.camera_card_var.set("Enabled · opt-in" if self.config.camera.enabled else "Off by default")
        if not running:
            self.agent_status_var.set("Agent process is stopped. Start it here, or install the explicit current-user run-at-sign-in task on Windows.")
        if status.available:
            self.top_status.set(f"Vault ready · {status.free_mb:.0f} MB free" if status.free_mb is not None else "Vault ready")
        else:
            self.top_status.set("External vault not ready · metadata queues locally")
        system = platform.system()
        if system == "Windows":
            monitors = "Windows Security log (4625/4624/4800/4801) and USB disk inventory"
        elif system == "Linux":
            monitors = "auth/SSH log patterns, sysfs USB/removable disk inventory, and external mount changes (coverage depends on distro logs/permissions)"
        elif system == "Darwin":
            monitors = "external mount changes; local logon/unlock events are not yet monitored"
        else:
            monitors = "no native detector adapter is available"
        self.coverage_var.set(f"Detected host: {system} · {monitors}.\nConfig: {self.config_path or 'default per-user path'}\nCapture triggers: {', '.join(self.config.camera.capture_on) or 'none'} · capture cooldown {self.config.agent.capture_cooldown_seconds}s · failed-event coalescing {self.config.agent.event_log_cooldown_seconds}s.")

    def _refresh_agent_status(self) -> None:
        if self.agent_process is not None and self.agent_process.poll() is not None:
            code = self.agent_process.returncode
            self.agent_process = None
            self.start_button.configure(state="normal")
            self.stop_button.configure(state="disabled")
            self.agent_status_var.set(f"Agent exited (code {code}). Check the local agent log for detector permissions/errors.")
        elif self.agent_process is not None:
            self.start_button.configure(state="disabled")
            self.stop_button.configure(state="normal")
            self.agent_status_var.set(f"Agent is running (PID {self.agent_process.pid}) in this interactive session.")
        self._refresh_agent_log()
        self._update_overview()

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
        self.agent_log_var.set("\n\n".join(snippets) if snippets else "Agent output/health will appear here after startup.")

    def _open_agent_log(self) -> None:
        log_path = self.state_dir / "agent.log"
        if not log_path.exists():
            log_path = self.state_dir / "agent-console.log"
        if not log_path.exists():
            messagebox.showinfo("No agent log", "Start the agent first; its logs are stored in the local TripWire state directory.", parent=self.root)
            return
        self._open_path(log_path)

    def _start_agent(self) -> None:
        if self.agent_process is not None and self.agent_process.poll() is None:
            return
        try:
            self._save_config()
            self.state_dir.mkdir(parents=True, exist_ok=True)
            log_path = self.state_dir / "agent-console.log"
            self.agent_log_handle = log_path.open("a", encoding="utf-8")
            env = os.environ.copy()
            if is_frozen_executable():
                command = [sys.executable, "agent", "--config", str(self.config_path)] if self.config_path else [sys.executable, "agent"]
            else:
                source_root = Path(__file__).resolve().parents[2]
                previous = env.get("PYTHONPATH", "")
                env["PYTHONPATH"] = str(source_root) + (os.pathsep + previous if previous else "")
                command = [sys.executable, "-m", "tripwire", "agent", "--config", str(self.config_path)] if self.config_path else [sys.executable, "-m", "tripwire", "agent"]
            flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            # Keep output local to the current user's state directory, not the evidence vault.
            self.agent_process = subprocess.Popen(command, stdout=self.agent_log_handle, stderr=subprocess.STDOUT,
                                                  stdin=subprocess.DEVNULL, env=env, creationflags=flags)
            self.start_button.configure(state="disabled")
            self.stop_button.configure(state="normal")
            self._refresh_agent_status()
        except (OSError, ValueError) as exc:
            messagebox.showerror("Could not start agent", str(exc), parent=self.root)

    def _stop_agent(self) -> None:
        if self.agent_process is None or self.agent_process.poll() is not None:
            return
        try:
            if os.name == "nt" and hasattr(signal, "CTRL_BREAK_EVENT"):
                try:
                    self.agent_process.send_signal(signal.CTRL_BREAK_EVENT)
                except OSError:
                    self.agent_process.terminate()
            else:
                self.agent_process.terminate()
        except OSError as exc:
            messagebox.showerror("Could not stop agent", str(exc), parent=self.root)
        self.root.after(700, self._refresh_agent_status)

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
            result = subprocess.run(["schtasks.exe", "/Query", "/TN", "TripWireAgent", "/FO", "LIST"],
                                    capture_output=True, text=True, timeout=10, check=False)
            text = result.stdout.strip() or result.stderr.strip() or "Task not found."
            messagebox.showinfo("Scheduled task status", text, parent=self.root)
        except (OSError, subprocess.TimeoutExpired) as exc:
            messagebox.showerror("Task query failed", str(exc), parent=self.root)

    def _refresh_events(self) -> None:
        if not hasattr(self, "events_tree"):
            return
        try:
            records = self.storage.recent_records(limit=500)
        except Exception as exc:
            self.event_count_var.set(f"Could not read evidence records: {exc}")
            return
        event_filter = self.event_filter_var.get() if hasattr(self, "event_filter_var") else "All"
        date_filter = self.date_filter_var.get().strip() if hasattr(self, "date_filter_var") else ""
        if date_filter:
            try:
                datetime.strptime(date_filter, "%Y-%m-%d")
            except ValueError:
                self.event_count_var.set("Date filter must be YYYY-MM-DD")
                return
        for item in self.events_tree.get_children():
            self.events_tree.delete(item)
        self._events_by_id = {}
        shown = 0
        for record in records:
            event_type = str(record.get("event_type", "UNKNOWN"))
            timestamp = str(record.get("timestamp", ""))
            if event_filter != "All" and event_type != event_filter:
                continue
            if date_filter and not timestamp.startswith(date_filter):
                continue
            event_id = str(record.get("event_id") or f"row-{shown}")
            self._events_by_id[event_id] = record
            self.events_tree.insert("", "end", iid=event_id, values=(
                timestamp.replace("T", " ").replace("Z", " UTC"), event_type,
                record.get("username") or "-", record.get("camera_status") or "-",
                ", ".join(record.get("risk_flags") or []) or "-",
            ))
            shown += 1
        self.event_count_var.set(f"Showing {shown} event(s); evidence on external storage when available, otherwise queued locally.")

    def _clear_filters(self) -> None:
        self.event_filter_var.set("All")
        self.date_filter_var.set("")
        self._refresh_events()

    def _on_select_event(self, _event=None) -> None:
        selection = self.events_tree.selection()
        if not selection:
            return
        record = self._events_by_id.get(selection[0])
        if not record:
            return
        self.event_detail.configure(state="normal")
        self.event_detail.delete("1.0", "end")
        self.event_detail.insert("1.0", json.dumps(record, indent=2, ensure_ascii=False, default=str))
        self.event_detail.configure(state="disabled")
        self._show_preview(record)

    def _show_preview(self, record: dict[str, Any]) -> None:
        path = self.storage.resolve_capture(record.get("file_path"))
        if not path:
            self.preview_label.configure(text="No capture file for this event.", image="")
            self._preview_image = None
            return
        try:
            from PIL import Image, ImageTk  # type: ignore[import-not-found]

            image = Image.open(path)
            image.thumbnail((240, 150))
            self._preview_image = ImageTk.PhotoImage(image)
            self.preview_label.configure(image=self._preview_image, text="")
        except ImportError:
            self.preview_label.configure(text=f"Image saved:\n{path.name}\nInstall the 'preview' extra to preview here.", image="")
            self._preview_image = None
        except Exception as exc:
            self.preview_label.configure(text=f"Could not preview image:\n{exc}", image="")
            self._preview_image = None

    def _selected_record(self) -> dict[str, Any] | None:
        selection = self.events_tree.selection()
        return self._events_by_id.get(selection[0]) if selection else None

    def _open_selected_capture(self) -> None:
        record = self._selected_record()
        path = self.storage.resolve_capture(record.get("file_path") if record else None)
        if not path:
            messagebox.showinfo("No evidence image", "The selected event has no currently available image.", parent=self.root)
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
        selected = filedialog.askdirectory(title="Select mounted external volume root", initialdir=initial, parent=self.root)
        if selected:
            self.mount_path_var.set(selected)

    def _scan_candidates(self) -> None:
        try:
            candidates = candidate_mounts()
        except Exception:
            candidates = []
        self._candidate_items = candidates
        self.candidate_combo["values"] = [
            f"{item.get('mount_path')}  ·  {item.get('label') or 'no label'}  ·  {item.get('kind') or 'volume'}"
            for item in candidates
        ]
        if not candidates:
            self.candidate_var.set("No external-volume candidates detected")

    def _select_candidate(self, _event=None) -> None:
        selection = self.candidate_combo.current()
        if selection < 0 or selection >= len(getattr(self, "_candidate_items", [])):
            return
        candidate = self._candidate_items[selection]
        self.mount_path_var.set(candidate.get("mount_path", ""))
        self.label_var.set(candidate.get("label", ""))
        self.uuid_var.set(candidate.get("uuid", ""))

    def _save_storage_settings(self) -> None:
        self.config.storage.mount_path = self.mount_path_var.get().strip() or None
        self.config.storage.expected_label = self.label_var.get().strip() or None
        self.config.storage.expected_uuid = self.uuid_var.get().strip() or None
        self.config.storage.allow_unverified_mount = bool(self.unverified_var.get())
        try:
            self._save_config()
            self._refresh_storage()
            messagebox.showinfo("Storage settings saved", "Volume identity settings saved. The vault has not been initialized yet.", parent=self.root)
        except Exception as exc:
            messagebox.showerror("Could not save storage settings", str(exc), parent=self.root)

    def _refresh_storage(self) -> None:
        if not hasattr(self, "storage_status_var"):
            return
        status = self.storage.status()
        if status.available:
            free = f" · {status.free_mb:.1f} MB free" if status.free_mb is not None else ""
            self.storage_status_var.set(f"READY - {status.reason}\nMount: {status.mount_path}\nVault: {status.vault_path}{free}\nLabel: {status.label or 'not reported'} · ID: {status.uuid or 'not reported'}")
        else:
            self.storage_status_var.set(f"NOT READY - {status.reason}\nQueued event metadata: {self.storage.pending_path}\nNo image is captured locally unless that option is explicitly enabled.")

    def _test_storage(self) -> None:
        status = self.storage.status()
        if not status.available:
            messagebox.showwarning("Volume not ready", status.reason, parent=self.root)
            return
        ok, message = self.storage.test_write()
        if ok:
            messagebox.showinfo("Write test passed", message, parent=self.root)
        else:
            messagebox.showerror("Write test failed", message, parent=self.root)

    def _initialize_vault(self) -> None:
        status = self.storage.initialize()
        if status.available:
            messagebox.showinfo("Vault ready", f"Created/verified:\n{status.vault_path}", parent=self.root)
        else:
            messagebox.showerror("Could not initialize vault", status.reason, parent=self.root)
        self._refresh_storage()
        self._update_overview()

    def _test_camera(self) -> None:
        status = self.storage.status()
        if not status.available and not self.config.camera.allow_capture_without_external_storage:
            messagebox.showwarning("External vault required", "Connect and verify the configured external volume before a camera test. No test image was taken.", parent=self.root)
            return
        if not messagebox.askyesno("Camera privacy check", "This will access the webcam once and write a test image. Ensure camera permission/consent is in place and the OS camera indicator remains visible. Continue?", parent=self.root):
            return
        event_id = f"test-{datetime.now().strftime('%Y%m%d%H%M%S')}"
        target, logical = self.storage.capture_target(event_id, self.config.camera.allow_capture_without_external_storage)
        if target is None:
            messagebox.showerror("No image destination", "No safe image destination is available.", parent=self.root)
            return
        result = CameraCapture().capture(target, self.config.camera.device_index, writer=self.storage.write_capture)
        event = TripWireEvent("TEST_CAMERA_CAPTURE", source="TripWire desktop camera test", details={"synthetic": True})
        event.camera_status = result.status
        if result.success:
            event.file_path = logical
        else:
            try:
                self.storage.remove_capture(target)
            except OSError:
                pass
        saved, storage_message = self.storage.record_event(event)
        if result.success:
            messagebox.showinfo("Camera test complete", f"Image saved: {logical}\nEvent record: {'saved to vault' if saved else 'queued locally'}\n{storage_message}", parent=self.root)
        else:
            messagebox.showwarning("Camera test unavailable", f"{result.message or result.status}\nThe test attempt was logged.", parent=self.root)
        self._refresh_events()

    def _refresh_protection(self) -> None:
        try:
            self.profile = inspect_host()
            report = self.profile.summary()
            can_enable = (
                self.profile.os_name == "Windows"
                and self.profile.bitlocker_supported is True
                and self.profile.tpm_present is True
                and self.profile.tpm_ready is True
                and (self.profile.bitlocker_state or "").casefold() == "fullydecrypted"
                and (self.profile.bitlocker_protection or "").casefold() != "on"
            )
            self.bitlocker_button.configure(state="normal" if can_enable else "disabled")
            if self.profile.os_name != "Windows":
                status = "BitLocker setup is Windows-only; use the OS-specific guidance above."
            elif can_enable:
                status = "Read-only pre-flight is ready. The elevated helper performs fresh checks and still requires two typed confirmations."
            else:
                status = "BitLocker setup is disabled until edition/cmdlet, TPM, and fully-decrypted system-volume checks all pass. Unknown checks are not treated as safe."
            self.protection_status_var.set(status)
        except Exception as exc:
            self.profile = None
            if hasattr(self, "bitlocker_button"):
                self.bitlocker_button.configure(state="disabled")
            if hasattr(self, "protection_status_var"):
                self.protection_status_var.set("Protection checks failed; unknown checks are not safe to enable BitLocker.")
            report = f"Could not inspect this host: {exc}"
        self.protection_report.configure(state="normal")
        self.protection_report.delete("1.0", "end")
        self.protection_report.insert("1.0", report)
        self.protection_report.configure(state="disabled")

    def _start_bitlocker(self) -> None:
        if os.name != "nt":
            messagebox.showinfo("Not applicable", "BitLocker is Windows-only. See the read-only OS-specific guidance in this tab.", parent=self.root)
            return
        if not self.profile:
            self._refresh_protection()
        if (not self.profile or self.profile.os_name != "Windows" or self.profile.bitlocker_supported is not True
                or self.profile.tpm_present is not True or self.profile.tpm_ready is not True
                or (self.profile.bitlocker_state or "").casefold() != "fullydecrypted"
                or (self.profile.bitlocker_protection or "").casefold() == "on"):
            messagebox.showwarning("Pre-flight not ready", "Edition/cmdlet, TPM, and fully-decrypted system-volume checks must all pass before launching the helper. Unknown checks are not treated as safe. No command was run.", parent=self.root)
            return
        message = ("The helper opens a separate elevated PowerShell window and performs fresh edition, TPM, volume, and recovery-path checks.\n\n"
                   "It refuses unsupported editions, an unready TPM, an already encrypted system volume, or a key path on the system drive. It requires two typed confirmations, writes the recovery key before starting encryption, and displays it in that PowerShell window.\n\n"
                   "The key file is sensitive plaintext unless its destination volume is encrypted. Keep another secure copy off this laptop. Continue to choose a destination?")
        if not messagebox.askyesno("BitLocker safety pre-flight", message, icon="warning", parent=self.root):
            return
        path = filedialog.asksaveasfilename(title="Save BitLocker recovery key on a separate volume", defaultextension=".txt",
                                            filetypes=[("Text file", "*.txt"), ("All files", "*.*")], parent=self.root)
        if not path:
            return
        if Path(path).exists():
            messagebox.showerror("Refusing to overwrite", "Choose a new recovery-key file path. Existing files are not overwritten.", parent=self.root)
            return
        if not messagebox.askyesno("Final launch confirmation", f"Launch the guarded helper with this destination?\n\n{path}\n\nThe helper performs additional typed confirmations and may start full-volume encryption.", icon="warning", parent=self.root):
            return
        try:
            launch_bitlocker_setup(path)
            messagebox.showinfo("PowerShell opened", "Review the pre-flight output in the new elevated PowerShell window. Encryption will not start unless its checks pass and both typed confirmations match.", parent=self.root)
        except HardeningError as exc:
            messagebox.showerror("Could not launch BitLocker helper", str(exc), parent=self.root)

    def _show_boot_checklist(self) -> None:
        checklist = (
            "Physical boot-protection checklist (manual, device-specific)\n\n"
            "1. Read the laptop manufacturer's UEFI/BIOS documentation and ensure a tested recovery path exists.\n"
            "2. Set a unique firmware supervisor/admin password; do not reuse the Windows login password. Store it securely off-device.\n"
            "3. Enable Secure Boot when supported and compatible with the installed OS.\n"
            "4. Restrict external/USB/network boot after preparing and testing recovery media. Do not remove the only recovery path.\n"
            "5. Confirm TPM is present/ready; never clear it as a shortcut.\n"
            "6. Verify BitLocker/FileVault/LUKS state and recovery material from a separate device before relying on it.\n"
            "7. Test screen lock, account recovery, and backups. Do not change firmware settings based solely on this generic checklist.\n\n"
            "TripWire does not write firmware settings or promise that a device is tamper-proof."
        )
        messagebox.showinfo("Manual boot-protection checklist", checklist, parent=self.root)

    def _on_close(self) -> None:
        if self.agent_process is not None and self.agent_process.poll() is None:
            if messagebox.askyesno("Agent still running", "Stop the agent process started by this app before closing?", parent=self.root):
                self._stop_agent()
        if self.agent_log_handle:
            try:
                self.agent_log_handle.close()
            except OSError:
                pass
        self.root.destroy()


def run_app(config_path: str | Path | None = None) -> None:
    """Start the desktop companion."""
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        raise RuntimeError(f"Tkinter could not start a desktop display: {exc}") from exc
    TripWireApp(root, config_path)
    root.mainloop()

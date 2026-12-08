"""First-run setup guide: a short step-by-step window over the main app.

Each step explains one thing in plain words and offers the one action that
sets it up. Every step can be skipped, and the guide can be opened again
from Settings.
"""

from __future__ import annotations

import os
import threading
import tkinter as tk
from tkinter import ttk
from typing import TYPE_CHECKING, Callable

from .fonts import F

if TYPE_CHECKING:  # pragma: no cover
    from .app import TripWireApp


def guide_steps(*, windows: bool, windows_exe: bool) -> list[str]:
    """The step keys shown on this computer, in order."""
    steps = ["welcome", "vault", "camera", "autostart"]
    if windows_exe:
        steps.append("start_menu")
    steps += ["alerts", "done"]
    return steps


STEP_TITLES = {
    "welcome": "Welcome",
    "vault": "Evidence vault",
    "camera": "Webcam photo",
    "autostart": "Start automatically",
    "start_menu": "Start menu",
    "alerts": "Desktop alerts",
    "done": "All set",
}


class SetupGuide:
    def __init__(self, app: "TripWireApp", on_close: Callable[[], None] | None = None) -> None:
        self.app = app
        self.p = app.p
        self.on_close = on_close
        self.steps = guide_steps(windows=os.name == "nt", windows_exe=app._is_windows_exe())
        self.index = 0
        self._drives: list[dict[str, str]] = []

        self.win = tk.Toplevel(app.root)
        self.win.title("Set up TripWire OS")
        self.win.configure(bg=self.p.surface)
        self.win.transient(app.root)
        self.win.resizable(False, False)
        width, height = app.px(700), app.px(470)
        self.win.geometry(f"{width}x{height}")
        self.win.protocol("WM_DELETE_WINDOW", self.close)
        self.win.bind("<Escape>", lambda _e: self.close())

        p, px = self.p, app.px
        rail = tk.Frame(self.win, bg=p.sidebar_bg, width=px(190))
        rail.pack(side="left", fill="y")
        rail.pack_propagate(False)
        tk.Label(rail, text="Setup", bg=p.sidebar_bg, fg=p.sidebar_text_active, font=F(13, "bold"),
                 anchor="w").pack(fill="x", padx=px(18), pady=(px(20), px(12)))
        self._rail_labels: list[tk.Label] = []
        for number, key in enumerate(self.steps, start=1):
            label = tk.Label(rail, text=f"{number}  {STEP_TITLES[key]}", bg=p.sidebar_bg, fg=p.sidebar_text,
                             font=F(10), anchor="w", padx=px(18), pady=px(6))
            label.pack(fill="x")
            self._rail_labels.append(label)

        right = tk.Frame(self.win, bg=p.surface)
        right.pack(side="left", fill="both", expand=True)
        self.body = tk.Frame(right, bg=p.surface, padx=px(28), pady=px(24))
        self.body.pack(fill="both", expand=True)
        footer = tk.Frame(right, bg=p.surface, padx=px(28), pady=px(16))
        footer.pack(fill="x", side="bottom")
        tk.Frame(right, bg=p.border, height=1).pack(fill="x", side="bottom")
        self.skip_button = ttk.Button(footer, text="Skip setup", style="Link.TButton", command=self.close)
        self.skip_button.pack(side="left")
        self.next_button = ttk.Button(footer, text="Next", style="Accent.TButton", command=self.next)
        self.next_button.pack(side="right")
        self.back_button = ttk.Button(footer, text="Back", command=self.back)
        self.back_button.pack(side="right", padx=px(8))

        self.show()
        self.win.update_idletasks()
        root = app.root
        x = root.winfo_rootx() + (root.winfo_width() - self.win.winfo_width()) // 2
        y = root.winfo_rooty() + (root.winfo_height() - self.win.winfo_height()) // 3
        self.win.geometry(f"+{max(0, x)}+{max(0, y)}")
        self.win.focus_set()

    # -- navigation --------------------------------------------------------

    @property
    def step(self) -> str:
        return self.steps[self.index]

    def next(self) -> None:
        if self.step == "done":
            self.finish()
            return
        self.index += 1
        self.show()

    def back(self) -> None:
        if self.index > 0:
            self.index -= 1
            self.show()

    def show(self) -> None:
        p = self.p
        for widget in self.body.winfo_children():
            widget.destroy()
        for number, label in enumerate(self._rail_labels):
            if number == self.index:
                label.configure(bg=p.sidebar_hover, fg=p.sidebar_text_active, font=F(10, "bold"))
            else:
                label.configure(bg=p.sidebar_bg, fg=p.sidebar_text if number > self.index else p.sidebar_accent,
                                font=F(10))
        getattr(self, f"_step_{self.step}")()
        self.back_button.configure(state="normal" if self.index > 0 else "disabled")
        self.next_button.configure(text="Finish" if self.step == "done" else "Next")
        if self.step == "done":
            self.skip_button.pack_forget()

    def finish(self) -> None:
        if getattr(self, "start_agent_var", None) is not None and self.start_agent_var.get() and not self.app._agent_running():
            self.app._start_agent()
        self.close()

    def close(self) -> None:
        self.app.ui_settings["setup_done"] = True
        self.app._save_ui_settings()
        try:
            self.win.destroy()
        except tk.TclError:
            pass
        if self.on_close:
            self.on_close()

    # -- building blocks ---------------------------------------------------

    def _title(self, text: str, intro: str) -> None:
        p, px = self.p, self.app.px
        tk.Label(self.body, text=text, bg=p.surface, fg=p.text, font=F(16, "bold"), anchor="w").pack(fill="x")
        tk.Label(self.body, text=intro, bg=p.surface, fg=p.text_muted, font=F(10), justify="left", anchor="w",
                 wraplength=px(440)).pack(fill="x", pady=(px(8), px(16)))

    def _status(self, text: str, tone: str) -> tk.Label:
        p, px = self.p, self.app.px
        label = tk.Label(self.body, text=text, bg=p.tone_bg(tone), fg=p.tone(tone), font=F(9, "bold"),
                         padx=px(10), pady=px(6), justify="left", anchor="w", wraplength=px(420))
        label.pack(fill="x", pady=(px(14), 0))
        return label

    def _hint(self, text: str) -> None:
        tk.Label(self.body, text=text, bg=self.p.surface, fg=self.p.text_subtle, font=F(9), justify="left",
                 anchor="w", wraplength=self.app.px(440)).pack(fill="x", pady=(self.app.px(10), 0))

    # -- steps -------------------------------------------------------------

    def _step_welcome(self) -> None:
        self._title("Welcome to TripWire OS",
                    "TripWire watches this computer for wrong passwords, unlocks and USB drives, and keeps a record "
                    "you can check later. It can also take a webcam photo of whoever typed a wrong password.")
        for line in ("Choose where evidence is kept", "Decide whether to take webcam photos",
                     "Start watching automatically when you sign in", "Get a desktop alert when something is risky"):
            tk.Label(self.body, text=f"✓  {line}", bg=self.p.surface, fg=self.p.text, font=F(10),
                     anchor="w").pack(fill="x", pady=self.app.px(2))
        self._hint("It takes about two minutes. You can skip any step and change everything later in the app.")

    def _step_vault(self) -> None:
        app, px = self.app, self.app.px
        self._title("Where should evidence be kept?",
                    "Pick a USB drive that you keep with you. If someone takes the laptop, the record and photos "
                    "stay on your drive. Without one, TripWire keeps the record on this computer.")
        row = ttk.Frame(self.body)
        row.pack(fill="x")
        self.drive_var = tk.StringVar(value="Looking for USB drives...")
        self.drive_combo = ttk.Combobox(row, textvariable=self.drive_var, state="readonly")
        self.drive_combo.pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Rescan", command=self._scan_drives).pack(side="left", padx=(px(8), 0))
        ttk.Button(self.body, text="Use this drive", style="Accent.TButton", command=self._use_drive).pack(
            anchor="w", pady=(px(12), 0))
        ready = app._last_status.available
        self.vault_status = self._status(
            "A USB vault is set up and ready." if ready else "No USB vault yet. You can skip this and set it up later on the Storage page.",
            "ok" if ready else "warn")
        self._scan_drives()

    def _scan_drives(self) -> None:
        self.drive_var.set("Looking for USB drives...")

        def worker() -> None:
            from . import app as app_module  # the app's reference, so tests can replace it

            try:
                drives = app_module.candidate_mounts()
            except Exception:
                drives = []
            try:
                self.app.root.after(0, lambda: self._show_drives(drives))
            except (RuntimeError, tk.TclError):
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _show_drives(self, drives: list[dict[str, str]]) -> None:
        if self.step != "vault" or not self.drive_combo.winfo_exists():
            return
        self._drives = drives
        values = [f"{d.get('mount_path')}  ({d.get('label') or 'no label'})" for d in drives]
        self.drive_combo["values"] = values
        if values:
            self.drive_combo.current(0)
        else:
            self.drive_var.set("No USB drive found. Plug one in and click Rescan.")

    def _use_drive(self) -> None:
        app = self.app
        choice = self.drive_combo.current()
        if choice < 0 or choice >= len(self._drives):
            self.vault_status.configure(text="Plug in a USB drive, click Rescan, then pick it from the list.",
                                        bg=self.p.warn_bg, fg=self.p.warn)
            return
        drive = self._drives[choice]
        app.mount_path_var.set(drive.get("mount_path", ""))
        app.label_var.set(drive.get("label", ""))
        app.uuid_var.set(drive.get("uuid", ""))
        app._quick_setup_storage()
        ready = app.storage.status().available
        self.vault_status.configure(
            text="The USB vault is set up and ready." if ready else "The drive could not be set up. See the message for details.",
            bg=self.p.ok_bg if ready else self.p.bad_bg, fg=self.p.ok if ready else self.p.bad)
        self.win.lift()

    def _step_camera(self) -> None:
        app, px = self.app, self.app.px
        self._title("Take a photo after a wrong password?",
                    "When someone types a wrong password, TripWire can take one webcam photo and save it with the "
                    "record. Photos are only taken for the events you choose on the Rules & Camera page.")
        self.camera_var = tk.BooleanVar(value=app.config.camera.enabled)
        ttk.Checkbutton(self.body, text="Yes, take a webcam photo after a wrong password",
                        variable=self.camera_var, command=self._save_camera).pack(anchor="w")
        ttk.Button(self.body, text="Test the webcam", command=app._test_camera).pack(anchor="w", pady=(px(12), 0))
        self._hint("The webcam light turns on for a moment while a photo is taken. Photos go to the USB vault, or "
                   "nowhere if there is none, unless you allow saving them on this computer.")

    def _save_camera(self) -> None:
        app = self.app
        enabled = bool(self.camera_var.get())
        app.config.camera.enabled = enabled
        if enabled and "LOGIN_FAILED" not in [c.upper() for c in app.config.camera.capture_on]:
            app.config.camera.capture_on.append("LOGIN_FAILED")
        app._save_config()
        app.camera_enabled_var.set(enabled)
        if "LOGIN_FAILED" in app.trigger_vars:
            app.trigger_vars["LOGIN_FAILED"].set(enabled or app.trigger_vars["LOGIN_FAILED"].get())
        app._rules_snapshot = app._rules_values()
        app._on_rules_changed()

    def _step_autostart(self) -> None:
        app, px = self.app, self.app.px
        if os.name == "nt":
            self._title("Start watching when you sign in",
                        "The agent is the part of TripWire that watches in the background. Set it to start by itself "
                        "every time you sign in to Windows, so you never forget.")
            ttk.Button(self.body, text="Start automatically at sign-in...", style="Accent.TButton",
                       command=app._install_task).pack(anchor="w")
            self._hint("A PowerShell window opens to set this up. It may ask to add you to Event Log Readers, which "
                       "lets TripWire see wrong passwords; type ALLOW EVENT LOG when it asks, then sign out and back in.")
        else:
            from .app import autostart_hint
            import platform

            self._title("Start watching when you sign in",
                        "The agent is the part of TripWire that watches in the background.")
            tk.Label(self.body, text=autostart_hint(platform.system()), bg=self.p.surface, fg=self.p.text,
                     font=F(10), justify="left", anchor="w", wraplength=px(440)).pack(fill="x")

    def _step_start_menu(self) -> None:
        self._title("Add TripWire to the Start menu",
                    "Then you can open it any time by pressing the Windows key and typing \"TripWire\".")
        ttk.Button(self.body, text="Add to Start menu", style="Accent.TButton",
                   command=self._add_shortcut).pack(anchor="w")
        self.shortcut_status = self._status("", "info")
        self.shortcut_status.pack_forget()

    def _add_shortcut(self) -> None:
        from ..core.shortcut import create_start_menu_shortcut
        import sys
        from pathlib import Path

        ok, message = create_start_menu_shortcut(Path(sys.executable).resolve())
        self.shortcut_status.configure(text=message, bg=self.p.ok_bg if ok else self.p.bad_bg,
                                       fg=self.p.ok if ok else self.p.bad)
        self.shortcut_status.pack(fill="x", pady=(self.app.px(14), 0))
        if hasattr(self.app, "shortcut_button"):
            self.app._refresh_shortcut_status()

    def _step_alerts(self) -> None:
        app, px = self.app, self.app.px
        self._title("Get an alert when something is risky",
                    "TripWire can show a desktop notification for wrong passwords, a sign-in right after a wrong "
                    "password, and a USB drive plugged in while the screen is locked.")
        self.alerts_var = tk.BooleanVar(value=app.config.alerts.desktop_notifications)
        ttk.Checkbutton(self.body, text="Show desktop alerts", variable=self.alerts_var,
                        command=self._save_alerts).pack(anchor="w")
        ttk.Button(self.body, text="Send a test notification", command=app._send_test_notification).pack(
            anchor="w", pady=(px(12), 0))

    def _save_alerts(self) -> None:
        app = self.app
        app.config.alerts.desktop_notifications = bool(self.alerts_var.get())
        app._save_config()
        if hasattr(app, "desktop_alerts_var"):
            app.desktop_alerts_var.set(app.config.alerts.desktop_notifications)

    def _step_done(self) -> None:
        app, px = self.app, self.app.px
        self._title("You're all set", "Here is how TripWire is set up. You can change any of this later.")
        cfg = app.config
        rows = [
            ("Evidence vault", app.storage.status().available, "USB vault ready", "Kept on this computer"),
            ("Webcam photo", cfg.camera.enabled, "On after a wrong password", "Off"),
            ("Desktop alerts", cfg.alerts.desktop_notifications, "On", "Off"),
        ]
        for label, good, yes, no in rows:
            line = tk.Frame(self.body, bg=self.p.surface)
            line.pack(fill="x", pady=px(3))
            tk.Label(line, text=label, bg=self.p.surface, fg=self.p.text_subtle, font=F(10), width=16,
                     anchor="w").pack(side="left")
            tk.Label(line, text=yes if good else no, bg=self.p.surface, fg=self.p.ok if good else self.p.text,
                     font=F(10, "bold"), anchor="w").pack(side="left")
        self.start_agent_var = tk.BooleanVar(value=not app._agent_running())
        if not app._agent_running():
            ttk.Checkbutton(self.body, text="Start watching now", variable=self.start_agent_var).pack(
                anchor="w", pady=(px(16), 0))
        else:
            self._status("The agent is already running.", "ok")
        self._hint("Open this guide again any time from Settings.")

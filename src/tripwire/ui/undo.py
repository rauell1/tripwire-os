"""The "Undo changes" and "Remove TripWire" windows.

Both show, in plain words, every change TripWire made and what will happen
to it, with the safe choices already ticked. Disk encryption stays on unless
the person ticks a box, and evidence and settings are kept unless they tick a
second box. Nothing here can touch files outside TripWire's own folders, a
USB vault's contents, the BIOS or the TPM.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import TYPE_CHECKING

from ..core.changes import (
    RestoreOptions,
    RestoreResult,
    build_restore_plan,
    load_journal,
    read_restore_results,
    remove_user_footprint,
    restore_script_arguments,
    self_delete_command,
)
from ..hardening.bitlocker import ELEVATION_REFUSED, HardeningError, run_elevated_script_and_wait
from .fonts import F

if TYPE_CHECKING:  # pragma: no cover
    from .app import TripWireApp

OUTCOME_WORDS = {
    "undone": "Done",
    "kept": "Kept",
    "skipped": "Left as it is",
    "failed": "Did not finish",
}


def summarize_results(results: list[RestoreResult]) -> str:
    if not results:
        return "Nothing needed to change."
    lines = []
    for item in results:
        word = OUTCOME_WORDS.get(item.outcome, item.outcome)
        lines.append(f"{word}: {item.description}. {item.message}".strip())
    return "\n".join(lines)


class UndoDialog:
    """Modal window. ``uninstall=True`` also removes TripWire from this user."""

    def __init__(self, app: "TripWireApp", *, uninstall: bool) -> None:
        self.app = app
        self.uninstall = uninstall
        self.journal = load_journal() if os.name == "nt" else None
        self.entries = self.journal.undoable() if self.journal else []
        self.kinds = {entry.kind for entry in self.entries}
        p = app.p
        self.win = tk.Toplevel(app.root)
        self.win.title("Remove TripWire from this computer" if uninstall else "Undo TripWire's changes")
        self.win.configure(bg=p.surface)
        self.win.transient(app.root)
        self.win.resizable(True, True)
        self.turn_off_bitlocker = tk.BooleanVar(value=False)
        self.decrypt_vault = tk.BooleanVar(value=False)
        self.delete_data = tk.BooleanVar(value=False)
        self.delete_app = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="")
        self._busy = False
        self._build()
        self._refresh_plan()
        self.win.update_idletasks()
        width, height = app.px(640), min(app.px(640), app.root.winfo_screenheight() - 80)
        x = app.root.winfo_rootx() + max(0, (app.root.winfo_width() - width) // 2)
        y = app.root.winfo_rooty() + max(0, (app.root.winfo_height() - height) // 3)
        self.win.geometry(f"{width}x{height}+{max(20, x)}+{max(20, y)}")
        self.win.protocol("WM_DELETE_WINDOW", self._close)
        self.win.grab_set()

    # ------------------------------------------------------------------ layout

    def _build(self) -> None:
        app, p = self.app, self.app.p
        px = app.px
        outer = ttk.Frame(self.win, padding=(px(20), px(16)))
        outer.pack(fill="both", expand=True)
        title = "Remove TripWire from this computer" if self.uninstall else "Put this computer back the way it was"
        tk.Label(outer, text=title, bg=p.surface, fg=p.text, font=F(13, "bold"), anchor="w").pack(fill="x")
        intro = ("TripWire undoes only what it changed. Your own files, your photos and the BIOS are never touched. "
                 "Each step checks first and leaves a setting alone if someone changed it after TripWire did.")
        if self.uninstall:
            intro += " Afterwards TripWire no longer starts" + (", and Windows asks for nothing extra at startup."
                                                                if os.name == "nt" else ".")
        ttk.Label(outer, text=intro, wraplength=px(580), justify="left").pack(anchor="w", pady=(px(6), px(10)))

        self.plan_text = tk.Text(outer, height=8, wrap="word", font=F(9), bg=p.surface_alt, fg=p.text, relief="flat",
                                 highlightthickness=1, highlightbackground=p.border, padx=px(10), pady=px(8))
        self.plan_text.pack(fill="both", expand=True)

        options = ttk.Frame(outer)
        options.pack(fill="x", pady=(px(10), 0))
        if "bitlocker_os" in self.kinds:
            ttk.Checkbutton(options, text="Also turn off disk encryption (BitLocker)", variable=self.turn_off_bitlocker,
                            command=self._refresh_plan).pack(anchor="w")
            ttk.Label(options, style="Hint.TLabel", wraplength=px(560), justify="left",
                      text=("Not recommended: without it, anyone who takes the drive can read your files. Once the PIN is "
                            "removed, encryption asks for nothing at startup. Turning it off runs in the background and "
                            "keeps every file.")).pack(anchor="w", padx=(px(24), 0), pady=(0, px(6)))
        if "bitlocker_vault" in self.kinds:
            ttk.Checkbutton(options, text="Also decrypt the USB vault drive (plug it in first)", variable=self.decrypt_vault,
                            command=self._refresh_plan).pack(anchor="w")
            ttk.Label(options, style="Hint.TLabel", wraplength=px(560), justify="left",
                      text="The photos and logs on it are kept. If it is locked, Windows asks for its password.").pack(
                anchor="w", padx=(px(24), 0), pady=(0, px(6)))
        if self.uninstall:
            ttk.Checkbutton(options, text="Also delete my TripWire settings and the evidence stored on this computer",
                            variable=self.delete_data, command=self._refresh_plan).pack(anchor="w")
            ttk.Label(options, style="Hint.TLabel", wraplength=px(560), justify="left",
                      text=("Off by default so nothing is lost. Evidence on a USB vault drive is never deleted.")).pack(
                anchor="w", padx=(px(24), 0), pady=(0, px(6)))
            if os.name == "nt" and getattr(sys, "frozen", False):
                ttk.Checkbutton(options, text="Delete the TripWire app file after it closes", variable=self.delete_app,
                                command=self._refresh_plan).pack(anchor="w")

        ttk.Label(outer, textvariable=self.status_var, style="Sub.TLabel", wraplength=px(580), justify="left").pack(
            anchor="w", pady=(px(8), 0))
        buttons = ttk.Frame(outer)
        buttons.pack(fill="x", pady=(px(10), 0))
        self.go_button = ttk.Button(buttons, text="Remove TripWire" if self.uninstall else "Undo changes",
                                    style="Accent.TButton", command=self._start)
        self.go_button.pack(side="right")
        self.cancel_button = ttk.Button(buttons, text="Cancel", command=self._close)
        self.cancel_button.pack(side="right", padx=(0, px(8)))

    def _options(self) -> RestoreOptions:
        return RestoreOptions(turn_off_bitlocker=bool(self.turn_off_bitlocker.get()),
                              decrypt_vault=bool(self.decrypt_vault.get()),
                              remove_task=self.uninstall)

    def _plan_lines(self) -> list[str]:
        lines: list[str] = []
        if self.journal and self.journal.error:
            lines.append(self.journal.error)
        for step in build_restore_plan(self.entries, self._options()):
            mark = "Undo" if step.action == "undo" else "Keep"
            lines.append(f"{mark}: {step.entry.description}\n    {step.explanation}")
        if not self.entries:
            lines.append("TripWire has not changed any Windows settings on this computer." if os.name == "nt"
                         else "TripWire changes no system settings on this computer.")
        if self.uninstall:
            lines.append("Remove: start at sign-in (task or service) and the Start menu shortcut.")
            if self.delete_data.get():
                lines.append("Delete: TripWire settings and the evidence folder on this computer.")
            else:
                lines.append("Keep: your settings and evidence, so nothing is lost. You can delete them yourself later.")
            if self.delete_app.get():
                lines.append("Delete: the TripWire app file, once this window closes.")
        return lines

    def _refresh_plan(self) -> None:
        self.plan_text.configure(state="normal")
        self.plan_text.delete("1.0", "end")
        self.plan_text.insert("1.0", "\n".join(self._plan_lines()))
        self.plan_text.configure(state="disabled")

    # ------------------------------------------------------------------ actions

    def _close(self) -> None:
        if self._busy:
            return
        try:
            self.win.grab_release()
        except tk.TclError:
            pass
        self.win.destroy()

    def _start(self) -> None:
        if self.delete_data.get():
            if not messagebox.askyesno(
                "Delete settings and evidence?",
                "This deletes your TripWire settings and every photo and log stored on this computer. "
                "It cannot be undone.\n\nEvidence on a USB vault drive is kept.\n\nDelete them?",
                icon="warning", parent=self.win,
            ):
                return
        if self.turn_off_bitlocker.get():
            if not messagebox.askyesno(
                "Turn off disk encryption?",
                "Your files stay, but anyone who takes the drive will be able to read them.\n\nTurn BitLocker off?",
                icon="warning", parent=self.win,
            ):
                return
        self._busy = True
        self.go_button.configure(state="disabled")
        self.cancel_button.configure(state="disabled")
        needs_windows_step = os.name == "nt" and (bool(self.entries) or self.uninstall)
        if needs_windows_step:
            self.status_var.set("Windows will ask for permission. Click Yes. This window waits until it has finished.")
        else:
            self.status_var.set("Working...")
        options = self._options()
        delete_data = bool(self.delete_data.get())
        threading.Thread(target=self._worker, args=(options, needs_windows_step, delete_data),
                         name="tripwire-undo", daemon=True).start()

    def _worker(self, options: RestoreOptions, windows_step: bool, delete_data: bool) -> None:
        results: list[RestoreResult] = []
        error: str | None = None
        refused = False
        if self.uninstall:
            self.app.stop_agent_for_uninstall()  # thread-safe: stop file and process wait only
        if windows_step:
            handle, name = tempfile.mkstemp(prefix="tripwire-restore-", suffix=".json")
            os.close(handle)
            result_path = Path(name)
            try:
                params = restore_script_arguments(options, result_path)
                if not options.decrypt_vault:
                    params.append("-NonInteractive")  # the app shows the outcome itself
                code = run_elevated_script_and_wait("restore-windows.ps1", params)
                if code == ELEVATION_REFUSED:
                    refused = True
                results = read_restore_results(result_path)
                if code not in (0, 4, ELEVATION_REFUSED) and not results:
                    error = f"The restore helper stopped with code {code}. Nothing was changed."
            except HardeningError as exc:
                error = str(exc)
            finally:
                try:
                    result_path.unlink()
                except OSError:
                    pass
        if self.uninstall and not refused and error is None:
            results.extend(remove_user_footprint(delete_data=delete_data, config_path=self.app.config_path,
                                                 state_dir=self.app.state_dir))
        try:
            self.app.root.after(0, lambda: self._done(results, error, refused))
        except (RuntimeError, tk.TclError):
            pass

    def _done(self, results: list[RestoreResult], error: str | None, refused: bool) -> None:
        self._busy = False
        if refused:
            self.status_var.set("Windows permission was not given, so nothing was changed.")
            self.go_button.configure(state="normal")
            self.cancel_button.configure(state="normal")
            return
        if error:
            messagebox.showerror("Undo did not run", error, parent=self.win)
            self.go_button.configure(state="normal")
            self.cancel_button.configure(state="normal")
            self.status_var.set(error)
            return
        failed = any(item.outcome == "failed" for item in results)
        summary = summarize_results(results)
        if failed:
            summary += "\n\nSome steps did not finish. Nothing else was changed and your files are safe. You can run this again."
        title = "TripWire removed" if self.uninstall and not failed else "Finished"
        if self.uninstall and not failed:
            summary += ("\n\nTripWire will now close. You can delete the TripWire app file or uninstall the Python "
                        "package whenever you like.")
        messagebox.showinfo(title, summary, parent=self.win)
        self.win.grab_release()
        self.win.destroy()
        if self.uninstall and not failed:
            if self.delete_app.get() and getattr(sys, "frozen", False):
                command = self_delete_command(Path(sys.executable), os.getpid())
                if command:
                    try:
                        subprocess.Popen(command, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                    except OSError:
                        pass
            self.app.quit_after_uninstall()
        else:
            self.app.refresh_changes_list()

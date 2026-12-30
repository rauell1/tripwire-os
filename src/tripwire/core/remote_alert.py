"""Remote alarm and message: a loud sound and a full-screen note on the laptop.

The Fleet Console sends SOUND_ALARM or SHOW_MESSAGE; the agent starts a
separate window process (``tripwire remote-alert``) so a slow sound never
holds up the agent, and the window stays even if the agent restarts.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from .process import hidden_subprocess_kwargs

MAX_SECONDS = 300


def self_command(*args: str) -> list[str]:
    """The command that runs this TripWire install with the given arguments."""
    if getattr(sys, "frozen", False):
        return [str(Path(sys.executable).resolve()), *args]
    python_exe = Path(sys.executable).resolve()
    if os.name == "nt":
        pythonw = python_exe.parent / "pythonw.exe"
        if pythonw.is_file():
            python_exe = pythonw
    return [str(python_exe), "-m", "tripwire", *args]


def launch_remote_alert(
    message: str,
    *,
    sound: bool,
    seconds: int,
    persistent: bool = False,
    state_dir: str | Path | None = None,
) -> tuple[bool, str]:
    """Start the alarm window in its own process."""
    seconds = max(5, min(int(seconds), MAX_SECONDS))
    args = ["remote-alert", "--seconds", str(seconds)]
    if message:
        args += ["--message", message]
    if sound:
        args.append("--sound")
    if persistent:
        args.append("--persistent")
    if state_dir:
        args += ["--state-dir", str(state_dir)]
    try:
        # No console window, but the alarm window itself must show: the
        # hidden-window start-up flags are left out on purpose.
        kwargs: dict = {}
        if os.name == "nt":
            kwargs["creationflags"] = hidden_subprocess_kwargs().get("creationflags", 0)
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen(self_command(*args), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=True, **kwargs)
    except OSError as exc:
        return False, f"Could not start the alarm window: {exc}"
    if persistent:
        return True, "Persistent Lost Mode alarm launched."
    what = "Alarm sounding" if sound else "Message shown"
    return True, f"{what} for {seconds} seconds."


class _Sound:
    """Plays a loud repeating sound until stopped, with whatever this OS has."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._process: subprocess.Popen | None = None

    def start(self, seconds: int, *, loop_forever: bool = False) -> None:
        threading.Thread(target=self._run, args=(seconds, loop_forever), name="tripwire-alarm", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self._process and self._process.poll() is None:
            try:
                self._process.terminate()
            except OSError:
                pass

    def _run(self, seconds: int, loop_forever: bool = False) -> None:
        deadline = float("inf") if loop_forever else (time.monotonic() + seconds)
        if sys.platform == "win32":
            self._raise_windows_volume()
            import winsound

            while not self._stop.is_set() and time.monotonic() < deadline:
                try:
                    winsound.Beep(1760, 350)
                    winsound.Beep(1175, 350)
                except RuntimeError:
                    winsound.MessageBeep(winsound.MB_ICONHAND)
                    time.sleep(0.7)
            return
        player = self._unix_player()
        while not self._stop.is_set() and time.monotonic() < deadline:
            if player:
                try:
                    self._process = subprocess.Popen(player, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    self._process.wait(timeout=10)
                except (OSError, subprocess.TimeoutExpired):
                    time.sleep(1)
            else:
                sys.stdout.write("\a")
                sys.stdout.flush()
                time.sleep(0.8)

    @staticmethod
    def _unix_player() -> list[str] | None:
        if sys.platform == "darwin" and shutil.which("afplay"):
            return ["afplay", "/System/Library/Sounds/Sosumi.aiff"]
        sounds = ["/usr/share/sounds/freedesktop/stereo/alarm-clock-elapsed.oga",
                  "/usr/share/sounds/freedesktop/stereo/bell.oga"]
        for path in sounds:
            if os.path.exists(path):
                for tool in ("paplay", "pw-play", "ogg123"):
                    if shutil.which(tool):
                        return [tool, path]
        return None

    @staticmethod
    def _raise_windows_volume() -> None:
        """Turn the sound on and up, so a muted laptop is still heard."""
        try:
            import ctypes

            user32 = ctypes.windll.user32
            vk_volume_up, keyup = 0xAF, 0x0002
            for _ in range(50):
                user32.keybd_event(vk_volume_up, 0, 0, 0)
                user32.keybd_event(vk_volume_up, 0, keyup, 0)
        except Exception:
            pass


def run_remote_alert(
    message: str,
    *,
    sound: bool,
    seconds: int,
    persistent: bool = False,
    state_dir: str | Path | None = None,
) -> int:
    """Show the full-screen note (and sound). In persistent Lost Mode it cannot be closed without phone clearance or Owner PIN."""
    import tkinter as tk
    from ..config import default_state_dir
    from .lost_mode import clear_ui_pid, is_lost_mode_ui_running, load_lost_mode, verify_and_clear_lost_mode, write_ui_pid

    resolved_state = Path(state_dir).expanduser() if state_dir else default_state_dir()
    lost_state = load_lost_mode(resolved_state) if persistent else None
    if persistent and (lost_state is None or is_lost_mode_ui_running(resolved_state)):
        return 0
    if persistent:
        write_ui_pid(resolved_state)

    seconds = max(5, min(int(seconds), MAX_SECONDS))
    root = tk.Tk()
    root.title("TripWire OS - Lost Mode" if persistent else "TripWire OS")
    root.configure(bg="#b91c1c")
    root.attributes("-topmost", True)
    try:
        root.attributes("-fullscreen", True)
    except tk.TclError:
        root.geometry(f"{root.winfo_screenwidth()}x{root.winfo_screenheight()}+0+0")

    player = _Sound()
    if sound:
        player.start(seconds, loop_forever=persistent)

    frame = tk.Frame(root, bg="#b91c1c")
    frame.place(relx=0.5, rely=0.5, anchor="center")
    heading = "LOST MODE ACTIVE - LOCKED BY TRIPWIRE OS" if persistent else "This laptop is protected by TripWire OS"
    tk.Label(frame, text=heading, bg="#b91c1c", fg="#ffffff",
             font=("Segoe UI", 26, "bold")).pack(pady=(0, 24))
    note = (lost_state.message if lost_state else message) or "This laptop has been reported lost. Please return it to its owner."
    tk.Label(frame, text=note, bg="#b91c1c", fg="#ffffff", font=("Segoe UI", 22), wraplength=int(root.winfo_screenwidth() * 0.7),
             justify="center").pack(pady=(0, 24))
    countdown = tk.StringVar()
    tk.Label(frame, textvariable=countdown, bg="#b91c1c", fg="#fecaca", font=("Segoe UI", 14)).pack(pady=(0, 18))

    def close() -> None:
        player.stop()
        if persistent:
            clear_ui_pid(resolved_state)
        root.destroy()

    if persistent:
        countdown.set("This device is locked until cleared from the owner's Fleet Console.")
        fallback_pin_hash = None
        try:
            from ..config import load_config
            fallback_pin_hash = load_config().lost_mode.owner_unlock_pin_hash
        except Exception:
            fallback_pin_hash = None
        effective_pin_hash = (lost_state.unlock_pin_hash if lost_state else None) or fallback_pin_hash
        pin_entry = None
        if effective_pin_hash:
            pin_frame = tk.Frame(frame, bg="#991b1b", padx=16, pady=12)
            pin_frame.pack(pady=(12, 0))
            tk.Label(pin_frame, text="Owner Offline Unlock PIN:", bg="#991b1b", fg="#fee2e2",
                     font=("Segoe UI", 12, "bold")).pack(side="left", padx=(0, 8))
            pin_var = tk.StringVar()
            pin_entry = tk.Entry(
                pin_frame, textvariable=pin_var, show="*", width=18,
                font=("Segoe UI", 14), bg="#ffffff", fg="#111827", insertbackground="#111827",
                relief="solid", bd=1,
            )
            pin_entry.pack(side="left", padx=(0, 8))
            status_var = tk.StringVar()
            tk.Label(frame, textvariable=status_var, bg="#b91c1c", fg="#fde047", font=("Segoe UI", 12, "bold")).pack(pady=(8, 0))

            def try_unlock(_event=None) -> None:
                entered = pin_entry.get()
                if verify_and_clear_lost_mode(
                    resolved_state,
                    entered,
                    fallback_pin_hash=fallback_pin_hash,
                    update_lockscreen=True,
                ):
                    close()
                else:
                    pin_var.set("")
                    status_var.set("Incorrect Owner Unlock PIN.")
                    pin_entry.focus_set()

            tk.Button(pin_frame, text="Unlock", command=try_unlock, font=("Segoe UI", 12, "bold"), padx=14, pady=4).pack(side="left")
            pin_entry.bind("<Return>", try_unlock)
            pin_frame.bind("<Button-1>", lambda _e: pin_entry.focus_set())
            root.after(150, lambda: (root.focus_force(), pin_entry.focus_set()))

        def poll_lost_mode() -> None:
            if load_lost_mode(resolved_state) is None:
                close()
                return
            try:
                write_ui_pid(resolved_state)
            except OSError:
                pass
            root.attributes("-topmost", True)
            root.lift()
            if root.focus_get() is None:
                root.focus_force()
                if pin_entry is not None:
                    pin_entry.focus_set()
            elif pin_entry is not None and root.focus_get() is root:
                pin_entry.focus_set()
            root.after(1000, poll_lost_mode)

        root.protocol("WM_DELETE_WINDOW", lambda: None)
        root.bind("<Alt-F4>", lambda _e: "break")
        root.bind("<Escape>", lambda _e: "break")
        poll_lost_mode()
    else:
        tk.Button(frame, text="Close", command=close, font=("Segoe UI", 14, "bold"), padx=24, pady=8).pack()
        end = time.monotonic() + seconds

        def tick() -> None:
            left = int(end - time.monotonic())
            if left <= 0:
                close()
                return
            countdown.set(f"This closes by itself in {left} seconds.")
            root.lift()
            root.after(1000, tick)

        tick()
        root.protocol("WM_DELETE_WINDOW", close)

    root.mainloop()
    return 0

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


def launch_remote_alert(message: str, *, sound: bool, seconds: int) -> tuple[bool, str]:
    """Start the alarm window in its own process."""
    seconds = max(5, min(int(seconds), MAX_SECONDS))
    args = ["remote-alert", "--seconds", str(seconds)]
    if message:
        args += ["--message", message]
    if sound:
        args.append("--sound")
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
    what = "Alarm sounding" if sound else "Message shown"
    return True, f"{what} for {seconds} seconds."


class _Sound:
    """Plays a loud repeating sound until stopped, with whatever this OS has."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._process: subprocess.Popen | None = None

    def start(self, seconds: int) -> None:
        threading.Thread(target=self._run, args=(seconds,), name="tripwire-alarm", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self._process and self._process.poll() is None:
            try:
                self._process.terminate()
            except OSError:
                pass

    def _run(self, seconds: int) -> None:
        deadline = time.monotonic() + seconds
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


def run_remote_alert(message: str, *, sound: bool, seconds: int) -> int:
    """Show the full-screen note (and sound) until the time is up or Stop is pressed."""
    import tkinter as tk

    seconds = max(5, min(int(seconds), MAX_SECONDS))
    root = tk.Tk()
    root.title("TripWire OS")
    root.configure(bg="#b91c1c")
    root.attributes("-topmost", True)
    try:
        root.attributes("-fullscreen", True)
    except tk.TclError:
        root.geometry(f"{root.winfo_screenwidth()}x{root.winfo_screenheight()}+0+0")
    player = _Sound()
    if sound:
        player.start(seconds)

    frame = tk.Frame(root, bg="#b91c1c")
    frame.place(relx=0.5, rely=0.5, anchor="center")
    tk.Label(frame, text="This laptop is protected by TripWire OS", bg="#b91c1c", fg="#ffffff",
             font=("Segoe UI", 28, "bold")).pack(pady=(0, 24))
    note = message or "This laptop has been reported lost. Please return it to its owner."
    tk.Label(frame, text=note, bg="#b91c1c", fg="#ffffff", font=("Segoe UI", 22), wraplength=int(root.winfo_screenwidth() * 0.7),
             justify="center").pack(pady=(0, 24))
    countdown = tk.StringVar()
    tk.Label(frame, textvariable=countdown, bg="#b91c1c", fg="#fecaca", font=("Segoe UI", 14)).pack(pady=(0, 18))

    def close() -> None:
        player.stop()
        root.destroy()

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

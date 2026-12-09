"""OS-native workstation screen lock used when remote lock is explicitly enabled."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess

from .process import hidden_subprocess_kwargs


def lock_workstation() -> tuple[bool, str]:
    """Lock the current interactive desktop session using native OS APIs."""
    system = platform.system()
    if system == "Windows":
        try:
            import ctypes

            ok = bool(ctypes.windll.user32.LockWorkStation())
            if ok:
                return True, "Windows workstation locked."
            return False, "LockWorkStation returned False (session may already be locked or non-interactive)."
        except Exception as exc:
            return False, f"Failed to lock Windows workstation: {exc}"

    if system == "Linux":
        candidates: list[list[str]] = []
        if shutil.which("loginctl"):
            candidates.append(["loginctl", "lock-session"])
        if shutil.which("xdg-screensaver"):
            candidates.append(["xdg-screensaver", "lock"])
        if shutil.which("gnome-screensaver-command"):
            candidates.append(["gnome-screensaver-command", "-l"])
        for cmd in candidates:
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
                if res.returncode == 0:
                    return True, f"Linux session locked via {cmd[0]}."
            except (OSError, subprocess.TimeoutExpired):
                continue
        return False, "No supported Linux screen-lock command succeeded (loginctl/xdg-screensaver)."

    if system == "Darwin":
        cgsession = "/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession"
        if os.path.exists(cgsession):
            try:
                res = subprocess.run([cgsession, "-suspend"], capture_output=True, text=True, timeout=5, check=False)
                if res.returncode == 0:
                    return True, "macOS session locked via CGSession."
            except (OSError, subprocess.TimeoutExpired):
                pass
        if shutil.which("pmset"):
            try:
                res = subprocess.run(["pmset", "displaysleepnow"], capture_output=True, text=True, timeout=5, check=False, **hidden_subprocess_kwargs())
                if res.returncode == 0:
                    return True, "macOS display sleep triggered via pmset."
            except (OSError, subprocess.TimeoutExpired):
                pass
        return False, "Failed to lock macOS session."

    return False, f"Remote lock is not supported on {system}."

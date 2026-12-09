"""Start menu shortcut for the standalone Windows app.

A shortcut named "TripWire OS" lets Windows Search and the Start menu show
the app by name with its shield icon, instead of the versioned exe file
name. The updater keeps the shortcut pointing at the exe when a release
renames it.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path, PurePath

from .process import hidden_subprocess_kwargs
from .updater import START_MENU_SHORTCUT_NAME, _ps_quote

SHORTCUT_DESCRIPTION = "TripWire OS intrusion detection"


def start_menu_shortcut_path(environ: dict[str, str] | None = None) -> Path | None:
    """The per-user Start menu shortcut path, or None when it cannot be found."""
    env = os.environ if environ is None else environ
    appdata = env.get("APPDATA")
    if not appdata:
        return None
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / START_MENU_SHORTCUT_NAME


def build_shortcut_script(shortcut: PurePath, target: PurePath) -> str:
    """PowerShell that creates or updates the shortcut to ``target``."""
    return "\n".join([
        "$ErrorActionPreference = 'Stop'",
        f"$shortcut = {_ps_quote(shortcut)}",
        f"$target = {_ps_quote(target)}",
        "New-Item -ItemType Directory -Force -Path (Split-Path -Parent $shortcut) | Out-Null",
        "$shell = New-Object -ComObject WScript.Shell",
        "$link = $shell.CreateShortcut($shortcut)",
        "$link.TargetPath = $target",
        "$link.WorkingDirectory = Split-Path -Parent $target",
        "$link.IconLocation = \"$target,0\"",
        f"$link.Description = {_ps_quote(SHORTCUT_DESCRIPTION)}",
        "$link.Save()",
    ]) + "\n"


def create_start_menu_shortcut(target: Path) -> tuple[bool, str]:
    """Create or update the Start menu shortcut. Returns (ok, message)."""
    if os.name != "nt":
        return False, "Start menu shortcuts are only available on Windows."
    shortcut = start_menu_shortcut_path()
    if shortcut is None:
        return False, "Could not find your Start menu folder (APPDATA is not set)."
    powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"
    try:
        result = subprocess.run(
            [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", build_shortcut_script(shortcut, target)],
            capture_output=True, text=True, timeout=30, check=False,
            **hidden_subprocess_kwargs(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"Could not create the shortcut: {exc}"
    if result.returncode != 0 or not shortcut.exists():
        detail = (result.stderr or result.stdout).strip().splitlines()
        return False, "Could not create the shortcut." + (f" {detail[-1]}" if detail else "")
    return True, "Added TripWire OS to the Start menu. Search for \"TripWire OS\" to open it."

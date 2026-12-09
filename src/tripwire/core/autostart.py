"""Cross-platform user-session auto-start helpers (Windows, Linux systemd, macOS launchd)."""

from __future__ import annotations

import os
import plistlib
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from .process import hidden_subprocess_kwargs

LINUX_UNIT_NAME = "tripwire-agent.service"
MACOS_LABEL = "io.github.rauell1.tripwire-agent"
WINDOWS_TASK_NAME = "TripWireAgent"


def _agent_command(config_path: Path) -> list[str]:
    if getattr(sys, "frozen", False):
        return [str(Path(sys.executable).resolve()), "agent", "--config", str(config_path)]
    python_exe = Path(sys.executable).resolve()
    if os.name == "nt":
        pythonw = python_exe.parent / "pythonw.exe"
        if pythonw.is_file():
            python_exe = pythonw
    return [str(python_exe), "-m", "tripwire", "agent", "--config", str(config_path)]


def linux_unit_path() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "systemd" / "user" / LINUX_UNIT_NAME


def macos_plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{MACOS_LABEL}.plist"


def render_linux_systemd_unit(config_path: Path) -> str:
    cmd = _agent_command(config_path)
    exec_start = " ".join(f'"{part}"' if " " in part else part for part in cmd)
    return (
        "[Unit]\n"
        "Description=TripWire OS User-Session Intrusion Monitoring Agent\n"
        "After=graphical-session.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={exec_start}\n"
        "Restart=on-failure\n"
        "RestartSec=10\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def build_macos_plist(config_path: Path, state_dir: Path) -> dict[str, object]:
    return {
        "Label": MACOS_LABEL,
        "ProgramArguments": _agent_command(config_path),
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "StandardOutPath": str(state_dir / "launchd-stdout.log"),
        "StandardErrorPath": str(state_dir / "launchd-stderr.log"),
    }


def autostart_status() -> tuple[bool, str]:
    """Check whether user-session auto-start is currently registered."""
    system = platform.system()
    if system == "Windows":
        powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"
        result = subprocess.run(
            [
                powershell, "-NoLogo", "-NoProfile", "-Command",
                f"$t = Get-ScheduledTask -TaskName '{WINDOWS_TASK_NAME}' -ErrorAction SilentlyContinue; "
                "if ($t) { Write-Output ($t.State.ToString() + '|' + $t.Actions[0].Execute) } else { exit 1 }",
            ],
            capture_output=True, text=True, timeout=10, check=False, **hidden_subprocess_kwargs(),
        )
        if result.returncode == 0 and result.stdout.strip():
            return True, f"Windows Scheduled Task '{WINDOWS_TASK_NAME}' is registered ({result.stdout.strip()})."
        return False, f"Windows Scheduled Task '{WINDOWS_TASK_NAME}' is not installed."
    if system == "Linux":
        unit = linux_unit_path()
        if unit.is_file():
            return True, f"systemd user unit installed at {unit}"
        return False, f"systemd user unit not installed ({unit})"
    if system == "Darwin":
        plist = macos_plist_path()
        if plist.is_file():
            return True, f"macOS LaunchAgent installed at {plist}"
        return False, f"macOS LaunchAgent not installed ({plist})"
    return False, f"Auto-start is not supported on {system}."


def install_autostart(config_path: Path, state_dir: Path | None = None) -> tuple[bool, str]:
    """Install user-session auto-start for Linux or macOS (Windows uses the interactive PS1 helper)."""
    system = platform.system()
    if system == "Windows":
        script = Path(__file__).resolve().parent.parent / "scripts" / "install-agent-task.ps1"
        return False, f"On Windows, use the Desktop App 'Run at sign-in' button or run: powershell -File \"{script}\""
    if system == "Linux":
        unit = linux_unit_path()
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text(render_linux_systemd_unit(config_path), encoding="utf-8")
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, check=False)
            enable = subprocess.run(
                ["systemctl", "--user", "enable", "--now", LINUX_UNIT_NAME],
                capture_output=True, text=True, check=False,
            )
            if enable.returncode == 0:
                return True, f"Installed and started systemd user service: {unit}"
            return True, f"Wrote {unit} (enable manually if no user systemd session is active: systemctl --user enable --now {LINUX_UNIT_NAME})"
        return True, f"Wrote systemd user unit to {unit} (systemctl not found on PATH)."
    if system == "Darwin":
        plist = macos_plist_path()
        plist.parent.mkdir(parents=True, exist_ok=True)
        resolved_state = state_dir or (Path.home() / ".local" / "state" / "tripwire")
        resolved_state.mkdir(parents=True, exist_ok=True)
        with plist.open("wb") as handle:
            plistlib.dump(build_macos_plist(config_path, resolved_state), handle)
        if shutil.which("launchctl"):
            subprocess.run(["launchctl", "unload", str(plist)], capture_output=True, check=False)
            load = subprocess.run(["launchctl", "load", "-w", str(plist)], capture_output=True, text=True, check=False)
            if load.returncode == 0:
                return True, f"Installed and loaded macOS LaunchAgent: {plist}"
        return True, f"Wrote macOS LaunchAgent plist to {plist}."
    return False, f"Auto-start is not supported on {system}."


def uninstall_autostart() -> tuple[bool, str]:
    """Remove user-session auto-start for Linux or macOS."""
    system = platform.system()
    if system == "Windows":
        script = Path(__file__).resolve().parent.parent / "scripts" / "uninstall-agent-task.ps1"
        return False, f"On Windows, use the Desktop App or run: powershell -File \"{script}\""
    if system == "Linux":
        unit = linux_unit_path()
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "--user", "disable", "--now", LINUX_UNIT_NAME], capture_output=True, check=False)
        if unit.exists():
            unit.unlink()
            if shutil.which("systemctl"):
                subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, check=False)
            return True, f"Removed systemd user service: {unit}"
        return True, "systemd user service was not installed."
    if system == "Darwin":
        plist = macos_plist_path()
        if plist.exists():
            if shutil.which("launchctl"):
                subprocess.run(["launchctl", "unload", "-w", str(plist)], capture_output=True, check=False)
            plist.unlink()
            return True, f"Removed macOS LaunchAgent: {plist}"
        return True, "macOS LaunchAgent was not installed."
    return False, f"Auto-start is not supported on {system}."

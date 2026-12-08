"""Explicit Windows-only launcher for the guarded PowerShell BitLocker helper."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path


class HardeningError(RuntimeError):
    """Raised when the requested protection action cannot be launched safely."""


def bitlocker_script_path() -> Path:
    """Locate the installed package resource (works from source, wheel, and frozen exe)."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        bundled = Path(getattr(sys, "_MEIPASS")) / "tripwire" / "scripts" / "enable-bitlocker.ps1"
        if bundled.is_file():
            return bundled
    try:
        path = resources.files("tripwire").joinpath("scripts", "enable-bitlocker.ps1")
        resolved = Path(str(path))
    except (AttributeError, TypeError, ModuleNotFoundError) as exc:
        raise HardeningError(f"BitLocker helper resource is unavailable: {exc}") from exc
    if not resolved.is_file():
        raise HardeningError(f"BitLocker helper not found: {resolved}")
    return resolved


def launch_bitlocker_setup(recovery_key_path: str | Path) -> None:
    """Request UAC and open a dedicated PowerShell console for explicit setup.

    The PowerShell script performs its own edition/admin/TPM/preflight checks,
    asks for two typed confirmations, writes the recovery key before enabling,
    and does not send key material back to Python or TripWire logs.
    """
    if os.name != "nt":
        raise HardeningError("BitLocker setup is only available on Windows.")
    path = Path(recovery_key_path).expanduser()
    if not path.is_absolute():
        raise HardeningError("Choose an absolute recovery-key file path on a drive other than the Windows system drive.")
    script = bitlocker_script_path()
    powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"
    args = subprocess.list2cmdline([
        "-NoLogo", "-NoProfile", "-NoExit", "-ExecutionPolicy", "Bypass", "-File", str(script),
        "-RecoveryKeyPath", str(path),
    ])
    try:
        import ctypes

        result = ctypes.windll.shell32.ShellExecuteW(None, "runas", powershell, args, None, 1)
    except Exception as exc:
        raise HardeningError(f"Could not request an elevated PowerShell window: {exc}") from exc
    if result <= 32:
        raise HardeningError(f"Windows could not launch the BitLocker helper (ShellExecute code {result}).")

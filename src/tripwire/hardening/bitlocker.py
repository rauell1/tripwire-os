"""Windows-only launchers for TripWire's guarded PowerShell helpers.

Every helper that changes Windows does its own safety checks, asks for a
typed confirmation in its own window and records the change in the change
journal before making it (see ``scripts/TripWire-Journal.ps1``). Python only
starts the helper; secrets such as PINs and recovery keys never pass through
TripWire's Python code or logs.
"""

from __future__ import annotations

import ntpath
import os
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path

from ..core.process import hidden_subprocess_kwargs


class HardeningError(RuntimeError):
    """Raised when the requested protection action cannot be launched safely."""


# Helpers the app may start, so a typo can never launch something else.
KNOWN_SCRIPTS = frozenset({
    "enable-bitlocker.ps1",
    "set-bitlocker-pin.ps1",
    "encrypt-vault-drive.ps1",
    "apply-hardening.ps1",
    "restore-windows.ps1",
})


def script_path(name: str) -> Path:
    """Locate a packaged helper (works from source, wheel, and frozen exe)."""
    if name not in KNOWN_SCRIPTS:
        raise HardeningError(f"Unknown helper: {name}")
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        bundled = Path(getattr(sys, "_MEIPASS")) / "tripwire" / "scripts" / name
        if bundled.is_file():
            return bundled
    try:
        path = resources.files("tripwire").joinpath("scripts", name)
        resolved = Path(str(path))
    except (AttributeError, TypeError, ModuleNotFoundError) as exc:
        raise HardeningError(f"Helper resource is unavailable: {exc}") from exc
    if not resolved.is_file():
        raise HardeningError(f"Helper not found: {resolved}")
    return resolved


def bitlocker_script_path() -> Path:
    return script_path("enable-bitlocker.ps1")


def _powershell() -> str:
    return shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"


def launch_elevated_script(name: str, parameters: list[str] | None = None, *, keep_open: bool = False) -> None:
    """Ask Windows for administrator rights and open the helper in its own window.

    Returns at once; the helper talks to the user in its window.
    """
    if os.name != "nt":
        raise HardeningError("This is only available on Windows.")
    script = script_path(name)
    flags = ["-NoLogo", "-NoProfile"] + (["-NoExit"] if keep_open else []) + ["-ExecutionPolicy", "Bypass", "-File", str(script)]
    args = subprocess.list2cmdline([*flags, *(parameters or [])])
    try:
        import ctypes

        result = ctypes.windll.shell32.ShellExecuteW(None, "runas", _powershell(), args, None, 1)
    except Exception as exc:
        raise HardeningError(f"Could not request an administrator window: {exc}") from exc
    if result <= 32:
        if result == 5:
            raise HardeningError("Windows did not give administrator permission, so nothing was changed.")
        raise HardeningError(f"Windows could not start the helper (ShellExecute code {result}).")


def _ps_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def build_wait_command(script: Path, parameters: list[str]) -> str:
    """PowerShell that starts the helper as administrator, waits, and passes on its exit code."""
    arguments = ["-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), *parameters]
    # Start-Process joins ArgumentList with spaces, so each item that may hold
    # a space is wrapped in double quotes here.
    quoted = ", ".join(_ps_single_quote(f'"{item}"' if (" " in item or not item) else item) for item in arguments)
    return (
        "$ErrorActionPreference = 'Stop'; "
        "try { "
        f"$p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList @({quoted}); "
        "exit $p.ExitCode "
        "} catch { exit 90 }"
    )


# Exit code when the user said No to the Windows permission prompt.
ELEVATION_REFUSED = 90


def run_elevated_script_and_wait(name: str, parameters: list[str] | None = None, *, timeout: float = 4 * 3600) -> int:
    """Run a helper as administrator and wait for it. Returns its exit code.

    Call this from a background thread: it blocks until the helper window closes.
    """
    if os.name != "nt":
        raise HardeningError("This is only available on Windows.")
    script = script_path(name)
    command = build_wait_command(script, list(parameters or []))
    try:
        completed = subprocess.run(
            [_powershell(), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
            capture_output=True, text=True, timeout=timeout, check=False, **hidden_subprocess_kwargs(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HardeningError(f"The helper could not be run: {exc}") from exc
    return completed.returncode


def launch_bitlocker_setup(recovery_key_path: str | Path) -> None:
    """Open the guarded BitLocker setup for the Windows drive."""
    path = Path(recovery_key_path).expanduser()
    if not path.is_absolute():
        raise HardeningError("Choose an absolute recovery-key file path on a drive other than the Windows system drive.")
    launch_elevated_script("enable-bitlocker.ps1", ["-RecoveryKeyPath", str(path)], keep_open=True)


def launch_pin_setup(backup_key_path: str | Path | None = None) -> None:
    """Open the guarded startup PIN setup."""
    params: list[str] = []
    if backup_key_path:
        path = Path(backup_key_path).expanduser()
        if not path.is_absolute():
            raise HardeningError("Choose a full path for the recovery key copy.")
        params = ["-BackupKeyPath", str(path)]
    launch_elevated_script("set-bitlocker-pin.ps1", params)


def launch_vault_encryption(mount_point: str, recovery_key_path: str | Path) -> None:
    """Open the guarded USB vault encryption."""
    mount = mount_point.rstrip("\\/").upper()
    if len(mount) != 2 or not mount[0].isalpha() or mount[1] != ":":
        raise HardeningError("The vault drive must have a drive letter such as E:.")
    key = str(recovery_key_path)
    if not ntpath.isabs(key) or not ntpath.splitdrive(key)[0]:
        raise HardeningError("Choose a full path for the vault's recovery key, on another drive.")
    if ntpath.splitdrive(key)[0].upper() == mount:
        raise HardeningError("The recovery key must not be saved on the drive it unlocks.")
    launch_elevated_script("encrypt-vault-drive.ps1", ["-MountPoint", mount, "-RecoveryKeyPath", key])


def launch_hardening(action: str) -> None:
    if action not in {"LockoutPolicy", "IdleLock"}:
        raise HardeningError(f"Unknown protection setting: {action}")
    launch_elevated_script("apply-hardening.ps1", ["-Action", action])

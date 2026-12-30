"""The red Lost Mode picture on the Windows lock screen, and putting the old picture back.

The backup is only deleted once Windows confirms the old picture is back, so a
restore that fails (a busy computer, a missing file) is tried again later.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import textwrap
import threading
from pathlib import Path
from typing import Callable

from .process import hidden_subprocess_kwargs

BACKUP_FILE = "lockscreen-backup.json"
BANNER_FILE = "lost-mode-lockscreen.png"
WINDOWS_DEFAULT_LOCKSCREEN = Path(r"C:\WINDOWS\Web\Screen\img100.jpg")
TEXT_TOP = 520  # of 1080
# Applying and restoring never overlap.
_CHANGE_LOCK = threading.Lock()


def _is_tripwire_banner(path_str: str | None) -> bool:
    if not path_str:
        return False
    return re.split(r"[\\/]", path_str)[-1].casefold() == BANNER_FILE.casefold()


def generate_lost_mode_banner(output_path: Path, message: str, *, width: int = 1920, height: int = 1080) -> Path:
    """Render a high-contrast crimson Lost Mode warning PNG for the lock screen."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    note = (message or "").strip() or "This laptop has been reported lost or stolen. Please return it to its owner."

    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (width, height), color=(153, 27, 27))
    draw = ImageDraw.Draw(img)

    draw.rectangle([48, 48, width - 48, height - 48], outline=(248, 113, 113), width=6)
    # Windows draws its clock and date over the upper half, so all text stays below it.
    draw.rectangle([96, TEXT_TOP, width - 96, height - 110], fill=(127, 29, 29), outline=(252, 165, 165), width=3)

    def _load_font(size: int, bold: bool = False):
        candidates = (
            [r"C:\Windows\Fonts\segoeuib.ttf", r"C:\Windows\Fonts\arialbd.ttf"]
            if bold
            else [r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\arial.ttf"]
        )
        for path in candidates:
            if os.path.isfile(path):
                try:
                    return ImageFont.truetype(path, size)
                except OSError:
                    continue
        return ImageFont.load_default(size)

    title_font = _load_font(56, bold=True)
    body_font = _load_font(40, bold=False)
    sub_font = _load_font(28, bold=False)

    title = "TRIPWIRE OS - LOST MODE ACTIVE"
    draw.text((width // 2, TEXT_TOP + 60), title, fill=(255, 255, 255), font=title_font, anchor="mm")

    lines = textwrap.wrap(note, width=64)[:5]
    start_y = TEXT_TOP + 140
    line_gap = 52
    for idx, line in enumerate(lines):
        draw.text((width // 2, start_y + idx * line_gap), line, fill=(254, 242, 242), font=body_font, anchor="mm")

    footer = "This laptop is tracked and locked by its owner."
    draw.text((width // 2, height - 145), footer, fill=(254, 202, 202), font=sub_font, anchor="mm")

    temp = output_path.with_suffix(".tmp.png")
    img.save(temp, format="PNG")
    os.replace(temp, output_path)
    return output_path


def _powershell_exe() -> str:
    return shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"


def _run_powershell(script: str) -> subprocess.CompletedProcess[str] | None:
    """Run a short script; None when it could not start or Windows was too busy to finish it."""
    try:
        return subprocess.run(
            [_powershell_exe(), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=30, check=False, **hidden_subprocess_kwargs(),
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _get_windows_lockscreen_path() -> str | None:
    """The current picture's path, "" when Windows names none, None when Windows did not answer."""
    if os.name != "nt":
        return None
    res = _run_powershell(
        "$ErrorActionPreference = 'Stop'; "
        "[Windows.System.UserProfile.LockScreen,Windows.System.UserProfile,ContentType=WindowsRuntime] | Out-Null; "
        "$f = [Windows.System.UserProfile.LockScreen]::OriginalImageFile; "
        "if ($f) { Write-Output $f.LocalPath }"
    )
    if res is None or res.returncode != 0:
        return None
    return res.stdout.strip()


def _set_windows_lockscreen_image(image_path: Path) -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Lock screen wallpaper is only supported on Windows."
    if not image_path.is_file():
        return False, f"Image not found: {image_path}"
    escaped = str(image_path.resolve()).replace("'", "''")
    script = (
        # Without this a refused change would still reach the final "OK".
        "$ErrorActionPreference = 'Stop'; "
        "Add-Type -AssemblyName System.Runtime.WindowsRuntime; "
        "[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime] | Out-Null; "
        "[Windows.System.UserProfile.LockScreen,Windows.System.UserProfile,ContentType=WindowsRuntime] | Out-Null; "
        "$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; "
        "$asTaskAction = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]; "
        f"$op = [Windows.Storage.StorageFile]::GetFileFromPathAsync('{escaped}'); "
        "$task = $asTask.MakeGenericMethod([Windows.Storage.StorageFile]).Invoke($null, @($op)); "
        "$task.Wait(); $file = $task.Result; "
        "$setOp = [Windows.System.UserProfile.LockScreen]::SetImageFileAsync($file); "
        "$setTask = $asTaskAction.Invoke($null, @($setOp)); "
        "$setTask.Wait(); Write-Output 'OK'"
    )
    res = _run_powershell(script)
    if res is None:
        return False, "Could not set Windows Lock Screen: Windows did not answer in time."
    if res.returncode == 0 and "OK" in res.stdout:
        return True, "Windows Lock Screen updated."
    detail = (res.stderr or res.stdout or "unknown error").strip()
    return False, f"Could not set Windows Lock Screen: {detail}"


def _read_backup(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def apply_lost_mode_lockscreen(state_dir: str | Path, message: str) -> tuple[bool, str]:
    """Remember the current lock screen picture, then show the red Lost Mode one."""
    if os.name != "nt":
        return False, "The Lost Mode lock screen is Windows-only."
    directory = Path(state_dir).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    backup_path = directory / BACKUP_FILE
    banner_path = directory / BANNER_FILE
    with _CHANGE_LOCK:
        if not backup_path.exists():
            original = _get_windows_lockscreen_path()
            if original is None:
                return False, "Lock screen left as it is: the current picture could not be read, so it could not be put back."
            if _is_tripwire_banner(original):
                original = ""
            backup_path.write_text(json.dumps({"original_path": original}, indent=2) + "\n", encoding="utf-8")
        try:
            generate_lost_mode_banner(banner_path, message)
        except Exception as exc:
            return False, f"Could not render Lost Mode banner: {exc}"
        ok, detail = _set_windows_lockscreen_image(banner_path)
        if ok:
            # How Windows names our picture, to tell it from one the owner picks later.
            data = _read_backup(backup_path)
            data["shown_as"] = _get_windows_lockscreen_path()
            backup_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return ok, detail


def restore_pending(state_dir: str | Path) -> bool:
    """True while TripWire still has a lock screen picture to put back."""
    directory = Path(state_dir).expanduser()
    return (directory / BACKUP_FILE).is_file() or (directory / BANNER_FILE).is_file()


def restore_lockscreen(state_dir: str | Path, *, force: bool = False,
                       unless: Callable[[], bool] | None = None) -> tuple[bool, str]:
    """Put the owner's lock screen picture back, or a standard Windows one if it is gone.

    A picture the owner chose in the meantime is left alone. ``force`` replaces
    whatever is shown, for a red picture that Windows reports under another name.
    """
    if os.name != "nt":
        return False, "Lock screen restore is Windows-only."
    directory = Path(state_dir).expanduser()
    backup_path = directory / BACKUP_FILE
    with _CHANGE_LOCK:
        if unless is not None and unless():
            return False, "Lost Mode is on; the lock screen stays as it is."
        backup = _read_backup(backup_path)
        if not force:
            current = _get_windows_lockscreen_path()
            if current is None:
                return False, "Windows did not answer; the lock screen will be restored later."
            shown_as = backup.get("shown_as")
            # A backup without "shown_as" comes from an interrupted or older change: restore it.
            ours = _is_tripwire_banner(current) or (backup_path.is_file() and (not shown_as or current == shown_as))
            if not ours:
                _forget(directory)
                return True, "The lock screen does not show a TripWire picture."
        original = backup.get("original_path")
        candidates = [Path(original)] if isinstance(original, str) and original and not _is_tripwire_banner(original) else []
        candidates.append(WINDOWS_DEFAULT_LOCKSCREEN)
        candidates.extend(sorted(WINDOWS_DEFAULT_LOCKSCREEN.parent.glob("*.jpg")))
        detail = "No picture to restore was found."
        for candidate in candidates:
            if not candidate.is_file():
                continue
            ok, detail = _set_windows_lockscreen_image(candidate)
            if ok:
                _forget(directory)
                return True, "Your lock screen picture is back." if str(candidate) == original else "The lock screen shows a standard Windows picture again."
        return False, detail


def _forget(directory: Path) -> None:
    for name in (BACKUP_FILE, BANNER_FILE):
        try:
            (directory / name).unlink(missing_ok=True)
        except OSError:
            pass

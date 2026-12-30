"""Generate and apply a pre-logon red Lost Mode Windows Lock Screen banner, with auto-restore."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import textwrap
from pathlib import Path

from .process import hidden_subprocess_kwargs

BACKUP_FILE = "lockscreen-backup.json"
BANNER_FILE = "lost-mode-lockscreen.png"
WINDOWS_DEFAULT_LOCKSCREEN = Path(r"C:\WINDOWS\Web\Screen\img100.jpg")


def _is_tripwire_banner(path_str: str | None) -> bool:
    if not path_str:
        return False
    return Path(path_str).name.casefold() == BANNER_FILE.casefold()


def generate_lost_mode_banner(output_path: Path, message: str, *, width: int = 1920, height: int = 1080) -> Path:
    """Render a high-contrast crimson Lost Mode warning PNG for the lock screen."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    note = (message or "").strip() or "This laptop has been reported lost or stolen. Please return it to its owner."

    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (width, height), color=(153, 27, 27))
    draw = ImageDraw.Draw(img)

    # Outer accent border + subtle inner card
    draw.rectangle([48, 48, width - 48, height - 48], outline=(248, 113, 113), width=6)
    draw.rectangle([96, 180, width - 96, height - 180], fill=(127, 29, 29), outline=(252, 165, 165), width=3)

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
        return ImageFont.load_default()

    title_font = _load_font(72, bold=True)
    body_font = _load_font(48, bold=False)
    sub_font = _load_font(32, bold=False)

    title = "TRIPWIRE OS - LOST MODE ACTIVE"
    draw.text((width // 2, 290), title, fill=(255, 255, 255), font=title_font, anchor="mm")

    lines = textwrap.wrap(note, width=42)[:6]
    start_y = 460
    line_gap = 68
    for idx, line in enumerate(lines):
        draw.text((width // 2, start_y + idx * line_gap), line, fill=(254, 242, 242), font=body_font, anchor="mm")

    footer = "This laptop is tracked and locked by its owner."
    draw.text((width // 2, height - 250), footer, fill=(254, 202, 202), font=sub_font, anchor="mm")

    temp = output_path.with_suffix(".tmp.png")
    img.save(temp, format="PNG")
    os.replace(temp, output_path)
    return output_path


def _powershell_exe() -> str:
    return shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"


def _get_windows_lockscreen_path() -> str | None:
    if os.name != "nt":
        return None
    script = (
        "[Windows.System.UserProfile.LockScreen,Windows.System.UserProfile,ContentType=WindowsRuntime] | Out-Null; "
        "$f = [Windows.System.UserProfile.LockScreen]::OriginalImageFile; "
        "if ($f) { Write-Output $f.LocalPath }"
    )
    res = subprocess.run(
        [_powershell_exe(), "-NoLogo", "-NoProfile", "-Command", script],
        capture_output=True, text=True, timeout=10, check=False, **hidden_subprocess_kwargs(),
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    return None


def _set_windows_lockscreen_image(image_path: Path) -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Lock screen wallpaper is only supported on Windows."
    if not image_path.is_file():
        return False, f"Image not found: {image_path}"
    escaped = str(image_path.resolve()).replace("'", "''")
    script = (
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
    res = subprocess.run(
        [_powershell_exe(), "-NoLogo", "-NoProfile", "-Command", script],
        capture_output=True, text=True, timeout=15, check=False, **hidden_subprocess_kwargs(),
    )
    if res.returncode == 0 and "OK" in res.stdout:
        return True, "Windows Lock Screen updated."
    detail = (res.stderr or res.stdout or "unknown error").strip()
    return False, f"Could not set Windows Lock Screen: {detail}"


def apply_lost_mode_lockscreen(state_dir: str | Path, message: str) -> tuple[bool, str]:
    """Back up the user's current Windows lock screen and replace it with the red Lost Mode banner."""
    if os.name != "nt":
        return False, "Pre-logon lock screen banner is Windows-only."
    directory = Path(state_dir).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    backup_path = directory / BACKUP_FILE
    if not backup_path.exists():
        original = _get_windows_lockscreen_path()
        if _is_tripwire_banner(original):
            original = str(WINDOWS_DEFAULT_LOCKSCREEN) if WINDOWS_DEFAULT_LOCKSCREEN.is_file() else None
        backup_path.write_text(json.dumps({"original_path": original}, indent=2) + "\n", encoding="utf-8")
    banner_path = directory / BANNER_FILE
    try:
        generate_lost_mode_banner(banner_path, message)
    except Exception as exc:
        return False, f"Could not render Lost Mode banner: {exc}"
    return _set_windows_lockscreen_image(banner_path)


def restore_lockscreen(state_dir: str | Path) -> tuple[bool, str]:
    """Restore the user's original Windows lock screen image when Lost Mode is cleared."""
    if os.name != "nt":
        return False, "Pre-logon lock screen restore is Windows-only."
    directory = Path(state_dir).expanduser()
    backup_path = directory / BACKUP_FILE
    banner_path = directory / BANNER_FILE
    restored = False
    msg = "No lock screen backup to restore."
    if backup_path.is_file():
        try:
            data = json.loads(backup_path.read_text(encoding="utf-8"))
            original = data.get("original_path") if isinstance(data, dict) else None
            if original and not _is_tripwire_banner(original) and Path(original).is_file():
                restored, msg = _set_windows_lockscreen_image(Path(original))
        except (OSError, json.JSONDecodeError) as exc:
            msg = f"Could not read lock screen backup: {exc}"
        backup_path.unlink(missing_ok=True)
    if not restored:
        current = _get_windows_lockscreen_path()
        if _is_tripwire_banner(current) and WINDOWS_DEFAULT_LOCKSCREEN.is_file():
            restored, msg = _set_windows_lockscreen_image(WINDOWS_DEFAULT_LOCKSCREEN)
    banner_path.unlink(missing_ok=True)
    return restored, msg

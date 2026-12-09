"""GitHub release checker and SHA-256 verified self-updater for TripWire OS."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Any, Callable

from .. import __version__
from .process import clean_pyinstaller_env, hidden_subprocess_kwargs

GITHUB_OWNER = "rauell1"
GITHUB_REPO = "tripwire-os"
RELEASES_API_URL = f"https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}/releases/latest"
RELEASES_PAGE_URL = f"https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases"
PAGES_URL = f"https://{GITHUB_OWNER}.github.io/{GITHUB_REPO}/"

_ALLOWED_DOWNLOAD_HOSTS = {
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
}


class UpdateError(RuntimeError):
    """Raised when checking, verifying, or applying a GitHub release update fails."""


@dataclass(slots=True)
class ReleaseAsset:
    """A downloadable file attached to a GitHub release."""

    name: str
    download_url: str
    size: int = 0
    sha256: str | None = None


@dataclass(slots=True)
class UpdateCheckResult:
    """Structured result from checking the latest GitHub release."""

    current_version: str
    latest_version: str
    update_available: bool
    tag_name: str
    release_name: str
    published_at: str
    html_url: str
    body: str = ""
    assets: list[ReleaseAsset] = field(default_factory=list)
    checksums_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_version": self.current_version,
            "latest_version": self.latest_version,
            "update_available": self.update_available,
            "tag_name": self.tag_name,
            "release_name": self.release_name,
            "published_at": self.published_at,
            "html_url": self.html_url,
            "pages_url": PAGES_URL,
            "checksums_url": self.checksums_url,
            "assets": [
                {
                    "name": item.name,
                    "download_url": item.download_url,
                    "size": item.size,
                    "sha256": item.sha256,
                }
                for item in self.assets
            ],
        }


def is_frozen_executable() -> bool:
    """Return True when running from a PyInstaller standalone executable."""
    return bool(getattr(sys, "frozen", False))


def parse_version(raw: str) -> tuple[int, ...]:
    """Parse a release tag or semantic version string into a numeric tuple."""
    cleaned = raw.strip().lstrip("vV")
    core = re.split(r"[-+]", cleaned, maxsplit=1)[0]
    parts = [part for part in core.split(".") if part]
    if not parts or not all(part.isdigit() for part in parts):
        raise ValueError(f"Invalid version string: {raw!r}")
    return tuple(int(part) for part in parts)


def is_newer_version(latest: str, current: str) -> bool:
    """Return True when latest is strictly newer than current."""
    latest_parts = parse_version(latest)
    current_parts = parse_version(current)
    max_len = max(len(latest_parts), len(current_parts))
    padded_latest = latest_parts + (0,) * (max_len - len(latest_parts))
    padded_current = current_parts + (0,) * (max_len - len(current_parts))
    return padded_latest > padded_current


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse a standard SHA256SUMS.txt manifest into {filename: lowercase_sha256}."""
    checksums: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Fa-f0-9]{64})\s+\*?(.+)$", line)
        if not match:
            continue
        digest = match.group(1).lower()
        name = Path(match.group(2).strip()).name
        if name:
            checksums[name] = digest
    return checksums


def compute_file_sha256(path: Path) -> str:
    """Compute the lowercase SHA-256 hex digest of a file."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def verify_file_sha256(path: Path, expected_sha256: str) -> bool:
    """Return True if path matches expected_sha256 using constant-time comparison."""
    expected = expected_sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        return False
    actual = compute_file_sha256(path)
    return hmac.compare_digest(actual, expected)


def _validate_https_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise UpdateError(f"Refusing non-HTTPS update URL: {url}")
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_DOWNLOAD_HOSTS and not host.endswith(".githubusercontent.com"):
        raise UpdateError(f"Refusing untrusted update host: {host or 'unknown'}")


class _ValidatingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Apply the HTTPS + GitHub host allowlist to every redirect hop, not just the first URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 (stdlib signature)
        _validate_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_ValidatingRedirectHandler())


def _urlopen(request: urllib.request.Request, timeout: float):
    return _OPENER.open(request, timeout=timeout)


def _http_get_bytes(url: str, timeout: float = 15.0) -> bytes:
    _validate_https_url(url)
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"TripWire-OS/{__version__}",
        },
    )
    try:
        with _urlopen(request, timeout) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise UpdateError("No published GitHub release was found yet for this repository.") from exc
        if exc.code == 403:
            raise UpdateError("GitHub API rate limit reached. Try again shortly or visit the releases page.") from exc
        raise UpdateError(f"GitHub request failed with HTTP {exc.code}: {exc.reason}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpdateError(f"Could not reach GitHub Releases: {exc}") from exc


def check_for_updates(
    current_version: str = __version__,
    *,
    timeout: float = 12.0,
    api_url: str = RELEASES_API_URL,
    fetcher: Callable[[str, float], bytes] | None = None,
) -> UpdateCheckResult:
    """Query GitHub Releases for the latest version and its SHA-256 manifest."""
    fetch = fetcher or _http_get_bytes
    raw = fetch(api_url, timeout)
    try:
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("unexpected JSON root")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise UpdateError(f"GitHub returned unreadable release metadata: {exc}") from exc

    tag_name = str(payload.get("tag_name") or "").strip()
    if not tag_name:
        raise UpdateError("Latest GitHub release is missing a tag_name.")
    latest_version = tag_name.lstrip("vV")

    raw_assets = payload.get("assets") or []
    assets: list[ReleaseAsset] = []
    checksums_url: str | None = None
    for item in raw_assets:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        download_url = str(item.get("browser_download_url") or "").strip()
        if not name or not download_url:
            continue
        if name.upper() == "SHA256SUMS.TXT":
            checksums_url = download_url
        assets.append(
            ReleaseAsset(
                name=name,
                download_url=download_url,
                size=int(item.get("size") or 0),
            )
        )

    checksums: dict[str, str] = {}
    if checksums_url:
        try:
            checksum_bytes = fetch(checksums_url, timeout)
            checksums = parse_sha256sums(checksum_bytes.decode("utf-8", errors="replace"))
        except UpdateError:
            checksums = {}

    for asset in assets:
        if asset.name in checksums:
            asset.sha256 = checksums[asset.name]

    try:
        available = is_newer_version(latest_version, current_version)
    except ValueError as exc:
        raise UpdateError(f"Could not compare release version {tag_name!r}: {exc}") from exc

    return UpdateCheckResult(
        current_version=current_version,
        latest_version=latest_version,
        update_available=available,
        tag_name=tag_name,
        release_name=str(payload.get("name") or tag_name),
        published_at=str(payload.get("published_at") or ""),
        html_url=str(payload.get("html_url") or RELEASES_PAGE_URL),
        body=str(payload.get("body") or ""),
        assets=assets,
        checksums_url=checksums_url,
    )


def select_asset_for_platform(
    result: UpdateCheckResult,
    *,
    frozen: bool | None = None,
    system: str | None = None,
) -> ReleaseAsset | None:
    """Choose the right release artifact for the current installation type and OS."""
    is_frozen = is_frozen_executable() if frozen is None else frozen
    os_name = (system or platform.system()).casefold()

    if is_frozen and os_name == "windows":
        for asset in result.assets:
            lower = asset.name.casefold()
            if lower.endswith(".exe") and "tripwire" in lower:
                return asset
        return None

    for asset in result.assets:
        if asset.name.casefold().endswith(".whl"):
            return asset

    if os_name == "windows":
        for asset in result.assets:
            if asset.name.casefold().endswith(".exe") and "tripwire" in asset.name.casefold():
                return asset
    return None


def download_and_verify_asset(
    asset: ReleaseAsset,
    dest_dir: Path,
    expected_sha256: str | None = None,
    *,
    timeout: float = 60.0,
    progress_callback: Callable[[int, int], None] | None = None,
    stage_callback: Callable[[str], None] | None = None,
) -> Path:
    """Download a release asset and strictly verify its SHA-256 checksum."""
    digest = (expected_sha256 or asset.sha256 or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise UpdateError(
            f"Refusing to install {asset.name}: no valid SHA-256 checksum was found in SHA256SUMS.txt."
        )
    _validate_https_url(asset.download_url)
    dest_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(asset.name).name
    target = dest_dir / safe_name
    part = dest_dir / f".{safe_name}.part"

    request = urllib.request.Request(
        asset.download_url,
        headers={"User-Agent": f"TripWire-OS/{__version__}"},
    )
    hasher = hashlib.sha256()
    if stage_callback:
        stage_callback("downloading")
    try:
        with _urlopen(request, timeout) as response, part.open("wb") as handle:
            content_length = response.headers.get("Content-Length")
            total_bytes = int(content_length) if content_length and content_length.isdigit() else max(0, int(asset.size or 0))
            downloaded = 0
            if progress_callback:
                progress_callback(0, total_bytes)
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
                handle.write(chunk)
                downloaded += len(chunk)
                if progress_callback:
                    progress_callback(downloaded, total_bytes)
            handle.flush()
            os.fsync(handle.fileno())
    except UpdateError:
        try:
            part.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        try:
            part.unlink(missing_ok=True)
        except OSError:
            pass
        raise UpdateError(f"Download failed for {safe_name}: {exc}") from exc

    if stage_callback:
        stage_callback("verifying")
    actual = hasher.hexdigest().lower()
    if not hmac.compare_digest(actual, digest):
        try:
            part.unlink(missing_ok=True)
        except OSError:
            pass
        raise UpdateError(
            f"SHA-256 verification failed for {safe_name}. Expected {digest}, got {actual}. File was discarded."
        )

    os.replace(part, target)
    if stage_callback:
        stage_callback("verified")
    return target


VERSIONED_EXE_PATTERN = re.compile(r"^TripWireOS-v\d+\.\d+\.\d+-windows-x64\.exe$", re.IGNORECASE)
AGENT_TASK_NAME = "TripWireAgent"
START_MENU_SHORTCUT_NAME = "TripWire OS.lnk"


def updated_executable_path(current: PurePath, downloaded_name: str) -> PurePath:
    """Where the updated exe should live after the swap.

    A release exe is named after its version (``TripWireOS-v1.4.0-...exe``).
    Swapping a new build in under the old name left files called v1.0.0 that
    really ran a later version, so a versioned name follows the new release.
    Any name the user picked themselves is kept.
    """
    if (
        VERSIONED_EXE_PATTERN.match(current.name)
        and VERSIONED_EXE_PATTERN.match(downloaded_name)
        and current.name.casefold() != downloaded_name.casefold()
    ):
        return current.with_name(downloaded_name)
    return current


def _ps_quote(value: str | PurePath) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def build_windows_swap_script(
    *,
    pid: int,
    source: PurePath,
    target: PurePath,
    renamed: PurePath,
    relaunch_args: list[str] | None = None,
    restart_agent_task: bool = False,
) -> str:
    """PowerShell that waits for the app to exit, swaps the exe and relaunches it.

    When ``renamed`` differs from ``target`` the new exe takes the new name,
    and the sign-in task and Start menu shortcut are pointed at it. If the
    task cannot be updated (for example it was registered by an
    administrator), the old name is kept so the agent still starts.
    """
    args_literal = ", ".join(_ps_quote(item) for item in (relaunch_args or []))
    relaunch_line = (
        f"Start-Process -FilePath $final -ArgumentList @({args_literal})"
        if args_literal
        else "Start-Process -FilePath $final"
    )
    lines = [
        "$ErrorActionPreference = 'Stop'",
        f"$pidToWait = {int(pid)}",
        f"$source = {_ps_quote(source)}",
        f"$target = {_ps_quote(target)}",
        f"$renamed = {_ps_quote(renamed)}",
        f"$backup = {_ps_quote(target.with_suffix('.exe.old'))}",
        f"$taskName = {_ps_quote(AGENT_TASK_NAME)}",
        f"$shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) {_ps_quote(START_MENU_SHORTCUT_NAME)}",
        "$logDir = Join-Path $env:LOCALAPPDATA 'TripWire'",
        "$logFile = Join-Path $logDir 'update-swap.log'",
        "function Write-SwapLog([string]$msg) {",
        "  try {",
        "    if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }",
        "    Add-Content -LiteralPath $logFile -Value \"$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $msg\" -Encoding UTF8",
        "  } catch { }",
        "}",
        "Write-SwapLog \"Swap started: pid=$pidToWait source=$source target=$target renamed=$renamed\"",
        "try {",
        "  $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue",
        "  if ($task -and $task.State -eq 'Running') {",
        "    try { Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch { }",
        "  }",
        "  for ($i = 0; $i -lt 120; $i++) {",
        "    $guiAlive = Get-Process -Id $pidToWait -ErrorAction SilentlyContinue",
        "    $otherAlive = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $target })",
        "    if (-not $guiAlive -and $otherAlive.Count -eq 0) { break }",
        "    Start-Sleep -Milliseconds 500",
        "  }",
        "  Start-Sleep -Milliseconds 800",
        "  Get-ChildItem Env: | Where-Object { $_.Name -eq '_MEIPASS2' -or $_.Name -like '_PYI_*' -or $_.Name -eq 'TCL_LIBRARY' -or $_.Name -eq 'TK_LIBRARY' } | ForEach-Object { Remove-Item ('Env:' + $_.Name) -ErrorAction SilentlyContinue }",
        "  $final = $target",
        "  if ($renamed -ne $target) {",
        "    $final = $renamed",
        "    if ($task -and $task.Actions.Count -gt 0 -and $task.Actions[0].Execute -eq $target) {",
        "      try {",
        "        $action = $task.Actions[0]",
        "        $action.Execute = $renamed",
        "        Set-ScheduledTask -TaskName $taskName -Action $action -ErrorAction Stop | Out-Null",
        "      } catch {",
        "        $final = $target",
        "      }",
        "    }",
        "  }",
        "  if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue }",
        "  if (Test-Path -LiteralPath $target) {",
        "    $moved = $false",
        "    for ($i = 0; $i -lt 15; $i++) {",
        "      try {",
        "        Move-Item -LiteralPath $target -Destination $backup -Force",
        "        $moved = $true",
        "        break",
        "      } catch {",
        "        Start-Sleep -Milliseconds 500",
        "      }",
        "    }",
        "    if (-not $moved) { throw \"Could not move locked target executable: $target\" }",
        "  }",
        "  try {",
        "    $copied = $false",
        "    for ($i = 0; $i -lt 15; $i++) {",
        "      try {",
        "        Copy-Item -LiteralPath $source -Destination $final -Force",
        "        $copied = $true",
        "        break",
        "      } catch {",
        "        Start-Sleep -Milliseconds 500",
        "      }",
        "    }",
        "    if (-not $copied) { throw \"Could not copy verified update to: $final\" }",
        "  } catch {",
        "    if (Test-Path -LiteralPath $backup) { Move-Item -LiteralPath $backup -Destination $target -Force -ErrorAction SilentlyContinue }",
        "    if ($final -ne $target -and $task) {",
        "      $action = $task.Actions[0]",
        "      $action.Execute = $target",
        "      Set-ScheduledTask -TaskName $taskName -Action $action -ErrorAction SilentlyContinue | Out-Null",
        "    }",
        "    throw",
        "  }",
        "  for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $backup); $i++) {",
        "    Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue",
        "    if (Test-Path -LiteralPath $backup) { Start-Sleep -Milliseconds 500 }",
        "  }",
        "  try {",
        "    $targetDir = Split-Path -Parent $final",
        "    Get-ChildItem -LiteralPath $targetDir -Filter 'TripWireOS-*.exe.old' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue",
        "  } catch { }",
        "  if (Test-Path -LiteralPath $shortcut) {",
        "    try {",
        "      $shell = New-Object -ComObject WScript.Shell",
        "      $link = $shell.CreateShortcut($shortcut)",
        "      if ($link.TargetPath -eq $target -or $link.TargetPath -eq $final) {",
        "        $link.TargetPath = $final",
        "        $link.IconLocation = \"$final,0\"",
        "        $link.WorkingDirectory = Split-Path -Parent $final",
        "        $link.Save()",
        "      }",
        "    } catch { }",
        "  }",
        "  Write-SwapLog \"Swap succeeded; launching $final\"",
        f"  {relaunch_line}",
    ]
    if restart_agent_task:
        lines += [
            "  if ($task) {",
            "    Start-Sleep -Seconds 2",
            "    Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue",
            "  }",
        ]
    lines += [
        "} catch {",
        "  Write-SwapLog \"Swap FAILED: $($_.Exception.Message)\"",
        "  throw",
        "} finally {",
        "  try {",
        "    if ($PSCommandPath) {",
        "      $scriptFolder = Split-Path -Parent $PSCommandPath",
        "      if ($scriptFolder -like '*tripwire-update-*') {",
        "        Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', \"ping 127.0.0.1 -n 3 >nul & rmdir /s /q `\"$scriptFolder`\"\") -WindowStyle Hidden -ErrorAction SilentlyContinue",
        "      }",
        "    }",
        "  } catch { }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def apply_update(
    downloaded_file: Path,
    *,
    frozen: bool | None = None,
    current_executable: Path | None = None,
    relaunch_args: list[str] | None = None,
    restart_agent_task: bool = False,
) -> tuple[bool, str]:
    """Apply a verified update. Returns (should_exit_now, status_message).

    With ``restart_agent_task`` the swap script also restarts the
    ``TripWireAgent`` sign-in task (if registered) so the background agent runs
    the new version immediately instead of the old one until next sign-in.
    """
    is_frozen = is_frozen_executable() if frozen is None else frozen
    suffix = downloaded_file.suffix.casefold()

    if is_frozen and os.name == "nt" and suffix == ".exe":
        target_exe = current_executable or Path(sys.executable).resolve()
        final_exe = updated_executable_path(target_exe, downloaded_file.name)
        powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"
        script_dir = Path(tempfile.mkdtemp(prefix="tripwire-update-"))
        script_path = script_dir / "apply-update.ps1"
        script_content = build_windows_swap_script(
            pid=os.getpid(),
            source=downloaded_file,
            target=target_exe,
            renamed=final_exe,
            relaunch_args=relaunch_args,
            restart_agent_task=restart_agent_task,
        )
        script_path.write_text(script_content, encoding="utf-8")
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        subprocess.Popen(
            [powershell, "-NoLogo", "-NoProfile", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", str(script_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=clean_pyinstaller_env(),
            creationflags=flags,
        )
        renamed_note = f" as {final_exe.name}" if final_exe != target_exe else ""
        return True, (
            f"Verified update staged from {downloaded_file.name}. TripWire OS will close, "
            f"swap the executable{renamed_note}, and relaunch."
        )

    if suffix == ".whl":
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--upgrade", str(downloaded_file)],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "pip exited with an error").strip()
            raise UpdateError(f"pip upgrade failed: {detail}")
        return False, f"Installed verified wheel {downloaded_file.name}. Restart TripWire OS to use the new version."

    raise UpdateError(
        f"Verified download saved to {downloaded_file}, but automatic replacement is only supported for Windows .exe and Python .whl assets."
    )

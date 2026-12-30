"""USB allowlist matching and read-only suspicious-file scanning for removable drives."""

from __future__ import annotations

from pathlib import Path
from typing import Any

SUSPICIOUS_EXTENSIONS = frozenset({
    ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".exe", ".scr", ".pif", ".msi", ".sh",
})
SUSPICIOUS_FILENAMES = frozenset({"autorun.inf", "desktop.ini"})


def _candidate_tokens(details: dict[str, Any]) -> list[str]:
    tokens: list[str] = []
    for key in ("serial", "serial_number", "pnp_device_id", "device_id", "volume_serial", "uuid", "label", "volume_name", "model", "name"):
        value = details.get(key)
        if value is not None:
            text = str(value).strip()
            if text:
                tokens.append(text.casefold())
    return tokens


def is_trusted_usb(details: dict[str, Any], trusted_devices: list[str]) -> bool:
    """Return True if any configured trusted serial/label matches this USB device."""
    cleaned = [item.strip().casefold() for item in trusted_devices if item and item.strip()]
    if not cleaned:
        return False
    tokens = _candidate_tokens(details)
    for trusted in cleaned:
        for token in tokens:
            if trusted == token or (len(trusted) >= 4 and trusted in token):
                return True
    return False


def extract_mount_path(details: dict[str, Any]) -> Path | None:
    """Extract a mounted root path from USB/external-mount event details, if present."""
    for key in ("mount_path", "drive_letter", "drive", "root_path", "path"):
        value = details.get(key)
        if not value:
            continue
        text = str(value).strip()
        if not text:
            continue
        if len(text) == 2 and text[1] == ":" and text[0].isalpha():
            text = text + "\\"
        candidate = Path(text)
        if candidate.is_dir():
            return candidate
    return None


def scan_mount_for_suspicious_files(
    mount_path: str | Path,
    *,
    max_entries: int = 200,
    max_matches: int = 20,
) -> list[str]:
    """Read-only scan of top-level entries on a removable volume for scripts/autorun files."""
    root = Path(mount_path)
    if not root.is_dir():
        return []
    matches: list[str] = []
    seen = 0
    try:
        for entry in root.iterdir():
            seen += 1
            if seen > max_entries:
                break
            try:
                if not entry.is_file():
                    continue
            except OSError:
                continue
            name_lower = entry.name.casefold()
            if name_lower in SUSPICIOUS_FILENAMES or entry.suffix.casefold() in SUSPICIOUS_EXTENSIONS:
                matches.append(entry.name)
                if len(matches) >= max_matches:
                    break
    except OSError:
        return matches
    return sorted(matches)

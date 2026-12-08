"""External-volume identity checks and safe mount-point enumeration."""

from __future__ import annotations

import ntpath
import os
import plistlib
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.process import hidden_subprocess_kwargs

from ..config import StorageSettings


@dataclass(slots=True)
class VolumeStatus:
    """Readable result for the UI/CLI; unavailable never means safe-to-write."""

    available: bool
    mount_path: str | None
    vault_path: str | None
    label: str | None = None
    uuid: str | None = None
    free_bytes: int | None = None
    reason: str = ""

    @property
    def free_mb(self) -> float | None:
        return self.free_bytes / (1024 * 1024) if self.free_bytes is not None else None


_NO_LABEL_PLACEHOLDERS = {"(no label)", "no label"}


def _run(command: list[str], timeout: float = 4.0) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            **hidden_subprocess_kwargs(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _findmnt(path: Path) -> dict[str, str]:
    result = _run(["findmnt", "--noheadings", "--pairs", "--target", str(path), "--output", "TARGET,SOURCE,FSTYPE,LABEL,UUID"])
    if not result or result.returncode != 0 or not result.stdout.strip():
        return {}
    # --pairs produces shell-style KEY="value" fields. shlex safely handles spaces.
    import shlex

    try:
        fields = shlex.split(result.stdout.strip())
        return {key: value for key, value in (field.split("=", 1) for field in fields if "=" in field)}
    except ValueError:
        return {}


def _linux_device_removable(source: str | None) -> bool:
    """Check sysfs's removable flag for a block device, including partitions."""
    if not source or not source.startswith("/dev/"):
        return False
    resolved = Path(source).resolve()
    name = resolved.name
    block_entry = Path("/sys/class/block") / name
    if not block_entry.exists():
        return False
    if (block_entry / "partition").exists():
        try:
            name = block_entry.resolve().parent.name
        except OSError:
            return False
        block_entry = Path("/sys/class/block") / name
    try:
        return (block_entry / "removable").read_text(encoding="ascii").strip() == "1"
    except OSError:
        return False


def _windows_volume_info(mount: str) -> tuple[str | None, str | None, int | None]:
    """Return (label, serial, drive type) using only Win32 APIs."""
    if os.name != "nt":
        return None, None, None
    import ctypes
    from ctypes import wintypes

    label = ctypes.create_unicode_buffer(261)
    fs_name = ctypes.create_unicode_buffer(261)
    serial = wintypes.DWORD()
    max_component = wintypes.DWORD()
    flags = wintypes.DWORD()
    ok = ctypes.windll.kernel32.GetVolumeInformationW(
        mount, label, len(label), ctypes.byref(serial), ctypes.byref(max_component), ctypes.byref(flags), fs_name, len(fs_name)
    )
    drive_type = int(ctypes.windll.kernel32.GetDriveTypeW(mount))
    if not ok:
        return None, None, drive_type
    return label.value or None, f"{serial.value:08X}", drive_type


def _mac_volume_info(mount: Path) -> dict[str, Any]:
    result = _run(["diskutil", "info", "-plist", str(mount)])
    if not result or result.returncode != 0:
        return {}
    try:
        parsed = plistlib.loads(result.stdout.encode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (plistlib.InvalidFileException, ValueError):
        return {}


def inspect_volume(settings: StorageSettings) -> VolumeStatus:
    """Validate that the configured path is a mounted external volume.

    The `allow_unverified_mount` override is deliberately explicit. It does not
    permit a missing/unmounted directory: the path must still exist (and be a
    real mount root on POSIX) so an unplugged disk cannot fall through to the
    operating-system drive's empty mount directory.
    """
    if not settings.mount_path:
        return VolumeStatus(False, None, None, reason="No external volume is configured.")
    mount = Path(settings.mount_path).expanduser()
    if not mount.exists() or not mount.is_dir():
        return VolumeStatus(False, str(mount), None, reason="Configured volume is not mounted or is not a directory.")
    if os.name != "nt" and mount.is_symlink():
        return VolumeStatus(False, str(mount), None, reason="Configured mount path must not be a symbolic link.")

    actual_label: str | None = None
    actual_uuid: str | None = None
    verified = False
    # Versions up to 1.2.0 could save the picker's "(no label)" placeholder as
    # the expected label; treat it as "no label requirement" so those drives work.
    expected_label = settings.expected_label
    if expected_label and expected_label.strip() in _NO_LABEL_PLACEHOLDERS:
        expected_label = None
    reason = ""

    if os.name == "nt":
        mount_text = os.path.abspath(str(mount))
        drive, _tail = ntpath.splitdrive(mount_text)
        if not drive:
            return VolumeStatus(False, mount_text, None, reason="On Windows, select the root of a mounted drive (for example E:\\).")
        drive_root = drive + "\\"
        if ntpath.normcase(ntpath.normpath(mount_text)) != ntpath.normcase(ntpath.normpath(drive_root)):
            return VolumeStatus(False, mount_text, None, reason="Select the volume root, not a folder inside the drive.")
        system_drive = os.environ.get("SystemDrive", "C:").rstrip("\\/")
        if ntpath.normcase(drive_root.rstrip("\\/")) == ntpath.normcase(system_drive):
            return VolumeStatus(False, drive_root, None, reason="The Windows system drive cannot be used as the external evidence vault.")
        actual_label, actual_uuid, drive_type = _windows_volume_info(drive_root)
        if not actual_uuid:
            return VolumeStatus(False, drive_root, None, actual_label, actual_uuid, reason="Could not read the Windows volume serial needed to bind writes to this drive.")
        if drive_type == 4:
            return VolumeStatus(False, drive_root, None, actual_label, actual_uuid, reason="Network drives are not accepted as an external evidence vault.")
        if drive_type not in (2, 3):
            return VolumeStatus(False, drive_root, None, actual_label, actual_uuid, reason="Select a local removable or fixed disk volume, not a CD-ROM, RAM disk, or unknown drive type.")
        label_matches = bool(expected_label and actual_label and expected_label.casefold() == actual_label.casefold())
        uuid_matches = bool(settings.expected_uuid and actual_uuid and settings.expected_uuid.replace("-", "").casefold() == actual_uuid.casefold())
        has_identity = bool(expected_label or settings.expected_uuid)
        identity_matches = has_identity and (not expected_label or label_matches) and (not settings.expected_uuid or uuid_matches)
        verified = identity_matches or settings.allow_unverified_mount
        if not verified:
            reason = "Drive identity is not verified. Save its matching volume label/serial, or explicitly allow an unverified mount."
    elif sys.platform.startswith("linux"):
        if mount.resolve() == Path("/"):
            return VolumeStatus(False, str(mount), None, reason="The operating-system root filesystem cannot be used as the external evidence vault.")
        if not os.path.ismount(mount):
            return VolumeStatus(False, str(mount), None, reason="Configured path is not a mounted volume root.")
        info = _findmnt(mount)
        actual_label = info.get("LABEL") or None
        actual_uuid = info.get("UUID") or None
        label_matches = bool(expected_label and actual_label and expected_label.casefold() == actual_label.casefold())
        uuid_matches = bool(settings.expected_uuid and actual_uuid and settings.expected_uuid.casefold() == actual_uuid.casefold())
        has_identity = bool(expected_label or settings.expected_uuid)
        identity_matches = has_identity and (not expected_label or label_matches) and (not settings.expected_uuid or uuid_matches)
        verified = identity_matches or settings.allow_unverified_mount
        if not verified:
            reason = "Volume identity is not verified. Set its matching label/UUID, or explicitly allow this mount."
    elif sys.platform == "darwin":
        if mount.resolve() == Path("/"):
            return VolumeStatus(False, str(mount), None, reason="The operating-system root filesystem cannot be used as the external evidence vault.")
        if not os.path.ismount(mount):
            return VolumeStatus(False, str(mount), None, reason="Configured path is not a mounted volume root.")
        info = _mac_volume_info(mount)
        actual_label = str(info.get("VolumeName") or mount.name or "") or None
        actual_uuid = str(info.get("VolumeUUID") or "") or None
        label_matches = bool(expected_label and actual_label and expected_label.casefold() == actual_label.casefold())
        uuid_matches = bool(settings.expected_uuid and actual_uuid and settings.expected_uuid.casefold() == actual_uuid.casefold())
        has_identity = bool(expected_label or settings.expected_uuid)
        identity_matches = has_identity and (not expected_label or label_matches) and (not settings.expected_uuid or uuid_matches)
        on_volumes = mount.parent == Path("/Volumes")
        verified = on_volumes and (identity_matches or settings.allow_unverified_mount)
        if not verified:
            reason = "Use an external volume mounted directly under /Volumes and set its matching label/UUID; the unverified override is only accepted there."
    else:
        if not os.path.ismount(mount):
            return VolumeStatus(False, str(mount), None, reason="Configured path is not a mounted volume root.")
        verified = settings.allow_unverified_mount
        if not verified:
            reason = "This operating system needs an explicit unverified-mount override or a platform-specific volume identity adapter."

    vault_path = mount / settings.vault_name
    try:
        free = shutil.disk_usage(mount).free
    except OSError as exc:
        return VolumeStatus(False, str(mount), str(vault_path), actual_label, actual_uuid, reason=f"Cannot inspect volume free space: {exc}")
    if not verified:
        return VolumeStatus(False, str(mount), str(vault_path), actual_label, actual_uuid, free, reason or "Volume identity could not be verified.")
    if free < settings.minimum_free_mb * 1024 * 1024:
        return VolumeStatus(False, str(mount), str(vault_path), actual_label, actual_uuid, free,
                            reason=f"Only {free / (1024 * 1024):.0f} MB are free; configured minimum is {settings.minimum_free_mb} MB.")
    return VolumeStatus(True, str(mount), str(vault_path), actual_label, actual_uuid, free, "External volume verified and has sufficient free space.")


def _removable_first(found: list[dict[str, str]]) -> list[dict[str, str]]:
    """Order removable drives before fixed/internal ones (stable otherwise)."""
    return sorted(found, key=lambda item: 0 if item.get("kind") == "removable" else 1)


def candidate_mounts() -> list[dict[str, str]]:
    """Enumerate mounted roots for a storage-picker UI without guessing identity."""
    found: list[dict[str, str]] = []
    if os.name == "nt":
        import ctypes

        mask = ctypes.windll.kernel32.GetLogicalDrives()
        system_drive = ntpath.normcase(os.environ.get("SystemDrive", "C:").rstrip("\\/"))
        for index in range(26):
            if not (mask & (1 << index)):
                continue
            root = f"{chr(65 + index)}:\\"
            if ntpath.normcase(root.rstrip("\\/")) == system_drive:
                continue  # never offer the Windows system drive as the "external" vault
            label, serial, drive_type = _windows_volume_info(root)
            if drive_type in (2, 3):
                # Keep an empty label empty: saving a display placeholder such as
                # "(no label)" as the expected label would make the identity check
                # fail for every unlabeled drive.
                found.append({"mount_path": root, "label": label or "", "uuid": serial or "", "kind": "removable" if drive_type == 2 else "fixed"})
        return _removable_first(found)

    if sys.platform.startswith("linux"):
        result = _run(["findmnt", "--real", "--noheadings", "--pairs", "--output", "TARGET,SOURCE,LABEL,UUID"])
        if result and result.returncode == 0:
            import shlex

            for line in result.stdout.splitlines():
                try:
                    parts = shlex.split(line)
                    data = {key: value for key, value in (part.split("=", 1) for part in parts if "=" in part)}
                except ValueError:
                    continue
                target = data.get("TARGET", "")
                if target.startswith(("/media/", "/run/media/", "/mnt/")) and target != "/mnt":
                    source = data.get("SOURCE", "mounted volume")
                    kind = "removable" if _linux_device_removable(source) else source
                    found.append({"mount_path": target, "label": data.get("LABEL", ""), "uuid": data.get("UUID", ""), "kind": kind})
        return _removable_first(found)

    if sys.platform == "darwin":
        base = Path("/Volumes")
        if base.exists():
            for child in base.iterdir():
                if child.is_dir() and os.path.ismount(child):
                    info = _mac_volume_info(child)
                    found.append({"mount_path": str(child), "label": str(info.get("VolumeName") or child.name), "uuid": str(info.get("VolumeUUID") or ""), "kind": "mounted volume"})
    return found

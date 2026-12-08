"""Detect newly mounted external volumes on Linux and macOS."""

from __future__ import annotations

import shlex
import sys
from pathlib import Path

from ..models import TripWireEvent
from .base import BaseMonitor


class ExternalMountMonitor(BaseMonitor):
    """Compare removable-looking mount points between polling intervals."""

    name = "external-mounts"

    def __init__(self) -> None:
        self._previous: dict[str, dict[str, str]] | None = None

    @staticmethod
    def _snapshot() -> dict[str, dict[str, str]]:
        current: dict[str, dict[str, str]] = {}
        if sys.platform.startswith("linux"):
            try:
                lines = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                return current
            for line in lines:
                parts = line.split()
                if len(parts) < 3:
                    continue
                source, raw_target, fs_type = parts[:3]
                try:
                    target = shlex.split('"' + raw_target.replace('\\040', ' ') + '"')[0]
                except (ValueError, IndexError):
                    target = raw_target.replace("\\040", " ")
                if target.startswith(("/media/", "/run/media/", "/mnt/", "/Volumes/")) and target not in {"/mnt", "/media", "/Volumes"}:
                    current[target] = {"source": source, "filesystem": fs_type}
        elif sys.platform == "darwin":
            root = Path("/Volumes")
            if root.exists():
                for path in root.iterdir():
                    if path.is_dir() and path.is_mount():
                        current[str(path)] = {"source": "mounted volume", "filesystem": "unknown"}
        return current

    def poll(self) -> list[TripWireEvent]:
        current = self._snapshot()
        previous = self._previous
        self._previous = current
        if previous is None:
            return []
        events: list[TripWireEvent] = []
        for target in sorted(current.keys() - previous.keys()):
            events.append(TripWireEvent("USB_STORAGE_CONNECTED", source="external mount monitor",
                                        details={"mount_path": target, **current[target]}))
        for target in sorted(previous.keys() - current.keys()):
            events.append(TripWireEvent("USB_STORAGE_DISCONNECTED", source="external mount monitor",
                                        details={"mount_path": target, **previous[target]}))
        return events

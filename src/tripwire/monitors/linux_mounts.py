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

    def __init__(self, connected_event: str = "EXTERNAL_MOUNT_ADDED", removed_event: str = "EXTERNAL_MOUNT_REMOVED") -> None:
        # On Linux the sysfs USB monitor already reports the device itself, so
        # mounts get their own event names instead of a duplicate USB event.
        # macOS has no separate USB monitor and passes the USB event names.
        self.connected_event = connected_event
        self.removed_event = removed_event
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
            events.append(TripWireEvent(self.connected_event, source="external mount monitor",
                                        details={"mount_path": target, **current[target]}))
        for target in sorted(previous.keys() - current.keys()):
            events.append(TripWireEvent(self.removed_event, source="external mount monitor",
                                        details={"mount_path": target, **previous[target]}))
        return events

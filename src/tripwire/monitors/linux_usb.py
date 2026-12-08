"""Linux sysfs inventory monitor for removable and USB-attached block devices."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..models import TripWireEvent
from .base import BaseMonitor


class LinuxUSBStorageMonitor(BaseMonitor):
    """Detect device insertion/removal even when a USB disk is not mounted."""

    name = "linux-usb-storage"
    _VIRTUAL_PREFIXES = ("loop", "ram", "dm-", "zram", "md")

    def __init__(self, sys_block: str | Path = "/sys/block") -> None:
        self.sys_block = Path(sys_block)
        self._snapshot: dict[str, dict[str, Any]] | None = None

    @staticmethod
    def _read(path: Path) -> str | None:
        try:
            value = path.read_text(encoding="utf-8", errors="replace").strip()
            return value or None
        except OSError:
            return None

    def _current_snapshot(self) -> dict[str, dict[str, Any]]:
        devices: dict[str, dict[str, Any]] = {}
        try:
            candidates = list(self.sys_block.iterdir())
        except OSError:
            return devices
        for entry in candidates:
            if entry.name.startswith(self._VIRTUAL_PREFIXES):
                continue
            try:
                resolved = entry.resolve()
            except OSError:
                resolved = entry
            topology = resolved.as_posix().casefold()
            removable = self._read(entry / "removable") == "1"
            usb_attached = "/usb" in topology
            if not removable and not usb_attached:
                continue
            serial = self._read(entry / "device" / "serial")
            model = self._read(entry / "device" / "model")
            size_sectors = self._read(entry / "size")
            size_bytes: int | None = None
            try:
                size_bytes = int(size_sectors) * 512 if size_sectors else None
            except ValueError:
                pass
            identity = serial or f"{entry.name}:{resolved}"
            devices[identity] = {
                "device_key": identity,
                "device_name": entry.name,
                "model": model,
                "serial_number": serial,
                "size_bytes": size_bytes,
                "removable": removable,
                "usb_topology": usb_attached,
            }
        return devices

    def poll(self) -> list[TripWireEvent]:
        current = self._current_snapshot()
        previous = self._snapshot
        self._snapshot = current
        if previous is None:
            # Current devices are baseline inventory, not fresh arrivals.
            return []
        events: list[TripWireEvent] = []
        for key in sorted(current.keys() - previous.keys()):
            events.append(TripWireEvent("USB_STORAGE_CONNECTED", source="Linux sysfs block inventory", details=current[key]))
        for key in sorted(previous.keys() - current.keys()):
            events.append(TripWireEvent("USB_STORAGE_DISCONNECTED", source="Linux sysfs block inventory", details=previous[key]))
        return events

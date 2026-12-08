"""Windows USB storage inventory monitor using the built-in CIM provider."""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any

from ..core.process import hidden_subprocess_kwargs
from ..models import TripWireEvent
from .base import BaseMonitor


_QUERY = r'''
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$rows = @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction Stop |
  Where-Object { $_.InterfaceType -eq 'USB' } |
  Select-Object Model,SerialNumber,DeviceID,PNPDeviceID,Size,InterfaceType)
ConvertTo-Json -InputObject @($rows) -Depth 3 -Compress
'''


class WindowsUSBStorageMonitor(BaseMonitor):
    """Report USB mass-storage arrivals and removals, not ordinary USB input devices."""

    name = "windows-usb-storage"

    def __init__(self) -> None:
        self._snapshot: dict[str, dict[str, Any]] | None = None

    @staticmethod
    def _powershell() -> str:
        for candidate in ("powershell.exe", "pwsh.exe", "powershell", "pwsh"):
            found = shutil.which(candidate)
            if found:
                return found
        raise RuntimeError("PowerShell was not found; USB storage monitoring is unavailable.")

    def poll(self) -> list[TripWireEvent]:
        result = subprocess.run(
            [self._powershell(), "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", _QUERY],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20, check=False,
            **hidden_subprocess_kwargs(),
        )
        if result.returncode != 0:
            raise RuntimeError(f"Could not enumerate USB storage: {(result.stderr or result.stdout).strip()}")
        try:
            rows = json.loads(result.stdout.strip() or "[]")
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Could not parse USB storage inventory: {exc}") from exc
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list):
            raise RuntimeError("USB storage inventory returned an unexpected payload.")
        current: dict[str, dict[str, Any]] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            key = str(row.get("PNPDeviceID") or row.get("SerialNumber") or row.get("DeviceID") or row.get("Model") or "").strip()
            if key:
                current[key] = row
        previous = self._snapshot
        self._snapshot = current
        if previous is None:
            # Existing drives are baseline inventory; only transitions are alerts.
            return []
        events: list[TripWireEvent] = []
        for key in sorted(current.keys() - previous.keys()):
            row = current[key]
            events.append(TripWireEvent(
                "USB_STORAGE_CONNECTED", source="Windows CIM Win32_DiskDrive",
                details={"device_key": key, "model": row.get("Model"), "serial_number": row.get("SerialNumber"),
                         "device_id": row.get("DeviceID"), "size_bytes": row.get("Size")},
            ))
        for key in sorted(previous.keys() - current.keys()):
            row = previous[key]
            events.append(TripWireEvent(
                "USB_STORAGE_DISCONNECTED", source="Windows CIM Win32_DiskDrive",
                details={"device_key": key, "model": row.get("Model"), "serial_number": row.get("SerialNumber"),
                         "device_id": row.get("DeviceID"), "size_bytes": row.get("Size")},
            ))
        return events

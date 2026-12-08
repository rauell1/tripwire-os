"""Select detectors from the host OS and configuration."""

from __future__ import annotations

import platform
from pathlib import Path

from ..config import AppConfig, default_state_dir
from .base import BaseMonitor
from .linux_auth import LinuxAuthLogMonitor
from .linux_mounts import ExternalMountMonitor
from .linux_usb import LinuxUSBStorageMonitor
from .windows_security import WindowsSecurityMonitor
from .windows_usb import WindowsUSBStorageMonitor


def create_monitors(config: AppConfig, state_dir: str | Path | None = None) -> list[BaseMonitor]:
    """Return only adapters supported by this OS; no foreign commands are run."""
    state = Path(state_dir or default_state_dir())
    state.mkdir(parents=True, exist_ok=True)
    system = platform.system().casefold()
    monitors: list[BaseMonitor] = []
    if system == "windows":
        if config.monitors.windows_security:
            monitors.append(WindowsSecurityMonitor(state, lookback_seconds=max(60, config.agent.poll_interval_seconds * 3)))
        if config.monitors.windows_usb_storage:
            monitors.append(WindowsUSBStorageMonitor())
    elif system == "linux":
        if config.monitors.linux_auth_log:
            monitors.append(LinuxAuthLogMonitor(state))
        if config.monitors.linux_usb_storage:
            monitors.append(LinuxUSBStorageMonitor())
        if config.monitors.linux_external_mounts:
            # Report mounts as USB events only when the sysfs USB monitor is off.
            if config.monitors.linux_usb_storage:
                monitors.append(ExternalMountMonitor())
            else:
                monitors.append(ExternalMountMonitor("USB_STORAGE_CONNECTED", "USB_STORAGE_DISCONNECTED"))
    elif system == "darwin":
        if config.monitors.linux_external_mounts:
            monitors.append(ExternalMountMonitor("USB_STORAGE_CONNECTED", "USB_STORAGE_DISCONNECTED"))
    return monitors

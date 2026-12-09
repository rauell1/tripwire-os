"""Desktop notifications for risky events.

``alert_for_event`` decides which events deserve a notification and words it
in plain language. ``send_desktop_notification`` shows it on Windows (a
notification-area icon, shown as a toast), macOS (osascript) or Linux
(notify-send).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

from ..models import TripWireEvent
from .assets import asset_path
from .process import hidden_subprocess_kwargs


@dataclass(frozen=True)
class Alert:
    kind: str
    title: str
    message: str


def _when(event: TripWireEvent) -> str:
    return event.timestamp.astimezone().strftime("%H:%M")


def _who(event: TripWireEvent) -> str:
    return f" for {event.username}" if event.username else ""


def alert_for_event(event: TripWireEvent, *, screen_locked: bool = False) -> Alert | None:
    """The notification for an event, or None when it is not worth interrupting for."""
    kind = event.event_type.upper()
    if kind == "LOGIN_FAILED":
        if event.details.get("event_log_coalesced"):
            return None  # repeats are summed up in EVENT_BURST_SUMMARY
        return Alert("wrong_password", "Wrong password entered",
                     f"Someone typed a wrong password{_who(event)} at {_when(event)}.")
    if kind == "EVENT_BURST_SUMMARY":
        total = event.details.get("total_in_window_including_first_record")
        count = f"{total} wrong passwords" if isinstance(total, int) and total > 1 else "Several wrong passwords"
        return Alert("wrong_password_burst", "Repeated wrong passwords",
                     f"{count} were typed in quick succession, last at {_when(event)}.")
    if kind in {"LOGIN_SUCCEEDED", "SESSION_UNLOCKED"} and "success_after_recent_failure" in event.risk_flags:
        return Alert("risky_sign_in", "Sign-in after a wrong password",
                     f"The computer was unlocked{_who(event)} at {_when(event)}, shortly after a wrong password.")
    if kind == "USB_STORAGE_CONNECTED" and screen_locked:
        return Alert("usb_while_locked", "USB drive plugged in while locked",
                     f"A USB drive was connected at {_when(event)} while the screen was locked.")
    return None


def _osascript_text(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def send_desktop_notification(title: str, message: str, *, linger_seconds: float = 12.0) -> bool:
    """Show a notification. Returns True if it was handed to the OS."""
    if sys.platform == "win32":
        from .wintray import TrayIcon

        icon = TrayIcon("TripWire OS", asset_path("tripwire.ico"))
        if not icon.start():
            icon.stop()
            return False
        shown = icon.notify(title, message, warning=True)

        def remove_later() -> None:
            time.sleep(linger_seconds)
            icon.stop()

        threading.Thread(target=remove_later, name="tripwire-notify", daemon=True).start()
        return shown
    if sys.platform == "darwin":
        command = ["osascript", "-e", f"display notification {_osascript_text(message)} with title {_osascript_text(title)}"]
    else:
        tool = shutil.which("notify-send")
        if not tool:
            return False
        command = [tool, "--app-name=TripWire OS", "--urgency=critical", title, message]
        icon_path = asset_path("tripwire-256.png")
        if icon_path is not None:
            command.insert(1, f"--icon={icon_path}")
    try:
        result = subprocess.run(command, capture_output=True, timeout=10, check=False, **hidden_subprocess_kwargs())
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


class DesktopNotifier:
    """Sends alerts for an engine, at most one of each kind per cooldown."""

    def __init__(self, cooldown_seconds: float = 30.0, sender=send_desktop_notification, clock=time.monotonic) -> None:
        self.cooldown_seconds = cooldown_seconds
        self._sender = sender
        self._clock = clock
        self._last_sent: dict[str, float] = {}

    def __call__(self, alert: Alert) -> bool:
        now = self._clock()
        last = self._last_sent.get(alert.kind)
        if last is not None and now - last < self.cooldown_seconds:
            return False
        self._last_sent[alert.kind] = now
        try:
            return bool(self._sender(alert.title, alert.message))
        except Exception:
            return False

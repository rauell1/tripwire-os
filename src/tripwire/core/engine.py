"""Event orchestration, risk annotation, cooldown and evidence routing."""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, time as local_time, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterable

from ..config import AppConfig
from ..models import TripWireEvent
from ..storage.vault import VaultStorage
from .camera import CameraCapture
from .cooldown import CooldownGate
from .notify import Alert, alert_for_event
from .sync import FleetSyncClient


@dataclass(slots=True)
class _FailedLoginBurst:
    """Bounded in-memory aggregation for repeated failed-login records."""

    started_monotonic: float
    first_timestamp: datetime
    last_timestamp: datetime
    suppressed_count: int = 0
    individually_logged_count: int = 0
    usernames: set[str] = field(default_factory=set)
    source_ips: set[str] = field(default_factory=set)
    capture_outcomes: dict[str, int] = field(default_factory=dict)
    capture_paths: list[str] = field(default_factory=list)

    def add(self, event: TripWireEvent) -> None:
        self.suppressed_count += 1
        self.last_timestamp = event.timestamp
        if event.username and len(self.usernames) < 20:
            self.usernames.add(event.username)
        source_ip = event.network_info
        if source_ip and len(self.source_ips) < 20:
            self.source_ips.add(source_ip)

    def note_capture(self, event: TripWireEvent) -> None:
        status = event.camera_status or "unknown"
        self.capture_outcomes[status] = self.capture_outcomes.get(status, 0) + 1
        if event.file_path and len(self.capture_paths) < 20:
            self.capture_paths.append(event.file_path)


class TripWireEngine:
    """Poll detectors and persist normalized events through an injected vault."""

    def __init__(
        self,
        config: AppConfig,
        monitors: Iterable,
        storage: VaultStorage,
        camera: CameraCapture | None = None,
        *,
        dry_run: bool = False,
        logger: logging.Logger | None = None,
        clock: Callable[[], float] = time.monotonic,
        notifier: Callable[[Alert], object] | None = None,
        sync_client: FleetSyncClient | None = None,
        phone_alerts: object | None = None,
    ) -> None:
        self.config = config
        self.monitors = list(monitors)
        self.storage = storage
        self.camera = camera or CameraCapture()
        self.dry_run = dry_run
        self.logger = logger or logging.getLogger("tripwire.agent")
        self._clock = clock
        self.cooldowns = CooldownGate(clock)
        self._recent_failures: dict[str, datetime] = {}
        self._failed_login_burst: _FailedLoginBurst | None = None
        self.started_at = datetime.now(timezone.utc)
        # Last error per monitor; a repeating failure is logged once, not every poll.
        self.monitor_errors: dict[str, str] = {}
        # Desktop alerts (None when turned off). Lock state is followed so a USB
        # drive plugged in while the screen is locked can be called out.
        self.notifier = notifier
        self.sync_client = sync_client
        # Alerts sent to the owner's phone (ntfy, Telegram or email); None when off.
        self.phone_alerts = phone_alerts
        self.screen_locked = False

    def poll_once(self) -> tuple[list[TripWireEvent], list[str]]:
        """Poll each detector independently; one failed adapter won't stop others."""
        events: list[TripWireEvent] = []
        errors: list[str] = []
        for monitor in self.monitors:
            name = getattr(monitor, "name", type(monitor).__name__)
            try:
                events.extend(monitor.poll())
            except Exception as exc:
                message = f"{name}: {exc}"
                errors.append(message)
                if self.monitor_errors.get(name) != str(exc):
                    self.logger.warning("Monitor poll failed: %s", message)
                self.monitor_errors[name] = str(exc)
            else:
                if name in self.monitor_errors:
                    self.logger.info("Monitor %s recovered.", name)
                    del self.monitor_errors[name]
        events.sort(key=lambda event: event.timestamp)
        for event in events:
            self.process_event(event)
        if not self.dry_run:
            self._flush_due_failed_login_burst()
            if self.sync_client is not None and self.sync_client.is_configured:
                self.sync_client.maybe_sync(
                    resolve_capture=getattr(self.storage, "resolve_capture", None),
                    status_info={"monitor_errors": dict(self.monitor_errors)},
                    record_audit_event=self._record_remote_audit_event,
                )
        return events, errors

    def _record_remote_audit_event(self, event: TripWireEvent) -> None:
        event.camera_status = "not_applicable"
        self.storage.record_event(event)
        if self.sync_client is not None:
            self.sync_client.enqueue(event)

    def flush_pending(self) -> None:
        """Persist any in-memory failed-login burst summary before shutdown."""
        if not self.dry_run:
            self._flush_due_failed_login_burst(force=True)

    def process_event(self, event: TripWireEvent) -> TripWireEvent:
        """Annotate context, optionally capture, and persist even on camera failure."""
        self._annotate_risk(event)
        event_type = event.event_type.upper()
        self._track_lock_state(event_type)
        if self.dry_run:
            event.camera_status = "dry_run"
            return event

        self._flush_due_failed_login_burst()
        coalesced = False
        if event_type == "LOGIN_FAILED" and self.config.agent.event_log_cooldown_seconds > 0:
            burst = self._failed_login_burst
            if burst is not None:
                event_span = event.timestamp - burst.first_timestamp
                if event_span < timedelta(0) or event_span >= timedelta(seconds=self.config.agent.event_log_cooldown_seconds):
                    self._flush_due_failed_login_burst(force=True)
            if self._failed_login_burst is None:
                self._failed_login_burst = _FailedLoginBurst(
                    started_monotonic=self._clock(),
                    first_timestamp=event.timestamp,
                    last_timestamp=event.timestamp,
                    usernames={event.username} if event.username else set(),
                    source_ips={event.network_info} if event.network_info else set(),
                )
            else:
                self._failed_login_burst.add(event)
                coalesced = True

        capture_on = {item.upper() for item in self.config.camera.capture_on}
        if not self.config.camera.enabled:
            event.camera_status = "disabled"
        elif event_type not in capture_on:
            event.camera_status = "not_configured_for_event"
        elif event.timestamp < self.started_at:
            # A user-session agent may discover pre-start audit records on its
            # first poll. Log them, but don't photograph someone later and
            # misattribute that frame to a past failed login.
            event.camera_status = "historical_event_not_captured"
        else:
            target, logical_path = self.storage.capture_target(
                event.event_id,
                allow_local_capture=self.config.camera.allow_capture_without_external_storage,
            )
            if target is None:
                event.camera_status = "external_storage_unavailable"
            elif not self.cooldowns.allow(f"camera:{event_type}", self.config.agent.capture_cooldown_seconds):
                event.camera_status = "cooldown"
            else:
                if isinstance(self.camera, CameraCapture):
                    result = self.camera.capture(
                        target,
                        self.config.camera.device_index,
                        writer=self.storage.write_capture,
                        warmup_frames=self.config.camera.warmup_frames,
                    )
                else:
                    result = self.camera.capture(target, self.config.camera.device_index, writer=self.storage.write_capture)
                event.camera_status = result.status
                if result.success:
                    event.file_path = logical_path
                else:
                    try:
                        self.storage.remove_capture(target)
                    except (AttributeError, OSError):
                        pass
                    self.logger.info("Capture skipped for %s: %s", event.event_id, result.message or result.status)

        if coalesced:
            burst = self._failed_login_burst
            if burst:
                burst.note_capture(event)
            # A coalesced retry with an actual image gets its own metadata row;
            # all other repeats are represented by the bounded summary below.
            if event.file_path:
                event.details["event_log_coalesced"] = True
                event.details["burst_window_seconds"] = self.config.agent.event_log_cooldown_seconds
                saved, message = self.storage.record_event(event)
                if self.sync_client is not None:
                    self.sync_client.enqueue(event)
                if saved or message.startswith("Queued metadata locally:"):
                    if burst:
                        burst.individually_logged_count += 1
                else:
                    self.logger.info("Captured retry event %s: %s", event.event_id, message)
            return event

        saved, message = self.storage.record_event(event)
        if not saved:
            self.logger.info("Event %s: %s", event.event_id, message)
        if self.sync_client is not None:
            self.sync_client.enqueue(event)
        self._alert(event)
        return event

    def _track_lock_state(self, event_type: str) -> None:
        if event_type == "SESSION_LOCKED":
            self.screen_locked = True
        elif event_type in {"SESSION_UNLOCKED", "LOGIN_SUCCEEDED"}:
            self.screen_locked = False

    def _alert(self, event: TripWireEvent) -> None:
        """Tell the owner about a risky event seen while the agent runs: on screen and on their phone."""
        if (self.notifier is None and self.phone_alerts is None) or event.timestamp < self.started_at:
            return
        alert = alert_for_event(event, screen_locked=self.screen_locked)
        if alert is None:
            return
        if self.notifier is not None:
            try:
                self.notifier(alert)
            except Exception as exc:  # an alert must never stop the agent
                self.logger.info("Desktop notification failed: %s", exc)
        if self.phone_alerts is not None:
            try:
                self.phone_alerts.send(alert.title, alert.message, self._alert_photo(event))
            except Exception as exc:
                self.logger.info("Phone alert failed: %s", exc)

    def _alert_photo(self, event: TripWireEvent):
        """The camera photo for this event, if one was taken and it is on disk."""
        samples = [path for path in event.details.get("capture_paths_sample", []) or [] if isinstance(path, str)]
        candidates = ([event.file_path] if event.file_path else []) + samples[::-1]  # newest photo first
        resolve = getattr(self.storage, "resolve_capture", None)
        for candidate in candidates:
            try:
                path = resolve(candidate) if resolve else None
            except Exception:
                path = None
            if path is not None and path.is_file():
                return path
        return None

    def _flush_due_failed_login_burst(self, *, force: bool = False) -> None:
        """Write a compact summary when a failed-login burst window expires."""
        burst = self._failed_login_burst
        cooldown = self.config.agent.event_log_cooldown_seconds
        if burst is None or cooldown <= 0 or (not force and self._clock() - burst.started_monotonic < cooldown):
            return
        if burst.suppressed_count:
            unlogged_repeats = max(0, burst.suppressed_count - burst.individually_logged_count)
            summary = TripWireEvent(
                "EVENT_BURST_SUMMARY",
                timestamp=burst.last_timestamp,
                source="TripWire failed-login rate limiter",
                details={
                    "suppressed_event_type": "LOGIN_FAILED",
                    "suppressed_count": unlogged_repeats,
                    "coalesced_repeat_count": burst.suppressed_count,
                    "individually_logged_repeat_count": burst.individually_logged_count,
                    "total_in_window_including_first_record": burst.suppressed_count + 1,
                    "first_seen": burst.first_timestamp.isoformat().replace("+00:00", "Z"),
                    "last_seen": burst.last_timestamp.isoformat().replace("+00:00", "Z"),
                    "usernames_sample": sorted(burst.usernames),
                    "source_ips_sample": sorted(burst.source_ips),
                    "capture_outcomes": burst.capture_outcomes,
                    "capture_paths_sample": burst.capture_paths,
                    "sample_truncated_at": 20,
                    "window_seconds": cooldown,
                },
            )
            summary.camera_status = "not_applicable"
            _saved, message = self.storage.record_event(summary)
            if self.sync_client is not None:
                self.sync_client.enqueue(summary)
            self._alert(summary)
            self.logger.info("Coalesced %d repeated failed-login event(s): %s", unlogged_repeats, message)
        self._failed_login_burst = None

    def _annotate_risk(self, event: TripWireEvent) -> None:
        local_stamp = event.timestamp.astimezone()
        if self._is_off_hours(local_stamp.time(), self.config.agent.off_hours_start, self.config.agent.off_hours_end):
            event.risk_flags.append("off_hours")

        event_type = event.event_type.upper()
        if event_type == "USB_STORAGE_CONNECTED" and self.screen_locked:
            # The Fleet Server cannot see the lock state, so the event says so.
            event.risk_flags.append("while_locked")
        user_key = (event.username or "").casefold()
        threshold = event.timestamp - timedelta(seconds=self.config.agent.correlation_window_seconds)
        # Discard stale failures so this context stays small and predictable.
        self._recent_failures = {key: stamp for key, stamp in self._recent_failures.items() if stamp >= threshold}
        if event_type == "LOGIN_FAILED":
            self._recent_failures[user_key or "*"] = event.timestamp
        elif event_type in {"LOGIN_SUCCEEDED", "SESSION_UNLOCKED"}:
            matching = self._recent_failures.get(user_key) if user_key else None
            wildcard = self._recent_failures.get("*")
            if matching or wildcard:
                newest = max(stamp for stamp in (matching, wildcard) if stamp is not None)
                delta = event.timestamp - newest
                if timedelta(0) <= delta <= timedelta(seconds=self.config.agent.correlation_window_seconds):
                    event.risk_flags.append("success_after_recent_failure")
                    event.details.setdefault("correlation", "success_after_recent_failure")

    @staticmethod
    def _is_off_hours(value: local_time, start_text: str, end_text: str) -> bool:
        start_hour, start_minute = (int(part) for part in start_text.split(":"))
        end_hour, end_minute = (int(part) for part in end_text.split(":"))
        start = local_time(start_hour, start_minute)
        end = local_time(end_hour, end_minute)
        if start == end:
            return False  # Equal endpoints mean the feature is disabled, not all-day.
        if start < end:
            return start <= value < end
        return value >= start or value < end

    def run_forever(
        self,
        stop_event: threading.Event | None = None,
        *,
        stop_file: str | Path | None = None,
        heartbeat: Callable[["TripWireEngine", list[str]], None] | None = None,
    ) -> None:
        """Run as a foreground/user-session agent until interrupted or stopped.

        ``stop_file`` is a cooperative stop request: when it appears the loop
        exits normally so pending burst summaries are flushed and monitors are
        closed. The wait is sliced so a stop is noticed within about a second
        even with long poll intervals.
        """
        stop = stop_event or threading.Event()
        stop_path = Path(stop_file) if stop_file else None
        self.logger.info("TripWire agent started with %d detector(s).", len(self.monitors))

        def stop_requested() -> bool:
            if stop.is_set():
                return True
            if stop_path is not None and stop_path.exists():
                self.logger.info("Stop requested through %s.", stop_path.name)
                stop.set()
                return True
            return False

        try:
            while not stop_requested():
                _events, errors = self.poll_once()
                if heartbeat is not None:
                    try:
                        heartbeat(self, errors)
                    except Exception as exc:  # status reporting must never stop monitoring
                        self.logger.debug("Heartbeat failed: %s", exc)
                deadline = time.monotonic() + self.config.agent.poll_interval_seconds
                while not stop_requested():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    stop.wait(min(1.0, remaining))
        finally:
            self.flush_pending()
            for monitor in self.monitors:
                try:
                    monitor.close()
                except Exception as exc:
                    self.logger.debug("Monitor close failed: %s", exc)
            self.logger.info("TripWire agent stopped.")

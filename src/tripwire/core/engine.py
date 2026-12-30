"""Event orchestration, risk annotation, cooldown and evidence routing."""

from __future__ import annotations

import logging
import os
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
from .lockscreen import restore_lockscreen, restore_pending
from .lost_mode import (
    LostModeState,
    activate_lost_mode,
    is_lost_mode_active,
    is_lost_mode_ui_running,
    load_lost_mode,
    offline_days_since_sync,
)
from .notify import Alert, alert_for_event
from .remote_alert import launch_remote_alert
from .remote_lock import lock_workstation
from .sync import FleetSyncClient
from .usb_guard import extract_mount_path, is_trusted_usb, scan_mount_for_suspicious_files


DEADMAN_GRACE_SECONDS = 15 * 60
ALARM_RELAUNCH_SECONDS = 30
LOCKSCREEN_RETRY_SECONDS = 5 * 60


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
        lock_fn: Callable[[], tuple[bool, str]] = lock_workstation,
        alert_fn: Callable[..., tuple[bool, str]] = launch_remote_alert,
        manage_lock_screen: bool = False,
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
        self._failed_login_count: int = 0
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
        self._lock_fn = lock_fn
        self._alert_fn = alert_fn
        # Only the real agent touches the lock screen picture; tests and dry runs never do.
        self._manage_lock_screen = manage_lock_screen
        self.screen_locked = False
        self._started_clock = time.monotonic()
        self._last_alarm_launch: float | None = None
        self._next_lockscreen_check = 0.0
        self._lockscreen_thread: threading.Thread | None = None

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
            self._enforce_lost_mode()
            self._heal_lock_screen()
            if self.sync_client is not None and self.sync_client.is_configured:
                self.sync_client.maybe_sync(
                    resolve_capture=getattr(self.storage, "resolve_capture", None),
                    status_info={"monitor_errors": dict(self.monitor_errors)},
                    record_audit_event=self._record_remote_audit_event,
                    geofence=self.config.geofence,
                    apply_policy=self._apply_remote_policy,
                )
        return events, errors

    def _state_dir(self) -> Path | None:
        if self.sync_client is not None:
            return self.sync_client.state_dir
        raw = getattr(self.storage, "state_dir", None)
        return Path(raw) if raw is not None else None

    def _engage_offline_lost_mode(self, reason_tag: str) -> bool:
        state_dir = self._state_dir()
        if state_dir is None or is_lost_mode_active(state_dir):
            return False
        lm = self.config.lost_mode
        if not lm.owner_unlock_pin_hash:
            self.logger.warning("Lost Mode was not switched on (%s): set an owner PIN first with 'tripwire lost-mode set-pin'.", reason_tag)
            return False
        state = activate_lost_mode(
            state_dir,
            message=lm.default_message,
            sound=True,
            triggered_by=reason_tag,
            unlock_pin_hash=lm.owner_unlock_pin_hash,
            lock_workstation=True,
            update_lockscreen=lm.change_lock_screen and self._manage_lock_screen,
        )
        try:
            self._lock_fn()
        except Exception:
            pass
        self._launch_lost_mode_window(state, state_dir)
        self._record_remote_audit_event(TripWireEvent(
            event_type="LOST_MODE_ACTIVATED",
            source="TripWire offline lost-mode trigger",
            details={"triggered_by": reason_tag},
        ))
        return True

    def _enforce_lost_mode(self) -> None:
        """Keep the full-screen Lost Mode window alive across reboots and kills, and check offline dead-man switch."""
        state_dir = self._state_dir()
        if state_dir is None:
            return
        deadman_days = self.config.lost_mode.offline_deadman_days
        # Give a laptop that was simply switched off time to reach the server first.
        had_time_to_sync = self.sync_client is None or time.monotonic() - self._started_clock >= DEADMAN_GRACE_SECONDS
        if deadman_days > 0 and had_time_to_sync and not is_lost_mode_active(state_dir):
            elapsed = offline_days_since_sync(state_dir)
            if elapsed is not None and elapsed >= deadman_days:
                self._engage_offline_lost_mode(f"offline:deadman_{deadman_days}d")
        state = load_lost_mode(state_dir)
        if state is not None and not is_lost_mode_ui_running(state_dir):
            self._launch_lost_mode_window(state, state_dir)

    def _launch_lost_mode_window(self, state: LostModeState, state_dir: Path) -> None:
        now = time.monotonic()
        if self._last_alarm_launch is not None and now - self._last_alarm_launch < ALARM_RELAUNCH_SECONDS:
            return  # the last one is still starting
        self._last_alarm_launch = now
        try:
            self._alert_fn(state.message, sound=state.sound, seconds=300, persistent=True, state_dir=state_dir)
        except Exception as exc:
            self.logger.warning("The Lost Mode window did not start: %s", exc)

    def _heal_lock_screen(self) -> None:
        """Take away a red Lost Mode picture that was left behind: once at start, then while one is pending."""
        state_dir = self._state_dir()
        if state_dir is None or os.name != "nt" or not self._manage_lock_screen:
            return
        now = time.monotonic()
        first = self._next_lockscreen_check == 0.0
        if now < self._next_lockscreen_check or (self._lockscreen_thread is not None and self._lockscreen_thread.is_alive()):
            return
        self._next_lockscreen_check = now + LOCKSCREEN_RETRY_SECONDS
        if not first and not restore_pending(state_dir):
            return

        def wanted() -> bool:
            return self.config.lost_mode.change_lock_screen and is_lost_mode_active(state_dir)

        def run() -> None:
            try:
                ok, message = restore_lockscreen(state_dir, unless=wanted)
            except Exception as exc:
                ok, message = False, str(exc)
            self.logger.info("Lock screen check: %s", message)

        # PowerShell can take many seconds at sign-in; watching must not wait for it.
        self._lockscreen_thread = threading.Thread(target=run, name="tripwire-lockscreen", daemon=True)
        self._lockscreen_thread.start()

    def _apply_remote_policy(self, policy: dict) -> bool:
        """Apply safe Fleet Console policy overrides when allow_policy_push is enabled."""
        if not self.config.server.allow_policy_push:
            return False
        version = int(policy.get("version") or 0)
        settings = policy.get("settings")
        if version <= self.config.server.policy_version or not isinstance(settings, dict):
            return False
        changed = False
        usb = settings.get("usb_guard")
        if isinstance(usb, dict):
            if isinstance(usb.get("trusted_devices"), list) and all(isinstance(x, str) for x in usb["trusted_devices"]):
                self.config.usb_guard.trusted_devices = list(usb["trusted_devices"])
                changed = True
            if isinstance(usb.get("auto_lock_on_unknown_usb"), bool):
                self.config.usb_guard.auto_lock_on_unknown_usb = usb["auto_lock_on_unknown_usb"]
                changed = True
            if isinstance(usb.get("scan_suspicious_files"), bool):
                self.config.usb_guard.scan_suspicious_files = usb["scan_suspicious_files"]
                changed = True
        geo = settings.get("geofence")
        if isinstance(geo, dict):
            if isinstance(geo.get("enabled"), bool):
                self.config.geofence.enabled = geo["enabled"]
                changed = True
            if isinstance(geo.get("trusted_wifi_ssids"), list) and all(isinstance(x, str) for x in geo["trusted_wifi_ssids"]):
                self.config.geofence.trusted_wifi_ssids = list(geo["trusted_wifi_ssids"])
                changed = True
            if isinstance(geo.get("safe_radius_km"), (int, float)) and not isinstance(geo.get("safe_radius_km"), bool) and float(geo["safe_radius_km"]) > 0:
                self.config.geofence.safe_radius_km = float(geo["safe_radius_km"])
                changed = True
        cam = settings.get("camera")
        if isinstance(cam, dict):
            if isinstance(cam.get("enabled"), bool):
                self.config.camera.enabled = cam["enabled"]
                changed = True
            if isinstance(cam.get("capture_on"), list) and all(isinstance(x, str) and x.strip() for x in cam["capture_on"]):
                self.config.camera.capture_on = list(cam["capture_on"])
                changed = True
        stor = settings.get("storage")
        if isinstance(stor, dict):
            if type(stor.get("retention_days")) is int and stor["retention_days"] >= 0:
                self.config.storage.retention_days = stor["retention_days"]
                changed = True
        self.config.server.policy_version = version
        if changed:
            self._record_remote_audit_event(TripWireEvent(
                event_type="POLICY_APPLIED",
                source="TripWire fleet policy",
                details={"policy_version": version, "group_name": policy.get("group_name")},
            ))
        return changed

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
        if event_type in {"USB_STORAGE_CONNECTED", "EXTERNAL_MOUNT_ADDED"}:
            if self.screen_locked:
                # The Fleet Server cannot see the lock state, so the event says so.
                event.risk_flags.append("while_locked")
            guard = self.config.usb_guard
            trusted = is_trusted_usb(event.details, guard.trusted_devices)
            if trusted:
                event.details["usb_trusted"] = True
            elif guard.trusted_devices or guard.auto_lock_on_unknown_usb:
                event.details["usb_trusted"] = False
                event.risk_flags.append("untrusted_usb")
            if guard.scan_suspicious_files and not trusted:
                mount = extract_mount_path(event.details)
                if mount is not None:
                    suspicious = scan_mount_for_suspicious_files(mount)
                    if suspicious:
                        event.details["suspicious_files"] = suspicious
                        event.risk_flags.append("suspicious_usb_files")
            if (
                guard.auto_lock_on_unknown_usb
                and not trusted
                and not self.dry_run
                and event.timestamp >= self.started_at
            ):
                ok, lock_msg = self._lock_fn()
                event.details["auto_lock_result"] = lock_msg
                if ok:
                    event.risk_flags.append("auto_locked")
                    self.screen_locked = True
            if (
                self.config.lost_mode.trigger_on_untrusted_usb
                and guard.trusted_devices  # with an empty list every drive would count as untrusted
                and not trusted
                and not self.dry_run
                and event.timestamp >= self.started_at
            ):
                if self._engage_offline_lost_mode("offline:untrusted_usb"):
                    event.risk_flags.append("lost_mode_triggered")
        user_key = (event.username or "").casefold()
        threshold = event.timestamp - timedelta(seconds=self.config.agent.correlation_window_seconds)
        # Discard stale failures so this context stays small and predictable.
        self._recent_failures = {key: stamp for key, stamp in self._recent_failures.items() if stamp >= threshold}
        if event_type == "LOGIN_FAILED":
            self._recent_failures[user_key or "*"] = event.timestamp
            if not self.dry_run and event.timestamp >= self.started_at:
                self._failed_login_count += 1
                threshold = self.config.lost_mode.failed_login_threshold
                if threshold > 0 and self._failed_login_count >= threshold:
                    if self._engage_offline_lost_mode(f"offline:failed_logins_{self._failed_login_count}"):
                        event.risk_flags.append("lost_mode_triggered")
        elif event_type in {"LOGIN_SUCCEEDED", "SESSION_UNLOCKED"}:
            self._failed_login_count = 0
            matching = self._recent_failures.get(user_key) if user_key else None
            wildcard = self._recent_failures.get("*")
            if matching or wildcard:
                newest = max(stamp for stamp in (matching, wildcard) if stamp is not None)
                delta = event.timestamp - newest
                if timedelta(0) <= delta <= timedelta(seconds=self.config.agent.correlation_window_seconds):
                    event.risk_flags.append("success_after_recent_failure")
                    event.details.setdefault("correlation", "success_after_recent_failure")
                    # Windows writes up to four records for one unlock; warn once.
                    self._recent_failures.pop(user_key, None)
                    self._recent_failures.pop("*", None)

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

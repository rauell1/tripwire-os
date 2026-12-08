from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tripwire.config import AppConfig
from tripwire.core.cooldown import CooldownGate
from tripwire.core.engine import TripWireEngine
from tripwire.models import TripWireEvent


class FakeMonitor:
    name = "fake"

    def __init__(self, events):
        self.events = events

    def poll(self):
        values, self.events = self.events, []
        return values


class FakeStorage:
    def __init__(self):
        self.records = []
        self.targets = None

    def capture_target(self, event_id, allow_local_capture=False):
        return self.targets

    def record_event(self, event):
        self.records.append(event)
        return True, "saved"

    def write_capture(self, _destination, _payload):
        return None


class FakeCamera:
    def __init__(self):
        self.calls = 0

    def capture(self, destination, device_index=0, writer=None):
        self.calls += 1
        return type("Result", (), {"success": True, "status": "captured", "message": None})()


class EngineTests(unittest.TestCase):
    def test_recent_failure_correlates_with_unlock_and_off_hours(self):
        config = AppConfig()
        config.agent.off_hours_start = "22:00"
        config.agent.off_hours_end = "06:00"
        local_tz = datetime.now().astimezone().tzinfo
        failed_time = datetime(2025, 1, 1, 23, 0, tzinfo=local_tz).astimezone(timezone.utc)
        unlock_time = datetime(2025, 1, 1, 23, 2, tzinfo=local_tz).astimezone(timezone.utc)
        storage = FakeStorage()
        engine = TripWireEngine(config, [], storage)
        failed = TripWireEvent("LOGIN_FAILED", timestamp=failed_time, username="alice")
        unlocked = TripWireEvent("SESSION_UNLOCKED", timestamp=unlock_time, username="alice")
        engine.process_event(failed)
        engine.process_event(unlocked)
        self.assertIn("off_hours", unlocked.risk_flags)
        self.assertIn("success_after_recent_failure", unlocked.risk_flags)
        self.assertEqual(storage.records, [failed, unlocked])

    def test_dry_run_never_writes_or_uses_camera(self):
        config = AppConfig()
        config.camera.enabled = True
        storage = FakeStorage()
        camera = FakeCamera()
        engine = TripWireEngine(config, [], storage, camera, dry_run=True)
        event = TripWireEvent("LOGIN_FAILED")
        engine.process_event(event)
        self.assertEqual(event.camera_status, "dry_run")
        self.assertEqual(storage.records, [])
        self.assertEqual(camera.calls, 0)

    def test_disabled_camera_still_logs_event(self):
        config = AppConfig()
        storage = FakeStorage()
        engine = TripWireEngine(config, [], storage, FakeCamera())
        event = TripWireEvent("LOGIN_FAILED")
        engine.process_event(event)
        self.assertEqual(event.camera_status, "disabled")
        self.assertEqual(len(storage.records), 1)

    def test_historical_event_is_logged_without_a_misattributed_photo(self):
        config = AppConfig()
        config.camera.enabled = True
        storage = FakeStorage()
        camera = FakeCamera()
        engine = TripWireEngine(config, [], storage, camera)
        event = TripWireEvent("LOGIN_FAILED", timestamp=datetime(2020, 1, 1, tzinfo=timezone.utc))
        engine.process_event(event)
        self.assertEqual(event.camera_status, "historical_event_not_captured")
        self.assertEqual(camera.calls, 0)
        self.assertEqual(storage.records, [event])

    def test_repeated_failures_are_coalesced_into_a_summary(self):
        config = AppConfig()
        config.agent.event_log_cooldown_seconds = 10
        now = [100.0]
        storage = FakeStorage()
        engine = TripWireEngine(config, [], storage, clock=lambda: now[0])
        first = TripWireEvent("LOGIN_FAILED", username="alice")
        second = TripWireEvent("LOGIN_FAILED", username="bob")
        engine.process_event(first)
        now[0] = 101.0
        engine.process_event(second)
        self.assertEqual(second.camera_status, "disabled")
        self.assertEqual([item.event_type for item in storage.records], ["LOGIN_FAILED"])
        now[0] = 111.0
        engine.poll_once()  # Flushes the burst even when there are no newer records.
        self.assertEqual([item.event_type for item in storage.records], ["LOGIN_FAILED", "EVENT_BURST_SUMMARY"])
        summary = storage.records[-1]
        self.assertEqual(summary.details["suppressed_count"], 1)
        self.assertEqual(summary.details["usernames_sample"], ["alice", "bob"])

    def test_zero_failed_login_window_disables_coalescing(self):
        config = AppConfig()
        config.agent.event_log_cooldown_seconds = 0
        storage = FakeStorage()
        engine = TripWireEngine(config, [], storage)
        first = TripWireEvent("LOGIN_FAILED")
        second = TripWireEvent("LOGIN_FAILED")
        engine.process_event(first)
        engine.process_event(second)
        engine.flush_pending()
        self.assertEqual(storage.records, [first, second])

    def test_coalesced_retries_still_capture_and_summary_reports_outcomes(self):
        config = AppConfig()
        config.camera.enabled = True
        config.agent.capture_cooldown_seconds = 0
        config.agent.event_log_cooldown_seconds = 10
        storage = FakeStorage()
        storage.targets = (Path("/tmp/retry-capture.jpg"), "captures/retry-capture.jpg")
        camera = FakeCamera()
        engine = TripWireEngine(config, [], storage, camera)
        first = TripWireEvent("LOGIN_FAILED", timestamp=datetime.now(timezone.utc) + timedelta(seconds=1), username="alice")
        repeat = TripWireEvent("LOGIN_FAILED", timestamp=first.timestamp + timedelta(seconds=1), username="alice")
        engine.process_event(first)
        engine.process_event(repeat)
        self.assertEqual(camera.calls, 2)
        self.assertEqual(repeat.file_path, "captures/retry-capture.jpg")
        self.assertIn(repeat, storage.records)
        engine.flush_pending()
        summary = storage.records[-1]
        self.assertEqual(summary.event_type, "EVENT_BURST_SUMMARY")
        self.assertEqual(summary.details["suppressed_count"], 0)
        self.assertEqual(summary.details["coalesced_repeat_count"], 1)
        self.assertEqual(summary.details["individually_logged_repeat_count"], 1)
        self.assertEqual(summary.details["capture_outcomes"], {"captured": 1})

    def test_current_failure_after_historical_record_can_still_capture(self):
        config = AppConfig()
        config.camera.enabled = True
        storage = FakeStorage()
        storage.targets = (Path("/tmp/test-capture.jpg"), "captures/test-capture.jpg")
        camera = FakeCamera()
        engine = TripWireEngine(config, [], storage, camera)
        historical = TripWireEvent("LOGIN_FAILED", timestamp=datetime(2020, 1, 1, tzinfo=timezone.utc))
        engine.process_event(historical)
        current = TripWireEvent("LOGIN_FAILED", timestamp=datetime.now(timezone.utc) + timedelta(seconds=1))
        engine.process_event(current)
        self.assertEqual(historical.camera_status, "historical_event_not_captured")
        self.assertEqual(current.file_path, "captures/test-capture.jpg")
        self.assertEqual(camera.calls, 1)
        self.assertIn(current, storage.records)

    def test_cooldown_gate(self):
        now = [100.0]
        gate = CooldownGate(lambda: now[0])
        self.assertTrue(gate.allow("LOGIN_FAILED", 10))
        self.assertFalse(gate.allow("LOGIN_FAILED", 10))
        now[0] = 111.0
        self.assertTrue(gate.allow("LOGIN_FAILED", 10))


if __name__ == "__main__":
    unittest.main()

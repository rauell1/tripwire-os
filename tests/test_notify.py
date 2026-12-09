from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tripwire.config import AppConfig, ConfigError, load_config, save_config
from tripwire.core.engine import TripWireEngine
from tripwire.core.notify import Alert, DesktopNotifier, alert_for_event
from tripwire.core.wintray import tray_supported
from tripwire.models import TripWireEvent


class RecordingStorage:
    def __init__(self):
        self.records = []

    def capture_target(self, event_id, allow_local_capture=False):
        return None

    def record_event(self, event):
        self.records.append(event)
        return True, "saved"


class AlertForEventTests(unittest.TestCase):
    def test_wrong_password_alerts_with_account(self):
        alert = alert_for_event(TripWireEvent("LOGIN_FAILED", username="alice"))
        self.assertIsNotNone(alert)
        self.assertEqual(alert.kind, "wrong_password")
        self.assertIn("alice", alert.message)

    def test_coalesced_failures_do_not_alert_on_their_own(self):
        event = TripWireEvent("LOGIN_FAILED", details={"event_log_coalesced": True})
        self.assertIsNone(alert_for_event(event))

    def test_burst_summary_mentions_the_count(self):
        event = TripWireEvent("EVENT_BURST_SUMMARY", details={"total_in_window_including_first_record": 7})
        alert = alert_for_event(event)
        self.assertEqual(alert.kind, "wrong_password_burst")
        self.assertIn("7 wrong passwords", alert.message)

    def test_unlock_only_alerts_after_a_recent_failure(self):
        self.assertIsNone(alert_for_event(TripWireEvent("SESSION_UNLOCKED")))
        flagged = TripWireEvent("SESSION_UNLOCKED", risk_flags=["success_after_recent_failure"])
        self.assertEqual(alert_for_event(flagged).kind, "risky_sign_in")

    def test_usb_only_alerts_while_locked(self):
        event = TripWireEvent("USB_STORAGE_CONNECTED")
        self.assertIsNone(alert_for_event(event, screen_locked=False))
        self.assertEqual(alert_for_event(event, screen_locked=True).kind, "usb_while_locked")

    def test_ordinary_events_never_alert(self):
        for kind in ("SESSION_LOCKED", "LOGIN_SUCCEEDED", "TEST_ALERT"):
            self.assertIsNone(alert_for_event(TripWireEvent(kind)), kind)


class DesktopNotifierTests(unittest.TestCase):
    def test_cooldown_is_per_kind(self):
        sent = []
        now = [0.0]
        notifier = DesktopNotifier(30, sender=lambda title, message: sent.append(title) or True, clock=lambda: now[0])
        self.assertTrue(notifier(Alert("a", "First", "x")))
        self.assertFalse(notifier(Alert("a", "Again too soon", "x")))
        self.assertTrue(notifier(Alert("b", "Other kind", "x")))
        now[0] = 31.0
        self.assertTrue(notifier(Alert("a", "After cooldown", "x")))
        self.assertEqual(sent, ["First", "Other kind", "After cooldown"])

    def test_sender_errors_are_swallowed(self):
        def broken(_title, _message):
            raise OSError("no display")

        self.assertFalse(DesktopNotifier(sender=broken)(Alert("a", "t", "m")))


class EngineNotifierTests(unittest.TestCase):
    def test_engine_alerts_for_live_events_only(self):
        alerts = []
        engine = TripWireEngine(AppConfig(), [], RecordingStorage(), notifier=alerts.append)
        engine.process_event(TripWireEvent("LOGIN_FAILED", username="alice"))
        old = TripWireEvent("LOGIN_FAILED", timestamp=datetime.now(timezone.utc) - timedelta(days=2))
        engine.process_event(old)
        self.assertEqual([alert.kind for alert in alerts], ["wrong_password"])

    def test_engine_tracks_lock_state_for_usb_alerts(self):
        alerts = []
        engine = TripWireEngine(AppConfig(), [], RecordingStorage(), notifier=alerts.append)
        engine.process_event(TripWireEvent("USB_STORAGE_CONNECTED"))
        engine.process_event(TripWireEvent("SESSION_LOCKED"))
        engine.process_event(TripWireEvent("USB_STORAGE_CONNECTED"))
        engine.process_event(TripWireEvent("SESSION_UNLOCKED"))
        engine.process_event(TripWireEvent("USB_STORAGE_CONNECTED"))
        self.assertEqual([alert.kind for alert in alerts], ["usb_while_locked"])

    def test_a_failing_notifier_never_stops_the_engine(self):
        def broken(_alert):
            raise RuntimeError("boom")

        storage = RecordingStorage()
        engine = TripWireEngine(AppConfig(), [], storage, notifier=broken)
        engine.process_event(TripWireEvent("LOGIN_FAILED"))
        self.assertEqual(len(storage.records), 1)


class AlertConfigTests(unittest.TestCase):
    def test_desktop_notifications_default_on_and_round_trip(self):
        config = AppConfig()
        self.assertTrue(config.alerts.desktop_notifications)
        config.alerts.desktop_notifications = False
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            save_config(config, path)
            self.assertFalse(load_config(path).alerts.desktop_notifications)

    def test_non_boolean_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            data = AppConfig().to_dict()
            data["alerts"] = {"desktop_notifications": "yes"}
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)


class TraySupportTests(unittest.TestCase):
    def test_tray_support_matches_platform(self):
        import sys

        self.assertEqual(tray_supported(), sys.platform == "win32")


if __name__ == "__main__":
    unittest.main()

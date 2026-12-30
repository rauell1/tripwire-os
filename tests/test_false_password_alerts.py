"""A program checking a password by itself must not look like a person typing a wrong one."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from test_engine import FakeCamera, FakeMonitor, FakeStorage
from test_monitor_fixes import FakeSession, _row
from tripwire.config import AppConfig
from tripwire.core.engine import TripWireEngine
from tripwire.core.notify import alert_for_event
from tripwire.models import TripWireEvent
from tripwire.monitors.windows_security import WindowsSecurityMonitor
from tripwire.server.webpush import notification_for_event

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
SVCHOST = r"C:\Windows\System32\svchost.exe"
NOW = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(hours=1)  # after any agent start in this run

# Fields as Windows really logs them for Chrome's own check.
CHROME_FAILURE = {"SubjectUserName": "royok", "TargetUserName": "-", "TargetDomainName": "-", "Status": "0xc000006d",
                  "SubStatus": "0xc000006a", "LogonType": "2", "ProcessName": CHROME, "IpAddress": "-"}
# And for a wrong Windows Hello PIN on the lock screen.
PIN_FAILURE = {"TargetUserName": "-", "TargetDomainName": "-", "Status": "0xc000006d", "SubStatus": "0xc0000380",
               "LogonType": "2", "ProcessName": SVCHOST, "IpAddress": "127.0.0.1"}


def normalize(event_id=4625, **data):
    return WindowsSecurityMonitor._normalize(NOW, 1, event_id, data)


def poll(*rows):
    with tempfile.TemporaryDirectory() as directory:
        return WindowsSecurityMonitor(directory, session=FakeSession([json.dumps(list(rows))])).poll()


class ClassificationTests(unittest.TestCase):
    def test_chrome_check_is_not_a_wrong_password(self):
        event = normalize(**CHROME_FAILURE)
        self.assertEqual(event.event_type, "APP_PASSWORD_CHECK")
        self.assertEqual(event.details["processName"], CHROME)
        self.assertIsNone(alert_for_event(event))
        self.assertIsNone(notification_for_event("Laptop", event.to_record(), None))

    def test_real_failures_still_count(self):
        cases = {
            "wrong PIN": PIN_FAILURE,
            "lock screen password": {**PIN_FAILURE, "SubStatus": "0xc000006a", "LogonType": "7"},
            "admin prompt": {**PIN_FAILURE, "ProcessName": r"C:\Windows\System32\consent.exe"},
            "Windows on another drive": {**PIN_FAILURE, "ProcessName": r"E:\WinNT\system32\winlogon.exe"},
            "network": {"TargetUserName": "bob", "LogonType": "3", "ProcessName": "-", "IpAddress": "10.0.0.9"},
            "remote guess through an app": {**CHROME_FAILURE, "IpAddress": "10.0.0.9"},
            "no process known": {"TargetUserName": "bob", "LogonType": "2"},
        }
        for label, data in cases.items():
            with self.subTest(label):
                event = normalize(**data)
                self.assertEqual(event.event_type, "LOGIN_FAILED")
                self.assertIsNotNone(alert_for_event(event))
                self.assertIsNotNone(notification_for_event("Laptop", event.to_record(), None))

    def test_scheduled_task_or_service_failure_is_not_typed(self):
        for logon_type in ("4", "5"):
            self.assertEqual(normalize(**{**PIN_FAILURE, "LogonType": logon_type}).event_type, "APP_PASSWORD_CHECK")

    def test_dash_is_not_a_username(self):
        event = normalize(**PIN_FAILURE)
        self.assertIsNone(event.username)
        self.assertNotIn("for -", alert_for_event(event).message)

    def test_windows_internal_accounts_are_not_people(self):
        for user in ("DWM-1", "UMFD-0"):
            self.assertIsNone(normalize(4624, TargetUserName=user, LogonType="2"))
        self.assertIsNotNone(normalize(4624, TargetUserName="dwm-fan", LogonType="2"))

    def test_phone_ignores_checks_from_a_laptop_that_is_not_updated(self):
        record = {"event_type": "LOGIN_FAILED", "username": "-", "details": {"logon_type": "2", "processName": CHROME}}
        self.assertIsNone(notification_for_event("Laptop", record, None))

    def test_repeated_app_checks_are_logged_once_an_hour(self):
        rows = [_row(4625, i, NOW + timedelta(minutes=i), **CHROME_FAILURE) for i in range(1, 6)]
        rows.append(_row(4625, 6, NOW + timedelta(minutes=7), **PIN_FAILURE))
        rows.append(_row(4625, 7, NOW + timedelta(minutes=70), **CHROME_FAILURE))
        events = poll(*rows)
        self.assertEqual([e.event_type for e in events], ["APP_PASSWORD_CHECK", "LOGIN_FAILED", "APP_PASSWORD_CHECK"])
        self.assertEqual(events[2].details["repeats_not_logged"], 4)

    def test_timeout_is_not_blamed_on_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            session = FakeSession([RuntimeError("PowerShell query 'security' timed out after 25s.")])
            with self.assertRaises(RuntimeError) as caught:
                WindowsSecurityMonitor(directory, session=session).poll()
        self.assertNotIn("Event Log Readers", str(caught.exception))


class EngineTests(unittest.TestCase):
    def run_engine(self, events):
        config = AppConfig()
        config.camera.enabled = True
        config.camera.capture_on = ["LOGIN_FAILED"]
        config.camera.allow_capture_without_external_storage = True
        config.lost_mode.failed_login_threshold = 2
        self.alerts, self.camera, storage = [], FakeCamera(), FakeStorage()
        storage.targets = ("photo.jpg", "captures/photo.jpg")
        engine = TripWireEngine(config, [FakeMonitor(events)], storage, self.camera, notifier=self.alerts.append)
        self.engaged = []
        engine._engage_offline_lost_mode = self.engaged.append
        engine.poll_once()
        engine.flush_pending()
        return storage

    def test_app_checks_cause_no_alert_photo_or_lost_mode(self):
        events = [normalize(**CHROME_FAILURE) for _ in range(4)]
        events.append(TripWireEvent("SESSION_UNLOCKED", timestamp=NOW + timedelta(seconds=9), username="royok"))
        storage = self.run_engine(events)
        self.assertEqual((self.alerts, self.camera.calls, self.engaged), ([], 0, []))
        self.assertEqual(len(storage.records), 5)  # still kept as evidence
        self.assertNotIn("success_after_recent_failure", storage.records[-1].risk_flags)

    def test_one_unlock_after_a_wrong_pin_is_one_risky_sign_in(self):
        def later(kind, user, seconds):
            return TripWireEvent(kind, timestamp=NOW + timedelta(seconds=seconds), username=user)
        self.run_engine([normalize(**PIN_FAILURE), later("LOGIN_SUCCEEDED", "me@example.com", 5),
                         later("SESSION_UNLOCKED", "me", 5), later("SESSION_UNLOCKED", "me@example.com", 6)])
        self.assertEqual([alert.kind for alert in self.alerts], ["wrong_password", "risky_sign_in"])


if __name__ == "__main__":
    unittest.main()

"""Unit tests for plain-English UI helpers and protection status summaries."""

from __future__ import annotations

import unittest
from dataclasses import fields
from datetime import datetime, timezone

from tripwire.config import MonitorSettings
from tripwire.hardening.profile import HostProtectionProfile

try:
    from tripwire.ui.app import (
        format_bytes_human,
        friendly_camera_status,
        friendly_event_name,
        friendly_risk_flags,
        format_event_summary,
        protection_card_states,
        protection_next_step_text,
        PHOTO_MARK,
        camera_cell,
        event_row_tone,
        format_local_time,
        format_utc_time,
        monitor_choices,
        recent_activity_rows,
        rules_form_errors,
        validate_hhmm,
        validate_int_range,
        window_sizes,
    )
    _HAS_TK = True
except ModuleNotFoundError:
    _HAS_TK = False


@unittest.skipUnless(_HAS_TK, "tkinter is not installed in this Python environment")
class UIHelperTests(unittest.TestCase):
    def test_friendly_labels_and_summary(self) -> None:
        self.assertEqual(format_bytes_human(512), "512 B")
        self.assertEqual(format_bytes_human(2048), "2.0 KB")
        self.assertEqual(format_bytes_human(75 * 1024 * 1024), "75.0 MB")
        self.assertEqual(friendly_event_name("LOGIN_FAILED"), "Wrong Password Attempt")
        self.assertEqual(friendly_event_name("USB_STORAGE_CONNECTED"), "USB Drive Connected")
        self.assertEqual(friendly_camera_status("captured"), "Photo saved")
        self.assertEqual(friendly_risk_flags(["off_hours"]), "Off-hours activity")
        self.assertEqual(friendly_risk_flags([]), "None")

        summary = format_event_summary({
            "event_type": "LOGIN_FAILED",
            "timestamp": "2026-12-08T18:00:00Z",
            "username": "alex",
            "source": "Windows Security",
            "ip_network_info": "127.0.0.1",
            "risk_flags": ["off_hours"],
            "camera_status": "captured",
            "file_path": "captures/test.jpg",
        })
        self.assertIn("Wrong Password Attempt", summary)
        self.assertIn("alex", summary)
        self.assertIn("Photo saved", summary)
        self.assertIn("Off-hours activity", summary)

    def test_protection_cards_windows_needs_admin(self) -> None:
        profile = HostProtectionProfile(
            os_name="Windows",
            os_release="10.0.26200",
            architecture="AMD64",
            administrator=False,
            windows_edition="Professional",
            bitlocker_supported=True,
            bitlocker_state="Unknown: Access denied",
            bitlocker_protection="unknown",
            tpm_present=None,
            tpm_ready=None,
            secure_boot=None,
        )
        cards = protection_card_states(profile)
        self.assertEqual(cards["encryption"], ("Needs Admin to Check", "warn"))
        self.assertEqual(cards["tpm"], ("Needs Admin to Check", "warn"))
        next_step = protection_next_step_text(profile, can_enable_bitlocker=False)
        self.assertIn("Relaunch as Administrator", next_step)

    def test_protection_cards_windows_encrypted(self) -> None:
        profile = HostProtectionProfile(
            os_name="Windows",
            os_release="10.0.26200",
            architecture="AMD64",
            administrator=True,
            windows_edition="Professional",
            bitlocker_supported=True,
            bitlocker_state="FullyEncrypted",
            bitlocker_protection="On",
            tpm_present=True,
            tpm_ready=True,
            secure_boot=True,
        )
        cards = protection_card_states(profile)
        self.assertEqual(cards["encryption"], ("Encrypted (BitLocker On)", "ok"))
        self.assertEqual(cards["tpm"], ("Present & Ready", "ok"))
        self.assertEqual(cards["secure_boot"], ("Enabled", "ok"))
        next_step = protection_next_step_text(profile, can_enable_bitlocker=False)
        self.assertIn("already protecting", next_step)



VALID_RULES = dict(off_start="22:00", off_end="06:00", capture_cooldown="60", poll_interval="5",
                   burst_window="10", device_index="0")


@unittest.skipUnless(_HAS_TK, "tkinter is not installed in this Python environment")
class UIFormattingAndValidationTests(unittest.TestCase):
    def test_local_and_utc_times(self) -> None:
        expected = datetime(2026, 12, 8, 21, 40, 13, tzinfo=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        self.assertEqual(format_local_time("2026-12-08T21:40:13.123456Z"), expected)
        self.assertEqual(format_local_time("2026-12-08T21:40:13+00:00"), expected)
        self.assertEqual(format_local_time(None), "-")
        self.assertEqual(format_local_time("not a time"), "not a time")
        self.assertEqual(format_utc_time("2026-12-08T21:40:13.123456Z"), "2026-12-08 21:40:13 UTC")
        self.assertEqual(format_utc_time("2026-12-08T23:40:13+02:00"), "2026-12-08 21:40:13 UTC")

    def test_row_tones_and_photo_marker(self) -> None:
        self.assertEqual(event_row_tone({"event_type": "LOGIN_SUCCEEDED", "risk_flags": ["off_hours"]}), "bad")
        self.assertEqual(event_row_tone({"event_type": "LOGIN_FAILED"}), "warn")
        self.assertEqual(event_row_tone({"event_type": "EVENT_BURST_SUMMARY"}), "warn")
        self.assertEqual(event_row_tone({"event_type": "TEST_ALERT"}), "info")
        self.assertEqual(event_row_tone({"event_type": "USB_STORAGE_CONNECTED"}), "")
        self.assertEqual(camera_cell({"camera_status": "captured", "file_path": "captures/a.jpg"}), f"{PHOTO_MARK} Photo saved")
        self.assertEqual(camera_cell({"camera_status": "disabled"}), "Camera off")

    def test_time_and_number_validation(self) -> None:
        for good in ("00:00", "22:00", "23:59", " 06:30 "):
            self.assertIsNone(validate_hhmm(good), good)
        for bad in ("24:00", "12:60", "7:00", "0700", "", "ab:cd"):
            self.assertIsNotNone(validate_hhmm(bad), bad)
        self.assertIsNone(validate_int_range("5", 1, 3600))
        self.assertIsNotNone(validate_int_range("0", 1, 3600))
        self.assertIsNotNone(validate_int_range("-1", 0, 10))
        self.assertIsNotNone(validate_int_range("1.5", 0, 10))
        self.assertIsNotNone(validate_int_range("", 0, 10))

    def test_rules_form_errors_name_each_bad_field(self) -> None:
        self.assertEqual(rules_form_errors(**VALID_RULES), {})
        errors = rules_form_errors(**{**VALID_RULES, "off_end": "25:00", "poll_interval": "0", "device_index": "11"})
        self.assertEqual(set(errors), {"off_hours", "poll_interval", "device_index"})
        self.assertIn("Webcam device number", errors["device_index"])

    def test_monitor_choices_match_config_fields(self) -> None:
        config_fields = {item.name for item in fields(MonitorSettings)}
        for system in ("Windows", "Linux", "Darwin"):
            for key, title, description in monitor_choices(system):
                with self.subTest(system=system, key=key):
                    self.assertIn(key, config_fields)
                    self.assertTrue(title and description)

    def test_window_sizes_fit_the_screen(self) -> None:
        self.assertEqual(window_sizes(1.0, 1920, 1080), (1180, 800, 980, 660))
        self.assertEqual(window_sizes(2.0, 3840, 2160), (2360, 1600, 1960, 1320))
        # 1366x768 at 150%: the scaled minimum would not fit, so it is clamped.
        width, height, min_width, min_height = window_sizes(1.5, 1366, 768)
        self.assertLessEqual(width, 1366)
        self.assertLessEqual(height, 768)
        self.assertLessEqual(min_width, width)
        self.assertLessEqual(min_height, height)

    def test_recent_activity_rows(self) -> None:
        records = [{"event_id": f"e{i}", "event_type": "LOGIN_FAILED", "timestamp": "2026-12-08T21:40:13Z"} for i in range(9)]
        rows = recent_activity_rows(records, limit=6)
        self.assertEqual(len(rows), 6)
        row_id, values, tone = rows[0]
        self.assertEqual((row_id, values[1], values[2], tone), ("e0", "Wrong Password Attempt", "-", "warn"))


if __name__ == "__main__":
    unittest.main()

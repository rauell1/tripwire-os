"""Unit tests for plain-English UI helpers and protection status summaries."""

from __future__ import annotations

import unittest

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


if __name__ == "__main__":
    unittest.main()

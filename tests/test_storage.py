from __future__ import annotations

import csv
import json
import os
import tempfile
import unittest
from pathlib import Path

from tripwire.config import StorageSettings
from tripwire.models import TripWireEvent
from tripwire.storage.vault import VaultStorage
from tripwire.storage.volume import VolumeStatus, _windows_volume_info


def _verified_test_status(mount: Path) -> VolumeStatus:
    label, serial = "TEST", "1234"
    if os.name == "nt":
        drive_root = mount.drive + "\\"
        label, serial, _drive_type = _windows_volume_info(drive_root)
        if not serial:
            raise RuntimeError("Could not read the test volume serial on Windows.")
    return VolumeStatus(True, str(mount), str(mount / "TripWire_Vault"), label=label, uuid=serial,
                        free_bytes=10**9, reason="verified")


class StorageTests(unittest.TestCase):
    def test_writes_structured_json_csv_and_canonical_record(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            mount = base / "usb"
            mount.mkdir()
            state = base / "state"
            settings = StorageSettings(mount_path=str(mount), minimum_free_mb=0)

            def available(_settings):
                return _verified_test_status(mount)

            store = VaultStorage(settings, state, status_provider=available)
            event = TripWireEvent("LOGIN_FAILED", username="bob", source="unit test", details={"source_ip": "192.0.2.4"})
            saved, _ = store.record_event(event)
            self.assertTrue(saved)
            root = mount / "TripWire_Vault"
            self.assertTrue((root / "logs" / "events" / f"{event.event_id}.json").exists())
            self.assertIn('"event_type":"LOGIN_FAILED"', (root / "logs" / "events.jsonl").read_text())
            with (root / "logs" / "events.csv").open(encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(rows[0]["username"], "bob")
            self.assertEqual(rows[0]["ip_network_info"], "192.0.2.4")
            self.assertEqual(store.recent_records()[0]["event_id"], event.event_id)

    def test_metadata_queues_and_flushes_when_volume_returns(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            mount = base / "usb"
            mount.mkdir()
            state = base / "state"
            connected = {"ready": False}
            settings = StorageSettings(mount_path=str(mount), minimum_free_mb=0)

            def status(_settings):
                if connected["ready"]:
                    return _verified_test_status(mount)
                return VolumeStatus(False, str(mount), None, reason="unplugged")

            store = VaultStorage(settings, state, status_provider=status)
            first = TripWireEvent("LOGIN_FAILED", username="alice")
            saved, _ = store.record_event(first)
            self.assertFalse(saved)
            self.assertTrue(store.pending_path.exists())
            connected["ready"] = True
            second = TripWireEvent("USB_STORAGE_CONNECTED")
            saved, _ = store.record_event(second)
            self.assertTrue(saved)
            self.assertFalse(store.pending_path.exists())
            lines = (mount / "TripWire_Vault" / "logs" / "events.jsonl").read_text().splitlines()
            ids = {json.loads(line)["event_id"] for line in lines}
            self.assertEqual(ids, {first.event_id, second.event_id})

    def test_capture_path_does_not_accept_event_id_as_path(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            mount = base / "usb"
            mount.mkdir()
            settings = StorageSettings(mount_path=str(mount), minimum_free_mb=0)
            provider = lambda _settings: _verified_test_status(mount)
            store = VaultStorage(settings, base / "state", status_provider=provider)
            target, logical = store.capture_target("../../evil")
            self.assertIsNotNone(target)
            self.assertTrue(target.parent == mount / "TripWire_Vault" / "captures")
            self.assertTrue(logical.startswith("captures/"))

    def test_capture_write_uses_verified_mount_and_local_fallback_is_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            mount = base / "usb"
            mount.mkdir()
            state = base / "state"
            connected = {"ready": True}
            settings = StorageSettings(mount_path=str(mount), minimum_free_mb=0)

            def status(_settings):
                if connected["ready"]:
                    return _verified_test_status(mount)
                return VolumeStatus(False, str(mount), None, reason="unplugged")

            store = VaultStorage(settings, state, status_provider=status)
            target, logical = store.capture_target("capture-test")
            store.write_capture(target, b"fake-jpeg")
            self.assertEqual(target.read_bytes(), b"fake-jpeg")
            self.assertEqual(logical, "captures/" + target.name)

            connected["ready"] = False
            with self.assertRaises(OSError):
                store.write_capture(mount / "TripWire_Vault" / "captures" / "must-not-land-locally.jpg", b"sensitive")
            self.assertFalse((mount / "TripWire_Vault" / "captures" / "must-not-land-locally.jpg").exists())

            local_target, local_logical = store.capture_target("explicit-local", allow_local_capture=True)
            store.write_capture(local_target, b"local-test")
            self.assertEqual(local_target.read_bytes(), b"local-test")
            self.assertTrue(local_logical.startswith("fallback:/"))
            store.remove_capture(local_target)
            self.assertFalse(local_target.exists())

            connected["ready"] = True
            external_target, _ = store.capture_target("cleanup-test")
            store.write_capture(external_target, b"partial-test")
            connected["ready"] = False
            with self.assertRaises(OSError):
                store.remove_capture(external_target)
            self.assertTrue(external_target.exists())
            connected["ready"] = True
            store.remove_capture(external_target)
            self.assertFalse(external_target.exists())


if __name__ == "__main__":
    unittest.main()

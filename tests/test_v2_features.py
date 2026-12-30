from __future__ import annotations

import json
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

from tripwire.config import AppConfig, GeofenceSettings, ServerSettings, StorageSettings, UsbGuardSettings
from tripwire.core.engine import TripWireEngine
from tripwire.core.geofence import evaluate_geofence, haversine_km
from tripwire.core.sync import FleetSyncClient
from tripwire.core.usb_guard import is_trusted_usb, scan_mount_for_suspicious_files
from tripwire.models import TripWireEvent
from tripwire.server.app import create_fleet_server
from tripwire.server.backup import create_server_backup
from tripwire.server.webpush import notification_for_event
from tripwire.storage.vault import VaultStorage


class UsbGuardAndGeofenceTests(unittest.TestCase):
    def test_usb_allowlist_suspicious_scan_and_auto_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            usb_dir = base / "fake_usb"
            usb_dir.mkdir()
            (usb_dir / "payload.ps1").write_text("Write-Host 'bad'", encoding="utf-8")
            (usb_dir / "autorun.inf").write_text("[autorun]", encoding="utf-8")
            (usb_dir / "notes.txt").write_text("ok", encoding="utf-8")

            found = scan_mount_for_suspicious_files(usb_dir)
            self.assertEqual(found, ["autorun.inf", "payload.ps1"])
            self.assertTrue(is_trusted_usb({"serial": "ABC-12345"}, ["abc-12345"]))
            self.assertFalse(is_trusted_usb({"serial": "EVIL-999"}, ["abc-12345"]))

            cfg = AppConfig(
                storage=StorageSettings(mode="local", minimum_free_mb=0),
                usb_guard=UsbGuardSettings(
                    trusted_devices=["TRUSTED-001"],
                    auto_lock_on_unknown_usb=True,
                    scan_suspicious_files=True,
                ),
            )
            store = VaultStorage(cfg.storage, state_dir=base / "state")
            locks: list[int] = []
            engine = TripWireEngine(cfg, [], store, lock_fn=lambda: (locks.append(1) or True, "Locked"))

            # Trusted USB does not lock or flag untrusted_usb.
            trusted_ev = TripWireEvent("USB_STORAGE_CONNECTED", details={"serial": "TRUSTED-001", "mount_path": str(usb_dir)})
            engine.process_event(trusted_ev)
            self.assertEqual(locks, [])
            self.assertTrue(trusted_ev.details.get("usb_trusted"))
            self.assertNotIn("untrusted_usb", trusted_ev.risk_flags)

            # Untrusted USB triggers suspicious file scan + auto-lock.
            bad_ev = TripWireEvent("USB_STORAGE_CONNECTED", details={"serial": "UNKNOWN-999", "mount_path": str(usb_dir)})
            engine.process_event(bad_ev)
            self.assertEqual(len(locks), 1)
            self.assertIn("untrusted_usb", bad_ev.risk_flags)
            self.assertIn("suspicious_usb_files", bad_ev.risk_flags)
            self.assertIn("auto_locked", bad_ev.risk_flags)
            self.assertEqual(bad_ev.details["suspicious_files"], ["autorun.inf", "payload.ps1"])

    def test_geofence_and_actionable_push_notifications(self):
        dist = haversine_km(-1.2921, 36.8219, -1.2921, 36.8219)
        self.assertAlmostEqual(dist, 0.0, places=3)

        settings = GeofenceSettings(
            enabled=True,
            trusted_wifi_ssids=["Office-WiFi"],
            safe_latitude=-1.2921,
            safe_longitude=36.8219,
            safe_radius_km=2.0,
        )
        flags, details = evaluate_geofence(settings, {"wifi": "Cafe-Free", "latitude": -1.35, "longitude": 36.90})
        self.assertIn("untrusted_wifi", flags)
        self.assertIn("outside_geofence", flags)
        self.assertGreater(details["distance_km"], 2.0)

        notif = notification_for_event(
            "Corp-01",
            {"event_type": "GEOFENCE_ALERT", "risk_flags": flags, "details": details},
            None,
        )
        self.assertIsNotNone(notif)
        kind, payload = notif
        self.assertEqual(kind, "geofence_alert")
        self.assertEqual([a["action"] for a in payload["actions"]], ["lock", "alarm"])


class FleetRolesPoliciesAndBackupTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.server = create_fleet_server("127.0.0.1", 0, self.base / "server-data")
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server.db.close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def _client(self):
        jar = CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

        def req(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            headers = {"Origin": self.url}
            if data is not None:
                headers["Content-Type"] = "application/json"
            r = urllib.request.Request(f"{self.url}{path}", data=data, headers=headers, method=method)
            try:
                with opener.open(r, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

        return req

    def test_roles_groups_policy_push_and_backup(self):
        admin = self._client()
        code, _ = admin("POST", "/api/auth/setup", {
            "username": "boss",
            "password": "AdminPassword123",
            "setup_code": self.server.setup_code,
        })
        self.assertEqual(code, 201)

        # Create a viewer user and verify viewer cannot mutate or trigger backups.
        code, created_viewer = admin("POST", "/api/users", {"username": "analyst", "password": "ViewerPassword123", "role": "viewer"})
        self.assertEqual(code, 201)
        viewer = self._client()
        code, _ = viewer("POST", "/api/auth/login", {"username": "analyst", "password": "ViewerPassword123"})
        self.assertEqual(code, 200)
        code, _ = viewer("GET", "/api/devices")
        self.assertEqual(code, 200)
        code, _ = viewer("POST", "/api/backup", {})
        self.assertEqual(code, 403)
        for path in ("/api/devices/enroll", "/api/devices/x/pair", "/api/devices/x/command", "/api/devices/x/lock"):
            self.assertEqual(viewer("POST", path, {"name": "x", "type": "LOST_MODE_ON", "password": "ViewerPassword123"})[0], 403, path)
        code, _ = viewer("PUT", "/api/policies/Engineering", {"settings": {}})
        self.assertEqual(code, 403)

        # Admin enrolls laptop, assigns group, and pushes a policy.
        code, enrolled = admin("POST", "/api/devices/enroll", {"name": "Eng-01"})
        self.assertEqual(code, 201)
        dev_id = enrolled["device_id"]
        token = enrolled["device_token"]
        code, _ = admin("PUT", f"/api/devices/{dev_id}/group", {"group_name": "Engineering"})
        self.assertEqual(code, 200)
        code, pol = admin("PUT", "/api/policies/Engineering", {
            "settings": {
                "usb_guard": {"auto_lock_on_unknown_usb": True, "trusted_devices": ["CORP-KEY-1"]},
                "storage": {"retention_days": 90},
            }
        })
        self.assertEqual(code, 200)
        self.assertEqual(pol["policy"]["version"], 1)

        # Agent with allow_policy_push=True receives and applies policy on heartbeat.
        cfg = AppConfig(
            storage=StorageSettings(mode="local", minimum_free_mb=0),
            server=ServerSettings(
                enabled=True,
                url=self.url,
                device_id=dev_id,
                device_token=token,
                allow_policy_push=True,
                sync_interval_seconds=5,
            ),
        )
        store = VaultStorage(cfg.storage, state_dir=self.base / "agent-state")
        sync = FleetSyncClient(cfg.server, state_dir=self.base / "agent-state")
        engine = TripWireEngine(cfg, [], store, sync_client=sync)
        res = sync.maybe_sync(
            resolve_capture=store.resolve_capture,
            record_audit_event=engine._record_remote_audit_event,
            apply_policy=engine._apply_remote_policy,
            force=True,
        )
        self.assertTrue(res["synced"])
        self.assertTrue(res["policy_applied"])
        self.assertTrue(cfg.usb_guard.auto_lock_on_unknown_usb)
        self.assertEqual(cfg.usb_guard.trusted_devices, ["CORP-KEY-1"])
        self.assertEqual(cfg.storage.retention_days, 90)
        self.assertEqual(cfg.server.policy_version, 1)

        # Hot backup produces a valid tar.gz containing fleet.db.
        backup_info = create_server_backup(self.base / "server-data", keep=2)
        archive = Path(backup_info["archive_path"])
        self.assertTrue(archive.is_file())
        with tarfile.open(archive, "r:gz") as tar:
            self.assertIn("fleet.db", tar.getnames())


if __name__ == "__main__":
    unittest.main()

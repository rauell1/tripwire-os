from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path
from unittest.mock import patch

from tripwire.config import AppConfig, ServerSettings, StorageSettings
from tripwire.core.autostart import build_macos_plist, render_linux_systemd_unit
from tripwire.core.engine import TripWireEngine
from tripwire.core.sync import FleetSyncClient
from tripwire.models import TripWireEvent
from tripwire.server.app import create_fleet_server
from tripwire.storage.vault import VaultStorage


class LocalVaultAndHashChainTests(unittest.TestCase):
    def test_local_vault_default_stores_events_and_captures_without_usb(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state"
            cfg = AppConfig()
            self.assertEqual(cfg.storage.mode, "local")
            cfg.storage.minimum_free_mb = 0
            store = VaultStorage(cfg.storage, state_dir=state)
            self.assertTrue(store.is_local_mode)
            status = store.status()
            self.assertTrue(status.available)

            target, logical = store.capture_target("evt-1")
            self.assertIsNotNone(target)
            self.assertTrue(logical.startswith("captures/"))
            store.write_capture(target, b"\xff\xd8\xff\xe0fake-jpeg")
            self.assertTrue(target.is_file())

            event = TripWireEvent("USB_STORAGE_CONNECTED", username="alice", file_path=logical)
            saved, msg = store.record_event(event)
            self.assertTrue(saved, msg)
            resolved = store.resolve_capture(logical)
            self.assertEqual(resolved, target.resolve())

            ok, count, _ = store.verify_hash_chain()
            self.assertTrue(ok)
            self.assertEqual(count, 1)

            # Tampering with events.jsonl must be caught by verify_hash_chain().
            jsonl = Path(status.vault_path) / "logs" / "events.jsonl"
            tampered = jsonl.read_text(encoding="utf-8").replace("alice", "mallory")
            jsonl.write_text(tampered, encoding="utf-8")
            ok_after, _, reason = store.verify_hash_chain()
            self.assertFalse(ok_after)
            self.assertIn("Tampering detected", reason)

    def test_legacy_mount_path_infers_external_mode(self):
        cfg = AppConfig.from_dict({"storage": {"mount_path": "E:\\"}})
        self.assertEqual(cfg.storage.mode, "external")
        default_cfg = AppConfig.from_dict({})
        self.assertEqual(default_cfg.storage.mode, "local")

    def test_retention_prunes_old_and_oversized_captures(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state"
            settings = StorageSettings(mode="local", minimum_free_mb=0, retention_days=7, max_captures_mb=1)
            store = VaultStorage(settings, state_dir=state)
            store.initialize()
            cap_dir = Path(store.status().vault_path) / "captures"

            old_file = cap_dir / "old.jpg"
            old_file.write_bytes(b"a" * 100)
            old_mtime = time.time() - (10 * 86400)
            os.utime(old_file, (old_mtime, old_mtime))

            big1 = cap_dir / "big1.jpg"
            big1.write_bytes(b"b" * (700 * 1024))
            t1 = time.time() - 60
            os.utime(big1, (t1, t1))

            big2 = cap_dir / "big2.jpg"
            big2.write_bytes(b"c" * (700 * 1024))

            deleted, freed = store.prune_captures()
            self.assertEqual(deleted, 2)  # old.jpg (age) + big1.jpg (size cap)
            self.assertGreater(freed, 700 * 1024)
            self.assertFalse(old_file.exists())
            self.assertFalse(big1.exists())
            self.assertTrue(big2.exists())

    def test_autostart_templates(self):
        unit = render_linux_systemd_unit(Path("/home/user/.config/tripwire/config.json"))
        self.assertIn("[Service]", unit)
        self.assertIn("agent --config", unit)
        plist = build_macos_plist(Path("/Users/user/.config/tripwire/config.json"), Path("/Users/user/.local/state/tripwire"))
        self.assertEqual(plist["RunAtLoad"], True)
        self.assertIn("agent", plist["ProgramArguments"])


class FleetServerEndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.server = create_fleet_server("127.0.0.1", 0, self.base / "server-data")
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.cookies = CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies))

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server.db.close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def _req(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict | bytes]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(f"{self.url}{path}", data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=5) as resp:
                raw = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                if "application/json" in ctype:
                    return resp.status, json.loads(raw.decode("utf-8"))
                return resp.status, raw
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return exc.code, json.loads(raw.decode("utf-8"))

    def test_full_fleet_sync_image_upload_and_remote_lock_flow(self):
        # 1. Setup initial admin account (and ensure a second setup is rejected).
        code, me = self._req("GET", "/api/auth/me")
        self.assertEqual(code, 200)
        self.assertTrue(me["needs_setup"])

        code, refused = self._req("POST", "/api/auth/setup", {"username": "admin", "password": "SuperSecretPassword123"})
        self.assertEqual(code, 403)  # the one-time setup code is required
        code, created = self._req("POST", "/api/auth/setup", {"username": "admin", "password": "SuperSecretPassword123",
                                                              "setup_code": self.server.setup_code})
        self.assertEqual(code, 201)
        self.assertEqual(created["user"]["username"], "admin")

        code, dup = self._req("POST", "/api/auth/setup", {"username": "other", "password": "AnotherPassword123"})
        self.assertEqual(code, 409)

        # 2. Enroll a laptop.
        code, enrolled = self._req("POST", "/api/devices/enroll", {"name": "Corp-Laptop-01"})
        self.assertEqual(code, 201)
        device_id = enrolled["device_id"]
        device_token = enrolled["device_token"]

        # 3. Configure local-first agent + FleetSyncClient and process an event with a photo.
        state_dir = self.base / "agent-state"
        config = AppConfig(
            storage=StorageSettings(mode="local", minimum_free_mb=0),
            server=ServerSettings(
                enabled=True,
                url=self.url,
                device_id=device_id,
                device_token=device_token,
                upload_images=True,
                allow_remote_lock=False,
                sync_interval_seconds=5,
            ),
        )
        storage = VaultStorage(config.storage, state_dir=state_dir)
        lock_calls: list[int] = []
        sync = FleetSyncClient(
            config.server,
            state_dir=state_dir,
            lock_fn=lambda: (lock_calls.append(1) or True, "Locked in test"),
        )
        engine = TripWireEngine(config, [], storage, sync_client=sync)

        target, logical = storage.capture_target("usb-intruder")
        jpeg_bytes = b"\xff\xd8\xff\xe0TEST_JPEG_PAYLOAD"
        storage.write_capture(target, jpeg_bytes)
        event = TripWireEvent("USB_STORAGE_CONNECTED", username="employee", file_path=logical, camera_status="captured")
        engine.process_event(event)
        res = sync.maybe_sync(
            resolve_capture=storage.resolve_capture,
            record_audit_event=engine._record_remote_audit_event,
            force=True,
        )
        self.assertTrue(res["synced"])
        self.assertEqual(res["uploaded"], 1)

        # 4. Admin sees laptop online, event synced, and image downloadable.
        code, dev_resp = self._req("GET", "/api/devices")
        self.assertEqual(code, 200)
        self.assertEqual(len(dev_resp["devices"]), 1)
        self.assertTrue(dev_resp["devices"][0]["online"])
        self.assertEqual(dev_resp["devices"][0]["image_count"], 1)

        code, ev_resp = self._req("GET", f"/api/events?device_id={device_id}")
        self.assertEqual(code, 200)
        self.assertEqual(len(ev_resp["events"]), 1)
        img_url = ev_resp["events"][0]["image_url"]
        self.assertIsNotNone(img_url)
        code, downloaded_img = self._req("GET", img_url)
        self.assertEqual(code, 200)
        self.assertEqual(downloaded_img, jpeg_bytes)

        # 5. Remote lock requires correct admin password.
        code, bad_pw = self._req("POST", f"/api/devices/{device_id}/lock", {"password": "wrong-password"})
        self.assertEqual(code, 403)

        code, lock_cmd = self._req(
            "POST",
            f"/api/devices/{device_id}/lock",
            {"password": "SuperSecretPassword123", "reason": "Unauthorized USB inserted"},
        )
        self.assertEqual(code, 201)

        # 6. First sync with allow_remote_lock=False -> denied, lock_fn NOT called.
        sync.maybe_sync(
            resolve_capture=storage.resolve_capture,
            record_audit_event=engine._record_remote_audit_event,
            force=True,
        )
        self.assertEqual(lock_calls, [])
        code, cmds = self._req("GET", f"/api/commands?device_id={device_id}")
        self.assertEqual(cmds["commands"][0]["status"], "denied")

        # 7. Enable allow_remote_lock=True, issue another lock -> executed & completed!
        config.server.allow_remote_lock = True
        code, _ = self._req(
            "POST",
            f"/api/devices/{device_id}/lock",
            {"password": "SuperSecretPassword123", "reason": "Confirmed theft"},
        )
        self.assertEqual(code, 201)
        sync.maybe_sync(
            resolve_capture=storage.resolve_capture,
            record_audit_event=engine._record_remote_audit_event,
            force=True,
        )
        self.assertEqual(len(lock_calls), 1)
        code, cmds = self._req("GET", f"/api/commands?device_id={device_id}")
        self.assertEqual(cmds["commands"][0]["status"], "completed")


if __name__ == "__main__":
    unittest.main()

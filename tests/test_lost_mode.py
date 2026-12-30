from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path

from tripwire.config import AppConfig, LostModeSettings, ServerSettings, StorageSettings, UsbGuardSettings
from tripwire.core.engine import TripWireEngine
from tripwire.core.lost_mode import (
    LAST_SYNC_FILE,
    activate_lost_mode,
    hash_unlock_pin,
    is_lost_mode_active,
    load_lost_mode,
    verify_and_clear_lost_mode,
    verify_unlock_pin,
)
from tripwire.core.sync import FleetSyncClient
from tripwire.models import TripWireEvent
from tripwire.server.app import create_fleet_server
from tripwire.storage.vault import VaultStorage


class PersistentLostModeTests(unittest.TestCase):
    def test_pin_hashing_and_offline_unlock(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory)
            pin_hash = hash_unlock_pin("987654")
            self.assertNotIn("987654", pin_hash)
            self.assertTrue(verify_unlock_pin("987654", pin_hash))
            self.assertFalse(verify_unlock_pin("000000", pin_hash))

            activate_lost_mode(state_dir, message="Stolen!", sound=True, unlock_pin_hash=pin_hash)
            self.assertTrue(is_lost_mode_active(state_dir))
            self.assertFalse(verify_and_clear_lost_mode(state_dir, "111111"))
            self.assertTrue(is_lost_mode_active(state_dir))
            self.assertTrue(verify_and_clear_lost_mode(state_dir, "987654"))
            self.assertFalse(is_lost_mode_active(state_dir))

    def test_reboot_persistence_watchdog_and_offline_triggers(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory) / "state"
            pin_hash = hash_unlock_pin("4321")
            cfg = AppConfig(
                storage=StorageSettings(mode="local", minimum_free_mb=0),
                usb_guard=UsbGuardSettings(trusted_devices=["MY-USB"]),
                lost_mode=LostModeSettings(
                    failed_login_threshold=3,
                    trigger_on_untrusted_usb=True,
                    offline_deadman_days=7,
                    owner_unlock_pin_hash=pin_hash,
                ),
            )
            store = VaultStorage(cfg.storage, state_dir=state_dir)
            launches: list[dict] = []
            locks: list[int] = []

            def fake_alert(msg, *, sound, seconds, persistent=False, state_dir=None):
                launches.append({"msg": msg, "sound": sound, "persistent": persistent})
                return True, "Launched"

            engine = TripWireEngine(
                cfg, [], store,
                lock_fn=lambda: (locks.append(1) or True, "Locked"),
                alert_fn=fake_alert,
            )

            # 3 failed logins offline triggers Persistent Lost Mode + lock + persistent alarm.
            for _ in range(3):
                engine.process_event(TripWireEvent("LOGIN_FAILED", username="thief"))
            self.assertTrue(is_lost_mode_active(state_dir))
            self.assertEqual(len(locks), 1)
            self.assertEqual(len(launches), 1)
            self.assertTrue(launches[0]["persistent"])

            # Simulate a hard reboot: a brand-new TripWireEngine starts up and poll_once()
            # immediately relaunches the persistent Lost Mode alarm window!
            engine_after_reboot = TripWireEngine(cfg, [], store, alert_fn=fake_alert)
            engine_after_reboot.poll_once()
            self.assertEqual(len(launches), 2)
            self.assertTrue(launches[1]["persistent"])

            # Clearing with Owner PIN stops it permanently.
            self.assertTrue(verify_and_clear_lost_mode(state_dir, "4321"))
            engine_after_reboot.poll_once()
            self.assertEqual(len(launches), 2)

            # Offline dead-man switch triggers if last server sync was > 7 days ago.
            stale = (datetime.now(timezone.utc) - timedelta(days=9)).isoformat().replace("+00:00", "Z")
            (state_dir / LAST_SYNC_FILE).write_text(stale, encoding="utf-8")
            engine_after_reboot.poll_once()
            self.assertTrue(is_lost_mode_active(state_dir))
            self.assertIn("deadman", load_lost_mode(state_dir).triggered_by)

    def test_remote_lost_mode_on_and_off_from_phone_console(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            server = create_fleet_server("127.0.0.1", 0, base / "server-data")
            port = server.server_address[1]
            url = f"http://127.0.0.1:{port}"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                jar = CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

                def req(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    headers = {"Origin": url}
                    if data is not None:
                        headers["Content-Type"] = "application/json"
                    r = urllib.request.Request(f"{url}{path}", data=data, headers=headers, method=method)
                    try:
                        with opener.open(r, timeout=5) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as exc:
                        return exc.code, json.loads(exc.read().decode("utf-8"))

                code, _ = req("POST", "/api/auth/setup", {
                    "username": "owner", "password": "OwnerPassword123", "setup_code": server.setup_code,
                })
                self.assertEqual(code, 201)
                code, enrolled = req("POST", "/api/devices/enroll", {"name": "Roy-Laptop"})
                self.assertEqual(code, 201)
                dev_id, token = enrolled["device_id"], enrolled["device_token"]

                # Turn ON Persistent Lost Mode from phone (with password + optional offline PIN).
                code, _ = req("POST", f"/api/devices/{dev_id}/command", {
                    "type": "LOST_MODE_ON",
                    "password": "OwnerPassword123",
                    "message": "Call 0700-123456",
                    "sound": True,
                    "unlock_pin": "246810",
                })
                self.assertEqual(code, 201)

                state_dir = base / "agent-state"
                cfg = AppConfig(
                    storage=StorageSettings(mode="local", minimum_free_mb=0),
                    server=ServerSettings(
                        enabled=True, url=url, device_id=dev_id, device_token=token,
                        allow_remote_lock=True, allow_lost_mode=True, sync_interval_seconds=5,
                    ),
                )
                launches: list[dict] = []
                locks: list[int] = []
                sync = FleetSyncClient(
                    cfg.server, state_dir=state_dir,
                    lock_fn=lambda: (locks.append(1) or True, "Locked"),
                    alert_fn=lambda msg, **kw: (launches.append({"msg": msg, **kw}) or True, "Lost Mode on"),
                )
                sync.maybe_sync(force=True)
                self.assertTrue(is_lost_mode_active(state_dir))
                self.assertEqual(len(locks), 1)
                self.assertEqual(len(launches), 1)
                self.assertTrue(launches[0]["persistent"])

                # Next heartbeat reports lost_mode_active=True to Fleet Console!
                sync.maybe_sync(force=True)
                code, devs = req("GET", "/api/devices")
                self.assertTrue(devs["devices"][0]["lost_mode_active"])

                # Turn OFF Lost Mode from phone -> laptop clears lost-mode.json automatically!
                code, _ = req("POST", f"/api/devices/{dev_id}/command", {
                    "type": "LOST_MODE_OFF",
                    "password": "OwnerPassword123",
                })
                self.assertEqual(code, 201)
                sync.maybe_sync(force=True)
                self.assertFalse(is_lost_mode_active(state_dir))
            finally:
                server.shutdown()
                server.server_close()
                server.db.close()
                thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()

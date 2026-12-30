from __future__ import annotations

import json
import os
import tempfile
import threading
import types
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from unittest import mock

from tripwire.config import AppConfig, LostModeSettings, ServerSettings, StorageSettings, UsbGuardSettings
from tripwire.core import lockscreen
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



class LostModeSafetyTests(unittest.TestCase):
    """Lost Mode must never switch itself on by accident."""

    def _engine(self, state_dir: Path, **lost):
        cfg = AppConfig(storage=StorageSettings(mode="local", minimum_free_mb=0), lost_mode=LostModeSettings(**lost))
        return TripWireEngine(cfg, [], VaultStorage(cfg.storage, state_dir=state_dir),
                              lock_fn=lambda: (True, "Locked"), alert_fn=lambda *a, **k: (True, "Launched"))

    def test_wrong_passwords_do_nothing_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = self._engine(Path(directory))
            for _ in range(20):
                engine.process_event(TripWireEvent("LOGIN_FAILED", username="owner"))
            self.assertFalse(is_lost_mode_active(directory))

    def test_offline_triggers_need_an_owner_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = self._engine(Path(directory), failed_login_threshold=2)
            events = [TripWireEvent("LOGIN_FAILED", username="owner") for _ in range(4)]
            for event in events:
                engine.process_event(event)
            self.assertFalse(is_lost_mode_active(directory))
            self.assertNotIn("lost_mode_triggered", events[-1].risk_flags)

    def test_laptop_that_was_switched_off_gets_time_to_sync_first(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = self._engine(Path(directory), offline_deadman_days=7, owner_unlock_pin_hash=hash_unlock_pin("4321"))
            engine.sync_client = mock.Mock(state_dir=Path(directory), is_configured=False)
            stale = (datetime.now(timezone.utc) - timedelta(days=9)).isoformat()
            (Path(directory) / LAST_SYNC_FILE).write_text(stale, encoding="utf-8")
            engine._enforce_lost_mode()
            self.assertFalse(is_lost_mode_active(directory))
            engine._started_clock -= 3600
            engine._enforce_lost_mode()
            self.assertTrue(is_lost_mode_active(directory))
            # Clearing it starts the countdown again instead of re-engaging at once.
            self.assertTrue(verify_and_clear_lost_mode(directory, "4321"))
            engine._enforce_lost_mode()
            self.assertFalse(is_lost_mode_active(directory))

    def test_remote_alarm_consent_is_not_lost_mode_consent(self):
        with tempfile.TemporaryDirectory() as directory:
            client = FleetSyncClient(ServerSettings(allow_remote_alarm=True), state_dir=Path(directory),
                                     lock_fn=lambda: (True, ""), alert_fn=lambda *a, **k: (True, ""))
            client._post_json = mock.Mock(return_value={})
            self.assertFalse(client._heartbeat_body(None)["allow_lost_mode"])
            client._handle_command({"command_id": "1", "command_type": "LOST_MODE_ON", "payload": {}}, record_audit_event=None)
            self.assertFalse(is_lost_mode_active(directory))
            self.assertEqual(client._post_json.call_args[0][1]["status"], "denied")


class LockScreenRestoreTests(unittest.TestCase):
    """A pretend Windows lock screen: the real one is never touched."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.mine = self.dir / "holiday.jpg"
        self.standard = self.dir / "screen" / "img100.jpg"
        self.standard.parent.mkdir()
        for picture in (self.mine, self.standard):
            picture.write_bytes(b"x")
        self.shown: str | None = str(self.mine)
        self.works = True
        fake_os = types.SimpleNamespace(name="nt", path=os.path, replace=os.replace)
        for name, value in (("os", fake_os), ("_get_windows_lockscreen_path", lambda: self.shown),
                            ("_set_windows_lockscreen_image", self._set), ("WINDOWS_DEFAULT_LOCKSCREEN", self.standard),
                            ("generate_lost_mode_banner", lambda path, message: path.write_bytes(b"red"))):
            patcher = mock.patch.object(lockscreen, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _set(self, path):
        if self.works:
            self.shown = str(path)
        return self.works, "ok" if self.works else "refused"

    def _apply(self):
        self.assertTrue(lockscreen.apply_lost_mode_lockscreen(self.dir, "x")[0])
        self.assertIn(lockscreen.BANNER_FILE, self.shown)

    def test_own_picture_comes_back(self):
        self._apply()
        self._apply()  # a second time must not overwrite the backup with the red picture
        self.assertTrue(lockscreen.restore_lockscreen(self.dir)[0])
        self.assertEqual(self.shown, str(self.mine))
        self.assertFalse(lockscreen.restore_pending(self.dir))

    def test_failed_restore_is_kept_for_a_later_try(self):
        self._apply()
        self.works = False
        self.assertFalse(lockscreen.restore_lockscreen(self.dir)[0])
        self.assertTrue(lockscreen.restore_pending(self.dir))
        self.works = True
        self.assertTrue(lockscreen.restore_lockscreen(self.dir)[0])
        self.assertEqual(self.shown, str(self.mine))

    def test_red_picture_without_a_backup_is_replaced(self):
        self.shown = r"C:\Users\me\AppData\Local\Temp\tmp1\lost-mode-lockscreen.png"
        self.assertTrue(lockscreen.restore_lockscreen(self.dir)[0])
        self.assertEqual(self.shown, str(self.standard))

    def test_missing_original_falls_back_to_a_windows_picture(self):
        self._apply()
        self.mine.unlink()
        self.assertTrue(lockscreen.restore_lockscreen(self.dir)[0])
        self.assertEqual(self.shown, str(self.standard))

    def test_other_pictures_are_left_alone(self):
        lockscreen.restore_lockscreen(self.dir)
        self.assertEqual(self.shown, str(self.mine))
        self._apply()
        self.shown = "new-choice.jpg"
        lockscreen.restore_lockscreen(self.dir)
        self.assertEqual(self.shown, "new-choice.jpg")

    def test_active_lost_mode_keeps_the_red_picture(self):
        self._apply()
        self.assertFalse(lockscreen.restore_lockscreen(self.dir, unless=lambda: True)[0])
        self.assertIn(lockscreen.BANNER_FILE, self.shown)

    def test_unreadable_lock_screen_is_not_changed(self):
        self.shown = None
        self.assertFalse(lockscreen.apply_lost_mode_lockscreen(self.dir, "x")[0])
        self.assertIsNone(self.shown)


if __name__ == "__main__":
    unittest.main()

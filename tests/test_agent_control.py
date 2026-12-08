"""Single-instance agent, cooperative stop, heartbeat and cross-process vault locking."""

from __future__ import annotations

import json
import logging
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tripwire import cli
from tripwire.config import AppConfig, StorageSettings, save_config
from tripwire.core.engine import TripWireEngine
from tripwire.core.instance import (
    FileLock,
    VAULT_LOCK_NAME,
    agent_is_running,
    agent_lock,
    read_agent_status,
    request_agent_stop,
    stop_file,
    write_agent_status,
)
from tripwire.models import TripWireEvent
from tripwire.storage.vault import VaultStorage
from tripwire.storage.volume import VolumeStatus


class RecordingStorage:
    def __init__(self):
        self.records = []

    def capture_target(self, event_id, allow_local_capture=False):
        return None, None

    def record_event(self, event):
        self.records.append(event)
        return True, "saved"


class FailingMonitor:
    name = "broken"

    def __init__(self):
        self.calls = 0

    def poll(self):
        self.calls += 1
        raise RuntimeError("access denied")

    def close(self):
        pass


class ListLogger:
    def __init__(self):
        self.messages = []

    def _log(self, level, message, *args):
        self.messages.append((level, message % args if args else message))

    def warning(self, message, *args):
        self._log("warning", message, *args)

    def info(self, message, *args):
        self._log("info", message, *args)

    def debug(self, message, *args):
        self._log("debug", message, *args)


def _quiet_config() -> AppConfig:
    config = AppConfig()
    config.agent.poll_interval_seconds = 1
    for name in ("windows_security", "windows_usb_storage", "linux_auth_log", "linux_usb_storage", "linux_external_mounts"):
        setattr(config.monitors, name, False)
    return config


class FileLockTests(unittest.TestCase):
    def test_lock_is_exclusive_and_released(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "x.lock"
            first = FileLock(path)
            self.assertTrue(first.acquire(blocking=False))
            second = FileLock(path)
            self.assertFalse(second.acquire(blocking=False))
            self.assertFalse(second.acquire(timeout=0.2))
            first.release()
            self.assertTrue(second.acquire(blocking=False))
            second.release()

    def test_agent_is_running_reflects_the_agent_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertFalse(agent_is_running(directory))
            lock = agent_lock(directory)
            lock.acquire()
            try:
                self.assertTrue(agent_is_running(directory))
            finally:
                lock.release()
            self.assertFalse(agent_is_running(directory))

    def test_status_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertIsNone(read_agent_status(directory))
            write_agent_status(directory, {"running": True, "pid": 42})
            self.assertEqual(read_agent_status(directory), {"running": True, "pid": 42})


class EngineStopTests(unittest.TestCase):
    def test_stop_file_ends_loop_and_flushes_burst_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            config = AppConfig()
            config.agent.poll_interval_seconds = 3600  # the stop must not wait for this
            config.agent.event_log_cooldown_seconds = 600
            storage = RecordingStorage()
            now = datetime.now(timezone.utc)
            events = [TripWireEvent("LOGIN_FAILED", timestamp=now + timedelta(seconds=i), username="bob") for i in range(3)]

            class OneShot:
                name = "one-shot"

                def __init__(self):
                    self.events = events

                def poll(self):
                    values, self.events = self.events, []
                    return values

                def close(self):
                    pass

            engine = TripWireEngine(config, [OneShot()], storage)
            beats = []
            thread = threading.Thread(
                target=engine.run_forever,
                kwargs={"stop_file": stop_file(directory), "heartbeat": lambda eng, errors: beats.append(errors)},
            )
            thread.start()
            time.sleep(0.3)
            request_agent_stop(directory)
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive(), "agent did not stop within a few seconds")
            types = [event.event_type for event in storage.records]
            self.assertEqual(types, ["LOGIN_FAILED", "EVENT_BURST_SUMMARY"])
            self.assertEqual(storage.records[1].details["coalesced_repeat_count"], 2)
            self.assertTrue(beats)

    def test_repeating_monitor_error_is_logged_once(self):
        logger = ListLogger()
        monitor = FailingMonitor()
        engine = TripWireEngine(AppConfig(), [monitor], RecordingStorage(), logger=logger)
        for _ in range(4):
            _events, errors = engine.poll_once()
            self.assertEqual(errors, ["broken: access denied"])
        warnings = [text for level, text in logger.messages if level == "warning"]
        self.assertEqual(len(warnings), 1)
        self.assertEqual(engine.monitor_errors, {"broken": "access denied"})


class CliAgentTests(unittest.TestCase):
    def test_second_agent_refuses_to_start(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            save_config(_quiet_config(), config_path)
            state = Path(directory) / "state"
            lock = agent_lock(state)
            lock.acquire()
            try:
                started = time.monotonic()
                code = cli.main(["agent", "--config", str(config_path), "--once", "--state-dir", str(state)])
            finally:
                lock.release()
            self.assertEqual(code, 3)
            self.assertLess(time.monotonic() - started, 10)
            # The refused run must not leave its log file open (Windows
            # cannot delete an open file when the temp folder is cleaned).
            for handler in logging.getLogger("tripwire.agent").handlers:
                filename = getattr(handler, "baseFilename", "")
                self.assertFalse(filename.startswith(str(state.resolve())), filename)

    def test_agent_runs_writes_heartbeat_and_stops_on_request(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            save_config(_quiet_config(), config_path)
            state = Path(directory) / "state"
            result = {}
            thread = threading.Thread(target=lambda: result.setdefault(
                "code", cli.main(["agent", "--config", str(config_path), "--state-dir", str(state)])))
            thread.start()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and not (read_agent_status(state) or {}).get("running"):
                time.sleep(0.05)
            heartbeat = read_agent_status(state)
            self.assertTrue(heartbeat and heartbeat["running"])
            self.assertTrue(agent_is_running(state))
            request_agent_stop(state)
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result.get("code"), 0)
            self.assertFalse(read_agent_status(state)["running"])
            self.assertFalse(agent_is_running(state))
            self.assertFalse(stop_file(state).exists())
            # The agent must close the log files it opened (Windows cannot delete open files).
            open_logs = [h for h in logging.getLogger("tripwire.agent").handlers
                         if str(getattr(h, "baseFilename", "")).startswith(str(state))]
            self.assertEqual(open_logs, [])


class VaultInterprocessLockTests(unittest.TestCase):
    def test_record_event_waits_for_the_shared_vault_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state"
            storage = VaultStorage(
                StorageSettings(),
                state_dir=state,
                status_provider=lambda _settings: VolumeStatus(False, None, None, reason="unplugged"),
            )
            other_process = FileLock(state / VAULT_LOCK_NAME)
            self.assertTrue(other_process.acquire())
            done = threading.Event()
            thread = threading.Thread(target=lambda: (storage.record_event(TripWireEvent("TEST_ALERT")), done.set()))
            thread.start()
            time.sleep(0.4)
            self.assertFalse(done.is_set(), "write did not wait for the lock held by another writer")
            other_process.release()
            thread.join(timeout=5)
            self.assertTrue(done.is_set())
            lines = storage.pending_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(json.loads(lines[0])["event_type"], "TEST_ALERT")


if __name__ == "__main__":
    unittest.main()

"""Regression tests for monitor accuracy fixes (duplicates, backlog, journald, sessions)."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import textwrap
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from tripwire.config import AppConfig
from tripwire.monitors import factory
from tripwire.monitors.linux_auth import LinuxAuthLogMonitor
from tripwire.monitors.linux_mounts import ExternalMountMonitor
from tripwire.monitors.powershell import PowerShellSession, build_script
from tripwire.monitors.windows_security import SECURITY_QUERY, WindowsSecurityMonitor
from tripwire.monitors.windows_usb import WindowsUSBStorageMonitor

# A stand-in for the PowerShell request loop: same line protocol, Python inside.
FAKE_SHELL = textwrap.dedent('''
    import json, sys
    for line in sys.stdin:
        name, _, arg = line.rstrip("\\n").partition("|")
        if name == "echo":
            print("stray host output", flush=True)
            print("OK " + arg, flush=True)
        elif name == "fail":
            print("ERR access is denied", flush=True)
        elif name == "die":
            sys.exit(5)
        else:
            print("ERR unknown " + name, flush=True)
''')


class FakeSession:
    def __init__(self, replies):
        self.replies = list(replies)
        self.queries = []
        self.registered = {}

    def register(self, name, body):
        self.registered[name] = body

    def query(self, name, argument=""):
        self.queries.append((name, argument))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def close(self):
        pass


def _row(event_id, record_id, when, **data):
    fields = "".join(f'<Data Name="{key}">{value}</Data>' for key, value in data.items())
    return {"EventId": event_id, "RecordId": record_id, "TimeCreated": when.isoformat(),
            "Xml": f"<Event><EventData>{fields}</EventData></Event>"}


class PowerShellSessionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        script = Path(self.directory.name) / "fake_shell.py"
        script.write_text(FAKE_SHELL, encoding="utf-8")
        self.session = PowerShellSession(command=[sys.executable, "-I", str(script)], timeout=10)

    def tearDown(self):
        self.session.close()
        self.directory.cleanup()

    def test_one_process_answers_many_queries_and_skips_stray_output(self):
        self.assertEqual(self.session.query("echo", "first"), "first")
        pid = self.session._process.pid
        self.assertEqual(self.session.query("echo", "second"), "second")
        self.assertEqual(self.session._process.pid, pid, "a new process was started for the second query")

    def test_errors_are_raised_and_a_dead_process_is_restarted(self):
        with self.assertRaisesRegex(RuntimeError, "access is denied"):
            self.session.query("fail")
        with self.assertRaisesRegex(RuntimeError, "exited unexpectedly"):
            self.session.query("die")
        self.assertEqual(self.session.query("echo", "back"), "back")

    def test_arguments_must_be_single_line(self):
        with self.assertRaises(ValueError):
            self.session.query("echo", "a\nb")

    def test_generated_script_contains_every_handler(self):
        script = build_script({"security": SECURITY_QUERY, "usb": "1"})
        self.assertIn("'security' = { param($arg)", script)
        self.assertIn("'usb' = { param($arg)", script)
        self.assertNotIn("exit ", SECURITY_QUERY)  # an exit would kill the shared loop


class WindowsSecurityMonitorTests(unittest.TestCase):
    def test_query_filters_logon_types_and_reads_oldest_first(self):
        self.assertIn("-Oldest", SECURITY_QUERY)
        self.assertIn("Data[@Name='LogonType']='7'", SECURITY_QUERY)
        self.assertNotIn("Data[@Name='LogonType']='5'", SECURITY_QUERY)

    def test_unlock_logged_as_4624_and_4801_is_reported_once(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        rows = [
            _row(4624, 10, now, TargetUserName="alice", LogonType="7"),
            _row(4801, 11, now + timedelta(seconds=1), TargetUserName="alice"),
            _row(4625, 12, now + timedelta(seconds=30), TargetUserName="alice", LogonType="2"),
            _row(4624, 13, now + timedelta(seconds=60), TargetUserName="alice", LogonType="7"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            session = FakeSession([json.dumps(rows)])
            monitor = WindowsSecurityMonitor(directory, session=session)
            events = monitor.poll()
        self.assertEqual([event.event_type for event in events], ["SESSION_UNLOCKED", "LOGIN_FAILED", "SESSION_UNLOCKED"])
        self.assertIn("security", session.registered)

    def test_backlog_is_drained_from_the_cursor_across_polls(self):
        now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=2)
        first = [_row(4625, i, now + timedelta(seconds=i), TargetUserName="bob") for i in range(1, 4)]
        second = [_row(4625, 3, now + timedelta(seconds=3), TargetUserName="bob"),
                  _row(4625, 4, now + timedelta(seconds=4), TargetUserName="bob")]
        with tempfile.TemporaryDirectory() as directory:
            session = FakeSession([json.dumps(first), json.dumps(second)])
            monitor = WindowsSecurityMonitor(directory, session=session)
            self.assertEqual(len(monitor.poll()), 3)
            again = monitor.poll()
            self.assertEqual([event.details["record_id"] for event in again], [4])
            start = datetime.fromisoformat(session.queries[1][1])
            self.assertLessEqual(start, now + timedelta(seconds=3))

    def test_access_errors_explain_event_log_readers(self):
        with tempfile.TemporaryDirectory() as directory:
            monitor = WindowsSecurityMonitor(directory, session=FakeSession([RuntimeError("Attempted to perform an unauthorized operation.")]))
            with self.assertRaisesRegex(RuntimeError, "Event Log Readers"):
                monitor.poll()

    def test_usb_monitor_uses_the_shared_session(self):
        session = FakeSession(["[]", json.dumps([{"PNPDeviceID": "USBSTOR\\\\DISK1", "Model": "Stick"}])])
        monitor = WindowsUSBStorageMonitor(session=session)
        self.assertEqual(monitor.poll(), [])
        events = monitor.poll()
        self.assertEqual([event.event_type for event in events], ["USB_STORAGE_CONNECTED"])
        self.assertEqual(session.queries, [("usb", ""), ("usb", "")])


class LinuxMonitorFixTests(unittest.TestCase):
    def test_one_ssh_failure_is_one_event(self):
        lines = [
            "Dec  8 10:00:01 host sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=1.2.3.4  user=bob",
            "Dec  8 10:00:03 host sshd[1]: Failed password for bob from 1.2.3.4 port 22 ssh2",
        ]
        events = [event for line in lines if (event := LinuxAuthLogMonitor._parse_line(line, "auth.log"))]
        self.assertEqual([(event.event_type, event.username) for event in events], [("LOGIN_FAILED", "bob")])
        self.assertEqual(events[0].network_info, "1.2.3.4")

    def test_non_ssh_pam_failures_are_still_reported(self):
        line = "Dec  8 10:00:01 host sudo: pam_unix(sudo:auth): authentication failure; logname=alice uid=1000 euid=0 tty=/dev/pts/0 ruser=alice rhost=  user=alice"
        self.assertEqual(LinuxAuthLogMonitor._parse_line(line, "auth.log").event_type, "LOGIN_FAILED")

    def _fake_journalctl(self, directory: Path, entries_file: Path) -> str:
        script = directory / "journalctl"
        script.write_text(textwrap.dedent(f'''\
            #!{sys.executable} -I
            import json, sys
            args = sys.argv[1:]
            with open({str(directory / "calls.jsonl")!r}, "a") as log:
                log.write(json.dumps(args) + "\\n")
            entries = [json.loads(l) for l in open({str(entries_file)!r}) if l.strip()]
            after = next((a.split("=", 1)[1] for a in args if a.startswith("--after-cursor=")), None)
            if after is not None:
                ids = [e["__CURSOR"] for e in entries]
                entries = entries[ids.index(after) + 1:] if after in ids else entries
            if "--lines=1" in args:
                entries = entries[-1:]
            for e in entries:
                print(json.dumps(e))
        '''), encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return str(script)

    @unittest.skipIf(os.name == "nt", "POSIX executable script")
    def test_journal_fallback_when_no_auth_log_files_exist(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            entries_file = directory / "entries.jsonl"

            def entry(cursor, message, seconds):
                return {"__CURSOR": cursor, "MESSAGE": message, "SYSLOG_IDENTIFIER": "sshd", "_PID": "7",
                        "__REALTIME_TIMESTAMP": str(int((1_700_000_000 + seconds) * 1_000_000))}

            entries_file.write_text(json.dumps(entry("c1", "Failed password for old from 192.0.2.1 port 22 ssh2", 0)) + "\n")
            journalctl = self._fake_journalctl(directory, entries_file)
            monitor = LinuxAuthLogMonitor(directory / "state", [directory / "missing.log"], journalctl=journalctl)
            self.assertEqual(monitor.poll(), [], "pre-existing journal history must not be replayed")
            with entries_file.open("a") as handle:
                handle.write(json.dumps(entry("c2", "Failed password for eve from 192.0.2.9 port 22 ssh2", 10)) + "\n")
                handle.write(json.dumps(entry("c3", "pam_unix(sshd:auth): authentication failure; user=eve", 11)) + "\n")
            events = monitor.poll()
            self.assertEqual([(event.event_type, event.username) for event in events], [("LOGIN_FAILED", "eve")])
            self.assertEqual(events[0].timestamp, datetime.fromtimestamp(1_700_000_010, tz=timezone.utc))
            self.assertEqual(monitor.poll(), [])
            # A restarted agent resumes from the saved cursor.
            restarted = LinuxAuthLogMonitor(directory / "state", [directory / "missing.log"], journalctl=journalctl)
            self.assertEqual(restarted.poll(), [])

    def test_missing_logs_and_journal_is_reported(self):
        with tempfile.TemporaryDirectory() as raw:
            monitor = LinuxAuthLogMonitor(Path(raw) / "state", [Path(raw) / "missing.log"])
            with mock.patch("tripwire.monitors.linux_auth.shutil.which", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "login monitoring is inactive"):
                    monitor.poll()

    def test_mount_monitor_event_names(self):
        monitor = ExternalMountMonitor()
        snapshots = [{}, {"/media/u/STICK": {"source": "/dev/sdb1", "filesystem": "vfat"}}, {}]
        with mock.patch.object(ExternalMountMonitor, "_snapshot", side_effect=snapshots):
            self.assertEqual(monitor.poll(), [])
            self.assertEqual([event.event_type for event in monitor.poll()], ["EXTERNAL_MOUNT_ADDED"])
            self.assertEqual([event.event_type for event in monitor.poll()], ["EXTERNAL_MOUNT_REMOVED"])

    def test_factory_avoids_duplicate_usb_events_on_linux(self):
        with tempfile.TemporaryDirectory() as raw, mock.patch.object(factory.platform, "system", return_value="Linux"):
            monitors = factory.create_monitors(AppConfig(), state_dir=raw)
            mount = next(item for item in monitors if isinstance(item, ExternalMountMonitor))
            self.assertEqual(mount.connected_event, "EXTERNAL_MOUNT_ADDED")
            config = AppConfig()
            config.monitors.linux_usb_storage = False
            mount = next(item for item in factory.create_monitors(config, state_dir=raw) if isinstance(item, ExternalMountMonitor))
            self.assertEqual(mount.connected_event, "USB_STORAGE_CONNECTED")


if __name__ == "__main__":
    unittest.main()

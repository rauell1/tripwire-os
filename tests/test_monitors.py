from __future__ import annotations

import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tripwire.monitors.linux_auth import LinuxAuthLogMonitor
from tripwire.monitors.linux_usb import LinuxUSBStorageMonitor
from tripwire.monitors.windows_security import WindowsSecurityMonitor


class MonitorTests(unittest.TestCase):
    def test_linux_ssh_failure_and_success_normalization(self):
        failed = LinuxAuthLogMonitor._parse_line("Dec  8 10:20:30 host sshd[1]: Failed password for invalid user guest from 192.0.2.5 port 22 ssh2", "/var/log/auth.log")
        succeeded = LinuxAuthLogMonitor._parse_line("Dec  8 10:21:30 host sshd[1]: Accepted publickey for alice from 192.0.2.6 port 22 ssh2", "/var/log/auth.log")
        self.assertEqual(failed.event_type, "LOGIN_FAILED")
        self.assertEqual(failed.username, "guest")
        self.assertEqual(failed.network_info, "192.0.2.5")
        self.assertEqual(succeeded.event_type, "LOGIN_SUCCEEDED")
        self.assertEqual(succeeded.username, "alice")

    def test_linux_auth_tailer_baselines_existing_lines_then_detects_new_ones(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            log = base / "auth.log"
            old = "Dec  8 10:20:30 host sshd[1]: Failed password for olduser from 192.0.2.5 port 22 ssh2\n"
            new = "Dec  8 10:21:30 host sshd[1]: Failed password for newuser from 192.0.2.6 port 22 ssh2\n"
            log.write_text(old, encoding="utf-8")
            monitor = LinuxAuthLogMonitor(base / "state", [log])
            self.assertEqual(monitor.poll(), [])
            with log.open("a", encoding="utf-8") as handle:
                handle.write(new)
            events = monitor.poll()
            self.assertEqual([event.username for event in events], ["newuser"])

    def test_windows_event_data_and_logon_type_mapping(self):
        xml = '<Event><EventData><Data Name="TargetUserName">alice</Data><Data Name="LogonType">7</Data><Data Name="IpAddress">-</Data></EventData></Event>'
        data = WindowsSecurityMonitor._event_data(xml)
        event = WindowsSecurityMonitor._normalize(datetime.now(timezone.utc), 17, 4624, data)
        self.assertEqual(event.event_type, "SESSION_UNLOCKED")
        self.assertEqual(event.username, "alice")

    def test_windows_service_logons_are_filtered(self):
        data = {"TargetUserName": "svc", "LogonType": "5"}
        self.assertIsNone(WindowsSecurityMonitor._normalize(datetime.now(timezone.utc), 18, 4624, data))

    def test_linux_sysfs_monitor_detects_unmounted_removable_disks(self):
        with tempfile.TemporaryDirectory() as directory:
            sys_block = Path(directory) / "block"
            sys_block.mkdir()

            def add_device(name, serial):
                device = sys_block / name
                (device / "device").mkdir(parents=True)
                (device / "removable").write_text("1\n")
                (device / "size").write_text("2048\n")
                (device / "device" / "serial").write_text(serial + "\n")
                (device / "device" / "model").write_text("Test USB disk\n")
                return device

            disk_a = add_device("sda", "SERIAL-A")
            monitor = LinuxUSBStorageMonitor(sys_block)
            self.assertEqual(monitor.poll(), [])
            add_device("sdb", "SERIAL-B")
            connected = monitor.poll()
            self.assertEqual([event.event_type for event in connected], ["USB_STORAGE_CONNECTED"])
            self.assertEqual(connected[0].details["serial_number"], "SERIAL-B")
            shutil.rmtree(disk_a)
            disconnected = monitor.poll()
            self.assertEqual([event.event_type for event in disconnected], ["USB_STORAGE_DISCONNECTED"])
            self.assertEqual(disconnected[0].details["serial_number"], "SERIAL-A")


if __name__ == "__main__":
    unittest.main()

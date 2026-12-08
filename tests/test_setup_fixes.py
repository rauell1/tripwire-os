"""Regression tests for vault identity, drive picking, update redirects and host checks."""

from __future__ import annotations

import ntpath
import unittest
import urllib.request
from pathlib import PurePosixPath
from unittest import mock

from tripwire.config import StorageSettings
from tripwire.core import updater
from tripwire.hardening import profile
from tripwire.storage import volume


class _FakeWindowsPath(PurePosixPath):
    def expanduser(self):
        return self

    def exists(self):
        return True

    def is_dir(self):
        return True

    def is_symlink(self):
        return False


def _inspect_windows(settings: StorageSettings, *, label, serial="1A2B3C4D", drive_type=2):
    with mock.patch.object(volume.os, "name", "nt"), \
         mock.patch.object(volume, "Path", _FakeWindowsPath), \
         mock.patch.object(volume, "_windows_volume_info", return_value=(label, serial, drive_type)), \
         mock.patch.object(volume.os.path, "abspath", side_effect=lambda value: value), \
         mock.patch.object(volume, "ntpath", ntpath), \
         mock.patch.dict(volume.os.environ, {"SystemDrive": "C:"}), \
         mock.patch.object(volume.shutil, "disk_usage", return_value=mock.Mock(free=10 ** 10)):
        return volume.inspect_volume(settings)


class VaultIdentityTests(unittest.TestCase):
    def test_unlabeled_windows_drive_verifies_by_serial(self):
        status = _inspect_windows(StorageSettings(mount_path="E:\\", expected_uuid="1A2B3C4D"), label=None)
        self.assertTrue(status.available, status.reason)

    def test_placeholder_label_saved_by_older_versions_still_verifies(self):
        settings = StorageSettings(mount_path="E:\\", expected_label="(no label)", expected_uuid="1A2B3C4D")
        status = _inspect_windows(settings, label=None)
        self.assertTrue(status.available, status.reason)

    def test_wrong_serial_is_still_rejected(self):
        settings = StorageSettings(mount_path="E:\\", expected_label="(no label)", expected_uuid="FFFFFFFF")
        self.assertFalse(_inspect_windows(settings, label=None).available)

    def test_system_drive_rejected(self):
        status = _inspect_windows(StorageSettings(mount_path="C:\\", expected_uuid="1A2B3C4D"), label="OS")
        self.assertFalse(status.available)
        self.assertIn("system drive", status.reason)

    def test_windows_candidates_skip_system_drive_list_removable_first_and_keep_empty_labels(self):
        drives = {"C:\\": ("OS", "11111111", 3), "D:\\": ("DATA", "22222222", 3), "E:\\": (None, "33333333", 2)}
        fake_kernel32 = mock.Mock()
        fake_kernel32.GetLogicalDrives.return_value = (1 << 2) | (1 << 3) | (1 << 4)
        fake_ctypes = mock.Mock()
        fake_ctypes.windll.kernel32 = fake_kernel32
        with mock.patch.object(volume.os, "name", "nt"), \
             mock.patch.dict("sys.modules", {"ctypes": fake_ctypes}), \
             mock.patch.dict(volume.os.environ, {"SystemDrive": "C:"}), \
             mock.patch.object(volume, "_windows_volume_info", side_effect=lambda root: drives[root]):
            found = volume.candidate_mounts()
        self.assertEqual([item["mount_path"] for item in found], ["E:\\", "D:\\"])
        self.assertEqual(found[0]["label"], "")
        self.assertEqual(found[0]["kind"], "removable")


class UpdaterRedirectTests(unittest.TestCase):
    def test_redirect_to_untrusted_host_is_refused(self):
        handler = updater._ValidatingRedirectHandler()
        request = urllib.request.Request("https://github.com/rauell1/tripwire-os/releases/download/v1/x.exe")
        with self.assertRaises(updater.UpdateError):
            handler.redirect_request(request, None, 302, "Found", {}, "https://evil.example.com/x.exe")
        with self.assertRaises(updater.UpdateError):
            handler.redirect_request(request, None, 302, "Found", {}, "http://objects.githubusercontent.com/x.exe")
        allowed = handler.redirect_request(request, None, 302, "Found", {}, "https://objects.githubusercontent.com/x.exe")
        self.assertEqual(allowed.full_url, "https://objects.githubusercontent.com/x.exe")


class LinuxProfileTests(unittest.TestCase):
    def test_btrfs_subvolume_suffix_is_stripped_before_lsblk(self):
        calls = []

        def fake_run(command, timeout=15):
            calls.append(command)
            if command[0] == "/bin/findmnt":
                return mock.Mock(returncode=0, stdout="/dev/mapper/luks-root[/root]\n", stderr="")
            if command[0] == "/bin/lsblk":
                return mock.Mock(returncode=0, stdout="/dev/mapper/luks-root btrfs crypt /\n/dev/nvme0n1p3 crypto_LUKS part\n", stderr="")
            return mock.Mock(returncode=1, stdout="", stderr="")

        with mock.patch.object(profile, "_run", side_effect=fake_run), \
             mock.patch.object(profile.shutil, "which", side_effect=lambda name: None if name == "mokutil" else f"/bin/{name}"):
            result = profile._linux_profile()
        lsblk = next(command for command in calls if command[0] == "/bin/lsblk")
        self.assertEqual(lsblk[-1], "/dev/mapper/luks-root")
        self.assertIn("LUKS backing device visible", result.luks_observation)


if __name__ == "__main__":
    unittest.main()

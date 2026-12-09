"""Safety, rollback and hardening tests.

These guard the promises made to users: every change can be undone, nothing
touches BIOS, firmware, partitions or files, evidence is kept unless the user
asks, and the Fleet Server and evidence log resist tampering.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from tripwire.config import ServerSettings, StorageSettings
from tripwire.core import changes
from tripwire.core.changes import (
    RestoreOptions,
    build_restore_plan,
    parse_journal,
    read_restore_results,
    remove_user_footprint,
    restore_script_arguments,
    self_delete_command,
)
from tripwire.core.sync import FleetSyncClient
from tripwire.hardening import bitlocker
from tripwire.hardening.checklist import BAD, FIX_GUIDE, FIX_LOCKOUT, FIX_PIN, OK, UNKNOWN, WARN, build_checklist
from tripwire.hardening.profile import HostProtectionProfile, apply_windows_checks
from tripwire.models import TripWireEvent
from tripwire.server.app import AttemptThrottle, create_fleet_server
from tripwire.server.dashboard import DASHBOARD_HTML, DASHBOARD_JS
from tripwire.storage.vault import VaultStorage

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "src" / "tripwire" / "scripts"
POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")


def _entry(entry_id: str, kind: str, status: str = "active", **data) -> dict:
    return {"id": entry_id, "kind": kind, "description": f"{kind} {entry_id}", "created": "2026-12-01T10:00:00Z",
            "status": status, "note": "", "data": data}


class JournalParsingTests(unittest.TestCase):
    def test_lone_entry_object_and_list_both_parse(self):
        lone = parse_journal(json.dumps({"entries": _entry("a", "lockout_policy")}), Path("j.json"))
        self.assertEqual([item.id for item in lone.entries], ["a"])
        many = parse_journal(json.dumps({"entries": [_entry("a", "bitlocker_os"), _entry("b", "bitlocker_pin")]}),
                             Path("j.json"))
        self.assertEqual(len(many.entries), 2)

    def test_byte_order_mark_and_bad_json(self):
        good = parse_journal("\ufeff" + json.dumps({"entries": []}), Path("j.json"))
        self.assertIsNone(good.error)
        bad = parse_journal("{not json", Path("j.json"))
        self.assertIsNotNone(bad.error)
        self.assertEqual(bad.entries, [])

    def test_only_changes_still_in_place_are_undoable(self):
        journal = parse_journal(json.dumps({"entries": [
            _entry("1", "lockout_policy", "active"),
            _entry("2", "audit_policy", "not_applied"),
            _entry("3", "bitlocker_os", "kept"),
            _entry("4", "registry_value", "undone"),
            _entry("5", "registry_value", "skipped"),
            _entry("6", "group_member", "undo_failed"),
            _entry("7", "bitlocker_pin", "pending"),
        ]}), Path("j.json"))
        self.assertEqual([item.id for item in journal.undoable()], ["1", "3", "6", "7"])

    def test_missing_journal_means_no_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            journal = changes.load_journal(Path(tmp) / "missing.json")
            self.assertFalse(journal.exists)
            self.assertEqual(journal.entries, [])
            self.assertIn("has not changed", "\n".join(changes.describe_for_cli(journal)))


class RestorePlanTests(unittest.TestCase):
    def setUp(self):
        journal = parse_journal(json.dumps({"entries": [
            _entry("os", "bitlocker_os"),
            _entry("pol", "registry_value"),
            _entry("pin", "bitlocker_pin"),
            _entry("vault", "bitlocker_vault"),
        ]}), Path("j.json"))
        self.entries = journal.entries

    def test_newest_first_and_encryption_kept_by_default(self):
        plan = build_restore_plan(self.entries, RestoreOptions())
        self.assertEqual([step.entry.id for step in plan], ["vault", "pin", "pol", "os"])
        actions = {step.entry.id: step.action for step in plan}
        self.assertEqual(actions, {"vault": "keep", "pin": "undo", "pol": "undo", "os": "keep"})

    def test_encryption_only_undone_when_asked(self):
        plan = build_restore_plan(self.entries, RestoreOptions(turn_off_bitlocker=True, decrypt_vault=True))
        self.assertTrue(all(step.action == "undo" for step in plan))

    def test_script_arguments(self):
        args = restore_script_arguments(RestoreOptions(), Path("/tmp/r.json"))
        self.assertIn("-Confirmed", args)
        self.assertIn("-RemoveTask", args)
        self.assertNotIn("-TurnOffBitLocker", args)
        self.assertEqual(args[args.index("-ResultPath") + 1], str(Path("/tmp/r.json")))
        args = restore_script_arguments(RestoreOptions(turn_off_bitlocker=True, decrypt_vault=True, remove_task=False),
                                        ids=["a", "b"])
        self.assertEqual(args[args.index("-Ids") + 1], "a,b")
        self.assertIn("-DecryptVault", args)
        self.assertNotIn("-RemoveTask", args)

    def test_read_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.json"
            path.write_text(json.dumps({"results": {"description": "Lockout", "outcome": "undone", "message": "ok"}}),
                            encoding="utf-8")
            results = read_restore_results(path)
            self.assertEqual(results[0].outcome, "undone")
            self.assertEqual(read_restore_results(Path(tmp) / "none.json"), [])


class UserFootprintTests(unittest.TestCase):
    def _make(self, base: Path) -> tuple[Path, Path]:
        config = base / "config" / "tripwire" / "config.json"
        config.parent.mkdir(parents=True)
        config.write_text("{}", encoding="utf-8")
        state = base / "state" / "tripwire"
        (state / "TripWire_Vault" / "captures").mkdir(parents=True)
        (state / "TripWire_Vault" / "captures" / "photo.jpg").write_bytes(b"jpg")
        return config, state

    def test_evidence_and_settings_kept_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            config, state = self._make(Path(tmp))
            results = remove_user_footprint(delete_data=False, config_path=config, state_dir=state, system="Other")
            self.assertTrue(config.exists())
            self.assertTrue((state / "TripWire_Vault" / "captures" / "photo.jpg").exists())
            self.assertEqual(results[-1].outcome, "kept")

    def test_delete_data_only_removes_tripwire_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            config, state = self._make(Path(tmp))
            remove_user_footprint(delete_data=True, config_path=config, state_dir=state, system="Other")
            self.assertFalse(config.exists())
            self.assertFalse(state.exists())
            self.assertTrue(Path(tmp, "state").exists())

    def test_refuses_to_delete_a_folder_not_named_tripwire(self):
        with tempfile.TemporaryDirectory() as tmp:
            other = Path(tmp) / "Documents"
            other.mkdir()
            (other / "precious.txt").write_text("keep", encoding="utf-8")
            results = remove_user_footprint(delete_data=True, config_path=Path(tmp) / "none.json", state_dir=other,
                                            system="Other")
            self.assertTrue((other / "precious.txt").exists())
            self.assertEqual(results[-1].outcome, "skipped")
            self.assertFalse(changes._is_safe_to_delete(Path.home(), {"tripwire"}))

    def test_linux_removes_autostart(self):
        with tempfile.TemporaryDirectory() as tmp:
            config, state = self._make(Path(tmp))
            with mock.patch("tripwire.core.autostart.uninstall_autostart", return_value=(True, "Removed")) as remove:
                results = remove_user_footprint(delete_data=False, config_path=config, state_dir=state, system="Linux")
            remove.assert_called_once()
            self.assertEqual(results[0].outcome, "undone")

    def test_self_delete_only_for_the_tripwire_exe(self):
        self.assertIsNone(self_delete_command(Path(r"C:\Windows\System32\notepad.exe"), 1))
        self.assertIsNone(self_delete_command(Path("/usr/bin/python3"), 1))
        command = self_delete_command(Path(r"C:\Users\a\Downloads\TripWire-OS-1.7.0.exe"), 42)
        self.assertIsNotNone(command)
        self.assertIn("Get-Process -Id 42", command[-1])


class ChecklistTests(unittest.TestCase):
    def _windows(self, **kwargs) -> HostProtectionProfile:
        base = dict(os_name="Windows", os_release="10", architecture="AMD64", administrator=True,
                    bitlocker_supported=True, bitlocker_state="FullyEncrypted", bitlocker_protection="On",
                    bitlocker_protectors=["Tpm", "RecoveryPassword"], lockout_threshold=10, idle_lock_seconds=300,
                    screen_saver_lock_seconds=0, accounts_without_password=[], secure_boot=True,
                    kernel_dma_protection=True)
        base.update(kwargs)
        return HostProtectionProfile(**base)

    def test_pin_missing_offers_pin_fix(self):
        checklist = build_checklist(self._windows())
        pin = next(check for check in checklist.checks if check.key == "pin")
        self.assertEqual(pin.status, WARN)
        self.assertEqual(pin.fix, FIX_PIN)
        self.assertLess(checklist.score, 100)

    def test_fully_protected_scores_100(self):
        checklist = build_checklist(self._windows(bitlocker_protectors=["TpmPin", "RecoveryPassword"]))
        self.assertEqual(checklist.score, 100)
        self.assertEqual(checklist.grade(), "Well protected")

    def test_tablet_never_offered_a_pin(self):
        checklist = build_checklist(self._windows(chassis_types=[32]))
        pin = next(check for check in checklist.checks if check.key == "pin")
        self.assertIsNone(pin.fix)

    def test_unprotected_laptop(self):
        checklist = build_checklist(self._windows(
            bitlocker_state="FullyDecrypted", bitlocker_protection="Off", lockout_threshold=0,
            idle_lock_seconds=0, accounts_without_password=["Guest2"], secure_boot=False, kernel_dma_protection=False,
        ))
        status = {check.key: check.status for check in checklist.checks}
        self.assertEqual(status["encryption"], BAD)
        self.assertEqual(status["lockout"], BAD)
        self.assertEqual(status["passwords"], BAD)
        self.assertEqual(status["pin"], UNKNOWN)
        lockout = next(check for check in checklist.checks if check.key == "lockout")
        self.assertEqual(lockout.fix, FIX_LOCKOUT)
        self.assertLess(checklist.score, 30)

    def test_firmware_items_are_guidance_only(self):
        checklist = build_checklist(self._windows(secure_boot=False, kernel_dma_protection=False))
        for check in checklist.checks:
            if check.key in {"secureboot", "dma"}:
                self.assertEqual(check.fix, FIX_GUIDE)

    def test_unknown_values_do_not_count(self):
        profile = HostProtectionProfile(os_name="Windows", os_release="10", architecture="x", administrator=False)
        checklist = build_checklist(profile)
        self.assertIsNone(checklist.score)
        self.assertEqual(checklist.unknown_count, len(checklist.checks))

    def test_mac_and_linux(self):
        mac = HostProtectionProfile(os_name="Darwin", os_release="15", architecture="arm64", administrator=False,
                                    filevault_state="FileVault is On.")
        self.assertEqual(build_checklist(mac).checks[0].status, OK)

    def test_powershell_report_parsing(self):
        profile = HostProtectionProfile(os_name="Windows", os_release="10", architecture="x", administrator=True)
        apply_windows_checks(profile, {"Protectors": "TpmPin", "Chassis": 10, "Lockout": "5", "IdleSeconds": 600,
                                       "SaverSeconds": 0, "NoPassword": None})
        self.assertEqual(profile.bitlocker_protectors, ["TpmPin"])
        self.assertTrue(profile.has_startup_pin)
        self.assertEqual(profile.chassis_types, [10])
        self.assertEqual(profile.lockout_threshold, 5)
        self.assertEqual(profile.effective_idle_lock_seconds, 600)
        self.assertIsNone(profile.accounts_without_password)


class LauncherTests(unittest.TestCase):
    def test_every_known_helper_is_packaged(self):
        for name in bitlocker.KNOWN_SCRIPTS:
            self.assertTrue((SCRIPTS / name).is_file(), name)

    def test_unknown_helper_refused(self):
        with self.assertRaises(bitlocker.HardeningError):
            bitlocker.script_path("format-disk.ps1")

    def test_wait_command_quotes_paths_with_spaces(self):
        command = bitlocker.build_wait_command(Path(r"C:\Program Files\TripWire\restore-windows.ps1"),
                                               ["-ResultPath", r"C:\Users\O'Brien\r.json"])
        self.assertIn("-Verb RunAs -Wait -PassThru", command)
        self.assertIn("'\"C:\\Program Files\\TripWire\\restore-windows.ps1\"'", command)
        self.assertIn("O''Brien", command)

    def test_vault_encryption_rejects_key_on_the_vault(self):
        with mock.patch.object(bitlocker, "launch_elevated_script") as launch:
            bitlocker.launch_vault_encryption("e:\\", r"D:\Keys\vault.txt")
            launch.assert_called_once()
            launch.reset_mock()
            with self.assertRaises(bitlocker.HardeningError):
                bitlocker.launch_vault_encryption("E:", r"E:\key.txt")
            with self.assertRaises(bitlocker.HardeningError):
                bitlocker.launch_vault_encryption("E:", "key.txt")
            launch.assert_not_called()


FORBIDDEN = [
    r"\bbcdedit\b", r"Clear-Tpm", r"Initialize-Tpm", r"Format-Volume", r"\bdiskpart\b", r"Remove-Partition",
    r"Clear-Disk", r"cipher(\.exe)?\s+/w", r"SkipHardwareTest", r"Set-Partition", r"Initialize-Disk",
    r"Remove-BitLockerKeyProtector[^\n]*RecoveryPassword",
]


class NothingDestructiveTests(unittest.TestCase):
    """TripWire must never be able to wipe a disk, touch the boot loader or the TPM."""

    def test_no_script_contains_a_destructive_command(self):
        files = sorted(SCRIPTS.glob("*.ps1")) + sorted(SCRIPTS.glob("*.cmd"))
        files += sorted((ROOT / "src" / "tripwire").rglob("*.py"))
        self.assertTrue(files)
        for path in files:
            text = path.read_text(encoding="utf-8")
            code = "\n".join(line for line in text.splitlines()
                             if not line.lstrip().startswith(("#", "//")) and "FORBIDDEN" not in line)
            for pattern in FORBIDDEN:
                if path.name == "checklist.py" and pattern == r"Clear-Tpm":
                    continue
                self.assertIsNone(re.search(pattern, code, re.IGNORECASE), f"{pattern} found in {path.name}")

    def test_recovery_password_is_never_removed_by_restore(self):
        text = (SCRIPTS / "restore-windows.ps1").read_text(encoding="utf-8")
        for line in text.splitlines():
            if "Remove-BitLockerKeyProtector" in line:
                self.assertNotIn("RecoveryPassword", line)

    def test_every_change_is_journaled_before_it_is_made(self):
        for name, marker in (("set-bitlocker-pin.ps1", "Add-BitLockerKeyProtector -MountPoint $mount -TpmAndPinProtector"),
                             ("encrypt-vault-drive.ps1", "Enable-BitLocker -MountPoint"),
                             ("enable-bitlocker.ps1", "Enable-BitLocker -MountPoint"),
                             ("apply-hardening.ps1", "Set-TripWireLockoutPolicy -Threshold $new")):
            text = (SCRIPTS / name).read_text(encoding="utf-8")
            self.assertIn("Add-TripWireJournalEntry", text, name)
            self.assertLess(text.index("Add-TripWireJournalEntry"), text.index(marker), name)

    def test_restore_tool_survives_app_removal(self):
        text = (SCRIPTS / "TripWire-Journal.ps1").read_text(encoding="utf-8")
        for name in ("TripWire-Journal.ps1", "restore-windows.ps1", "TripWire-Restore.cmd"):
            self.assertIn(name, text)
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("scripts/*.cmd", pyproject)


@unittest.skipUnless(POWERSHELL, "PowerShell is not installed")
class PowerShellParseTests(unittest.TestCase):
    def test_all_scripts_parse(self):
        for path in sorted(SCRIPTS.glob("*.ps1")):
            command = (
                "$errors = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                f"'{path}', [ref]$null, [ref]$errors); if ($errors) {{ $errors | ForEach-Object {{ $_.Message }}; exit 1 }}"
            )
            result = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command],
                                    capture_output=True, text=True, timeout=120, check=False)
            self.assertEqual(result.returncode, 0, f"{path.name}: {result.stdout}{result.stderr}")


@unittest.skipUnless(os.name == "nt" and POWERSHELL, "Windows restore run needs Windows PowerShell")
class WindowsRestoreRunTests(unittest.TestCase):
    """Runs the real restore script against a test journal and a harmless registry key."""

    KEY = r"HKCU:\Software\TripWireTest"

    def _ps(self, script: str) -> subprocess.CompletedProcess:
        return subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                              capture_output=True, text=True, timeout=120, check=False)

    def tearDown(self):
        self._ps(f"Remove-Item -LiteralPath '{self.KEY}' -Recurse -Force -ErrorAction SilentlyContinue")

    def test_record_change_then_restore_puts_it_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            journal = Path(tmp) / "journal.json"
            results = Path(tmp) / "results.json"
            helpers = SCRIPTS / "TripWire-Journal.ps1"
            setup = self._ps(
                "$ErrorActionPreference = 'Stop'; "
                f"New-Item -Path '{self.KEY}' -Force | Out-Null; "
                f"New-ItemProperty -LiteralPath '{self.KEY}' -Name Existing -PropertyType DWord -Value 7 -Force | Out-Null; "
                f". '{helpers}'; "
                f"Set-TripWireRegistryValue -Path '{self.KEY}' -Name Existing -Value 9 -Description 'test existing' -JournalPath '{journal}' | Out-Null; "
                f"Set-TripWireRegistryValue -Path '{self.KEY}' -Name Brandnew -Value 1 -Description 'test new' -JournalPath '{journal}' | Out-Null; "
                f"Set-TripWireRegistryValue -Path '{self.KEY}' -Name Changedlater -Value 1 -Description 'test changed' -JournalPath '{journal}' | Out-Null; "
                f"New-ItemProperty -LiteralPath '{self.KEY}' -Name Changedlater -PropertyType DWord -Value 5 -Force | Out-Null"
            )
            self.assertEqual(setup.returncode, 0, setup.stdout + setup.stderr)
            self.assertEqual(len(json.loads(journal.read_text(encoding="utf-8-sig"))["entries"]), 3, setup.stdout + setup.stderr)
            data = json.loads(journal.read_text(encoding="utf-8-sig"))
            data["entries"].append(_entry("forged", "registry_value", path=r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                                          name="Evil", existed=False, original_value=None, new_value=1))
            journal.write_text(json.dumps(data), encoding="utf-8")

            run = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                                  str(SCRIPTS / "restore-windows.ps1"), "-JournalPath", str(journal), "-Confirmed",
                                  "-NonInteractive", "-ResultPath", str(results)],
                                 capture_output=True, text=True, timeout=180, check=False)
            self.assertEqual(run.returncode, 4, run.stdout + run.stderr)  # the forged entry is refused
            self.assertTrue(results.exists(), run.stdout + run.stderr)
            outcomes = {item["description"]: item["outcome"] for item in json.loads(results.read_text(encoding="utf-8-sig"))["results"]}
            self.assertEqual(outcomes["test existing"], "undone")
            self.assertEqual(outcomes["test new"], "undone")
            self.assertEqual(outcomes["test changed"], "skipped")
            self.assertEqual(outcomes["registry_value forged"], "failed")
            check = self._ps(
                f"$p = Get-ItemProperty -LiteralPath '{self.KEY}'; "
                "Write-Output ('{0}|{1}|{2}' -f $p.Existing, [bool]$p.PSObject.Properties['Brandnew'], $p.Changedlater)"
            )
            self.assertEqual(check.stdout.strip(), "7|False|5")
            statuses = {item["description"]: item["status"]
                        for item in json.loads(journal.read_text(encoding="utf-8-sig"))["entries"]}
            self.assertEqual(statuses["test existing"], "undone")


class FleetServerSecurityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.server = create_fleet_server("127.0.0.1", 0, Path(self._tmp.name) / "data", setup_code="code-123")
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.db.close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def _req(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read()

    def _setup(self):
        return self._req("POST", "/api/auth/setup", {"username": "admin", "password": "SuperSecretPassword123",
                                                     "setup_code": "code-123"})

    def test_setup_needs_the_one_time_code(self):
        code, _, _ = self._req("POST", "/api/auth/setup", {"username": "x", "password": "SuperSecretPassword123",
                                                          "setup_code": "wrong"})
        self.assertEqual(code, 403)
        code, _, _ = self._setup()
        self.assertEqual(code, 201)
        self.assertIsNone(self.server.setup_code)

    def test_login_is_throttled(self):
        self._setup()
        codes = [self._req("POST", "/api/auth/login", {"username": "admin", "password": "wrong-password"})[0]
                 for _ in range(6)]
        self.assertEqual(codes[:5], [401] * 5)
        self.assertEqual(codes[5], 429)
        code, _, _ = self._req("POST", "/api/auth/login", {"username": "admin", "password": "SuperSecretPassword123"})
        self.assertEqual(code, 429)  # still waiting, even with the right password

    def test_cross_site_requests_refused(self):
        code, _, _ = self._req("POST", "/api/auth/login", {"username": "a", "password": "b"},
                               headers={"Origin": "https://evil.example"})
        self.assertEqual(code, 403)
        code, _, _ = self._req("POST", "/api/auth/login", {"username": "a", "password": "b"},
                               headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(code, 403)
        code, _, _ = self._req("DELETE", "/api/devices/x", headers={"Origin": "https://evil.example"})
        self.assertEqual(code, 403)

    def test_dashboard_has_csp_and_no_inline_script(self):
        code, headers, body = self._req("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        html = body.decode()
        self.assertNotRegex(html, r"\son[a-z]+=")
        self.assertNotIn("<script>", html)
        code, headers, body = self._req("GET", "/app.js")
        self.assertEqual(code, 200)
        self.assertIn("javascript", headers["Content-Type"])
        self.assertNotIn("onclick", DASHBOARD_JS)
        self.assertNotRegex(DASHBOARD_HTML, r"\son[a-z]+=")

    def test_old_lock_commands_expire(self):
        db = self.server.db
        enrolled = db.enroll_device("Laptop")
        command = db.queue_command(enrolled["device_id"], "LOCK_WORKSTATION", issued_by="admin", reason="test")
        db._conn.execute("UPDATE commands SET created_at = '2000-01-01T00:00:00Z' WHERE command_id = ?",
                         (command["command_id"],))
        db._conn.commit()
        self.assertEqual(db.pending_commands(enrolled["device_id"]), [])

    def test_network_bind_without_tls_refused(self):
        from tripwire.server.app import run_fleet_server

        with self.assertRaises(ValueError):
            run_fleet_server(host="0.0.0.0", port=0, data_dir=Path(self._tmp.name) / "x")


class ThrottleTests(unittest.TestCase):
    def test_window_expires(self):
        now = [0.0]
        throttle = AttemptThrottle(per_key=2, per_client=10, window_seconds=60, clock=lambda: now[0])
        throttle.failure("1.1.1.1", "admin")
        throttle.failure("1.1.1.1", "admin")
        self.assertGreater(throttle.retry_after("1.1.1.1", "admin"), 0)
        self.assertEqual(throttle.retry_after("2.2.2.2", "admin"), 0)  # another address is not blocked
        now[0] = 61
        self.assertEqual(throttle.retry_after("1.1.1.1", "admin"), 0)


class SyncClientSecurityTests(unittest.TestCase):
    def _client(self, url: str, **kwargs) -> FleetSyncClient:
        settings = ServerSettings(enabled=True, url=url, device_id="dev 1/x", device_token="tok", **kwargs)
        return FleetSyncClient(settings, tempfile.mkdtemp())

    def test_plain_http_only_to_this_computer(self):
        self._client("http://127.0.0.1:8787").check_transport()
        self._client("http://localhost:8787").check_transport()
        self._client("https://fleet.example.com").check_transport()
        with self.assertRaises(ValueError):
            self._client("http://192.168.1.20:8787").check_transport()
        with self.assertRaises(ValueError):
            self._client("ftp://fleet.example.com").check_transport()

    def test_command_runs_once_and_id_is_quoted(self):
        locks = []
        client = FleetSyncClient(ServerSettings(enabled=True, url="https://x", device_token="t", allow_remote_lock=True),
                                 tempfile.mkdtemp(), lock_fn=lambda: (locks.append(1) or True, "locked"))
        paths = []
        with mock.patch.object(client, "_post_json", side_effect=lambda path, payload, **k: paths.append(path) or {}):
            for _ in range(2):
                client._handle_command({"command_id": "a/../b", "command_type": "LOCK_WORKSTATION"})
        self.assertEqual(len(locks), 1)
        self.assertTrue(all(path == "/api/agent/commands/a%2F..%2Fb/ack" for path in paths))


class HashChainTests(unittest.TestCase):
    def _store(self, tmp: str) -> tuple[VaultStorage, Path]:
        settings = StorageSettings(mode="local", minimum_free_mb=0, local_path=str(Path(tmp) / "vault"))
        store = VaultStorage(settings, state_dir=Path(tmp) / "state")
        for name in ("alice", "bob", "carol"):
            saved, message = store.record_event(TripWireEvent("LOGIN_FAILED", username=name))
            self.assertTrue(saved, message)
        return store, Path(tmp) / "vault" / "logs" / "events.jsonl"

    def test_intact_chain_verifies_with_hmac(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, jsonl = self._store(tmp)
            ok, count, _ = store.verify_hash_chain()
            self.assertTrue(ok)
            self.assertEqual(count, 3)
            self.assertIn('"chain_alg":"hmac-sha256"', jsonl.read_text(encoding="utf-8"))

    def test_removed_newest_record_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, jsonl = self._store(tmp)
            lines = jsonl.read_text(encoding="utf-8").splitlines(keepends=True)
            jsonl.write_text("".join(lines[:-1]), encoding="utf-8")
            ok, _, reason = store.verify_hash_chain()
            self.assertFalse(ok)
            self.assertIn("missing from the end", reason)

    def test_unchained_record_inserted_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, jsonl = self._store(tmp)
            lines = jsonl.read_text(encoding="utf-8").splitlines(keepends=True)
            fake = json.dumps({"event_id": "fake", "event_type": "LOGIN_SUCCESS"}) + "\n"
            jsonl.write_text(lines[0] + fake + "".join(lines[1:]), encoding="utf-8")
            ok, _, reason = store.verify_hash_chain()
            self.assertFalse(ok)
            self.assertIn("unprotected record", reason)

    def test_recomputed_plain_sha256_chain_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, jsonl = self._store(tmp)
            prev = "GENESIS"
            rebuilt = []
            for line in jsonl.read_text(encoding="utf-8").splitlines():
                record = json.loads(line)
                record["username"] = "mallory"
                record.pop("chain_alg", None)
                record["prev_hash"] = prev
                record["record_hash"] = VaultStorage._compute_record_hash(record, prev)
                prev = record["record_hash"]
                rebuilt.append(json.dumps(record))
            jsonl.write_text("\n".join(rebuilt) + "\n", encoding="utf-8")
            ok, _, _ = store.verify_hash_chain()
            self.assertFalse(ok)  # the anchor on this computer does not match

    def test_legacy_sha256_records_still_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "vault" / "logs"
            vault.mkdir(parents=True)
            record = {"event_id": "old", "event_type": "LOGIN_FAILED", "prev_hash": "GENESIS"}
            record["record_hash"] = VaultStorage._compute_record_hash(record, "GENESIS")
            (vault / "events.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
            settings = StorageSettings(mode="local", minimum_free_mb=0, local_path=str(Path(tmp) / "vault"))
            store = VaultStorage(settings, state_dir=Path(tmp) / "state")
            store.record_event(TripWireEvent("LOGIN_FAILED", username="new"))
            ok, count, reason = store.verify_hash_chain()
            self.assertTrue(ok, reason)
            self.assertEqual(count, 2)


if __name__ == "__main__":
    unittest.main()

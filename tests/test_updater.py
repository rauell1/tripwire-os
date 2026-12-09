"""Unit tests for the GitHub Releases updater and repository hygiene."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path, PureWindowsPath

from tripwire.core.updater import (
    ReleaseAsset,
    UpdateError,
    check_for_updates,
    compute_file_sha256,
    is_newer_version,
    parse_sha256sums,
    parse_version,
    select_asset_for_platform,
    verify_file_sha256,
)


class UpdaterTests(unittest.TestCase):
    def test_version_parsing_and_comparison(self) -> None:
        self.assertEqual(parse_version("v1.0.0"), (1, 0, 0))
        self.assertEqual(parse_version("1.2.3-rc1"), (1, 2, 3))
        self.assertTrue(is_newer_version("v1.0.1", "1.0.0"))
        self.assertTrue(is_newer_version("1.1.0", "1.0.9"))
        self.assertFalse(is_newer_version("1.0.0", "1.0.0"))
        self.assertFalse(is_newer_version("0.9.9", "1.0.0"))
        with self.assertRaises(ValueError):
            parse_version("not-a-version")

    def test_parse_sha256sums_and_verify_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "TripWireOS-v1.0.0-windows-x64.exe"
            sample.write_bytes(b"tripwire-test-binary-payload")
            digest = hashlib.sha256(b"tripwire-test-binary-payload").hexdigest()
            manifest = f"# checksums\n{digest}  TripWireOS-v1.0.0-windows-x64.exe\n{'a' * 64} *tripwire_os-1.0.0-py3-none-any.whl\n"
            parsed = parse_sha256sums(manifest)
            self.assertEqual(parsed["TripWireOS-v1.0.0-windows-x64.exe"], digest)
            self.assertEqual(parsed["tripwire_os-1.0.0-py3-none-any.whl"], "a" * 64)
            self.assertEqual(compute_file_sha256(sample), digest)
            self.assertTrue(verify_file_sha256(sample, digest))
            self.assertFalse(verify_file_sha256(sample, "0" * 64))
            self.assertFalse(verify_file_sha256(sample, "short"))

    def test_check_for_updates_matches_checksums_and_selects_assets(self) -> None:
        exe_sha = "1" * 64
        whl_sha = "2" * 64
        release_payload = {
            "tag_name": "v1.1.0",
            "name": "TripWire OS v1.1.0",
            "published_at": "2026-12-08T12:00:00Z",
            "html_url": "https://github.com/rauell1/tripwire-os/releases/tag/v1.1.0",
            "body": "Security and UI improvements.",
            "assets": [
                {
                    "name": "TripWireOS-v1.1.0-windows-x64.exe",
                    "browser_download_url": "https://github.com/rauell1/tripwire-os/releases/download/v1.1.0/TripWireOS-v1.1.0-windows-x64.exe",
                    "size": 123456,
                },
                {
                    "name": "tripwire_os-1.1.0-py3-none-any.whl",
                    "browser_download_url": "https://github.com/rauell1/tripwire-os/releases/download/v1.1.0/tripwire_os-1.1.0-py3-none-any.whl",
                    "size": 45678,
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/rauell1/tripwire-os/releases/download/v1.1.0/SHA256SUMS.txt",
                    "size": 200,
                },
            ],
        }
        checksum_body = (
            f"{exe_sha}  TripWireOS-v1.1.0-windows-x64.exe\n"
            f"{whl_sha}  tripwire_os-1.1.0-py3-none-any.whl\n"
        ).encode("utf-8")

        def fake_fetch(url: str, _timeout: float) -> bytes:
            if url.endswith("SHA256SUMS.txt"):
                return checksum_body
            return json.dumps(release_payload).encode("utf-8")

        result = check_for_updates("1.0.0", fetcher=fake_fetch)
        self.assertTrue(result.update_available)
        self.assertEqual(result.latest_version, "1.1.0")
        win_asset = select_asset_for_platform(result, frozen=True, system="Windows")
        self.assertIsNotNone(win_asset)
        assert win_asset is not None
        self.assertEqual(win_asset.name, "TripWireOS-v1.1.0-windows-x64.exe")
        self.assertEqual(win_asset.sha256, exe_sha)

        py_asset = select_asset_for_platform(result, frozen=False, system="Windows")
        self.assertIsNotNone(py_asset)
        assert py_asset is not None
        self.assertEqual(py_asset.name, "tripwire_os-1.1.0-py3-none-any.whl")
        self.assertEqual(py_asset.sha256, whl_sha)

    def test_download_refuses_missing_checksum(self) -> None:
        from tripwire.core.updater import download_and_verify_asset

        asset = ReleaseAsset(
            name="TripWireOS-v1.1.0-windows-x64.exe",
            download_url="https://github.com/rauell1/tripwire-os/releases/download/v1.1.0/TripWireOS-v1.1.0-windows-x64.exe",
            size=100,
            sha256=None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(UpdateError):
                download_and_verify_asset(asset, Path(tmp))

    def test_no_em_dashes_in_repository(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        offenders: list[str] = []
        for path in repo_root.rglob("*"):
            if ".git" in path.parts or "__pycache__" in path.parts or not path.is_file():
                continue
            if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".ico", ".exe", ".zip", ".whl", ".gz"}:
                continue
            try:
                content = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if "\u2014" in content or "\u2013" in content:
                offenders.append(str(path.relative_to(repo_root)))
        self.assertEqual(offenders, [], f"Found em/en dashes in: {offenders}")

    def test_hidden_subprocess_kwargs_hides_windows_console(self) -> None:
        import os
        import subprocess
        from tripwire.core.process import clean_pyinstaller_env, hidden_subprocess_kwargs

        kwargs = hidden_subprocess_kwargs()
        if os.name == "nt":
            self.assertEqual(kwargs.get("creationflags"), subprocess.CREATE_NO_WINDOW)
            self.assertIn("startupinfo", kwargs)
        else:
            self.assertEqual(kwargs, {})

        cleaned = clean_pyinstaller_env({
            "PATH": "C:\\Windows",
            "_MEIPASS2": "C:\\Temp\\_MEI123",
            "_PYI_ARCHIVE_FILE": "C:\\TripWire.exe",
            "TCL_LIBRARY": "C:\\Temp\\_MEI123\\tcl",
        })
        self.assertEqual(cleaned, {"PATH": "C:\\Windows"})


if __name__ == "__main__":
    unittest.main()


class WindowsSwapScriptTests(unittest.TestCase):
    """The exe swap script: renaming versioned files and keeping the agent working."""

    def test_versioned_name_follows_the_new_release(self) -> None:
        from tripwire.core.updater import updated_executable_path

        folder = PureWindowsPath("C:/Users/alex/Downloads")
        current = folder / "TripWireOS-v1.0.0-windows-x64.exe"
        self.assertEqual(
            updated_executable_path(current, "TripWireOS-v1.5.0-windows-x64.exe"),
            folder / "TripWireOS-v1.5.0-windows-x64.exe",
        )

    def test_custom_or_same_names_are_kept(self) -> None:
        from tripwire.core.updater import updated_executable_path

        folder = PureWindowsPath("C:/Tools")
        for name in ("TripWire.exe", "tripwire-os.exe", "TripWireOS-v1.0.0-windows-x64 (1).exe"):
            current = folder / name
            self.assertEqual(updated_executable_path(current, "TripWireOS-v1.5.0-windows-x64.exe"), current)
        same = folder / "TripWireOS-v1.5.0-windows-x64.exe"
        self.assertEqual(updated_executable_path(same, "TripWireOS-v1.5.0-windows-x64.exe"), same)
        current = folder / "TripWireOS-v1.0.0-windows-x64.exe"
        self.assertEqual(updated_executable_path(current, "TripWireOS-v1.5.0.exe.part"), current)

    def _script(self, **overrides) -> str:
        from tripwire.core.updater import build_windows_swap_script

        options = dict(
            pid=4242,
            source=PureWindowsPath("C:/Temp/it's/TripWireOS-v1.5.0-windows-x64.exe"),
            target=PureWindowsPath("C:/Apps/TripWireOS-v1.0.0-windows-x64.exe"),
            renamed=PureWindowsPath("C:/Apps/TripWireOS-v1.5.0-windows-x64.exe"),
            relaunch_args=["ui"],
            restart_agent_task=True,
        )
        options.update(overrides)
        return build_windows_swap_script(**options)

    def test_script_moves_task_and_shortcut_to_the_new_name(self) -> None:
        script = self._script()
        self.assertIn("$pidToWait = 4242", script)
        self.assertIn("$source = 'C:\\Temp\\it''s\\TripWireOS-v1.5.0-windows-x64.exe'", script)
        self.assertIn("$renamed = 'C:\\Apps\\TripWireOS-v1.5.0-windows-x64.exe'", script)
        self.assertIn("$backup = 'C:\\Apps\\TripWireOS-v1.0.0-windows-x64.exe.old'", script)
        self.assertIn("Set-ScheduledTask -TaskName $taskName -Action $action -ErrorAction Stop", script)
        self.assertIn("'TripWire OS.lnk'", script)
        self.assertIn("Copy-Item -LiteralPath $source -Destination $final -Force", script)
        self.assertIn("Start-Process -FilePath $final -ArgumentList @('ui')", script)
        self.assertIn("Start-ScheduledTask -TaskName $taskName", script)
        # If the task cannot be repointed, the old name is kept.
        catch_block = script.split("Set-ScheduledTask -TaskName $taskName -Action $action -ErrorAction Stop", 1)[1]
        self.assertIn("$final = $target", catch_block.split("}", 2)[1])

    def test_script_without_agent_restart_or_args(self) -> None:
        script = self._script(relaunch_args=None, restart_agent_task=False)
        self.assertIn("Start-Process -FilePath $final\n", script)
        self.assertNotIn("Start-ScheduledTask", script)

    def test_frozen_argv_defaults_to_gui_even_with_config_flag(self) -> None:
        from tripwire.cli import _normalize_frozen_argv

        self.assertEqual(_normalize_frozen_argv([]), ["gui"])
        self.assertEqual(
            _normalize_frozen_argv(["--config", "C:\\Users\\alex\\config.json"]),
            ["--config", "C:\\Users\\alex\\config.json", "gui"],
        )
        self.assertEqual(
            _normalize_frozen_argv(["--config=C:\\Users\\alex\\config.json"]),
            ["--config=C:\\Users\\alex\\config.json", "gui"],
        )
        self.assertEqual(_normalize_frozen_argv(["agent", "--once"]), ["agent", "--once"])
        self.assertEqual(_normalize_frozen_argv(["--version"]), ["--version"])
        self.assertEqual(_normalize_frozen_argv(["--help"]), ["--help"])

    @unittest.skipUnless(__import__("shutil").which("powershell") or __import__("shutil").which("pwsh"),
                         "PowerShell is not installed")
    def test_script_parses_in_powershell(self) -> None:
        import shutil
        import subprocess

        shell = shutil.which("powershell") or shutil.which("pwsh")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "apply-update.ps1"
            path.write_text(self._script(), encoding="utf-8")
            check = (
                "$errors = $null; "
                f"[void][System.Management.Automation.Language.Parser]::ParseFile('{path}', [ref]$null, [ref]$errors); "
                "if ($errors) { $errors | ForEach-Object { $_.ToString() }; exit 1 }"
            )
            result = subprocess.run([shell, "-NoLogo", "-NoProfile", "-Command", check],
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class StartMenuShortcutTests(unittest.TestCase):
    def test_shortcut_path_uses_appdata(self) -> None:
        from tripwire.core.shortcut import start_menu_shortcut_path

        path = start_menu_shortcut_path({"APPDATA": "/home/alex/AppData/Roaming"})
        self.assertEqual(path.name, "TripWire OS.lnk")
        self.assertEqual(path.parent.name, "Programs")
        self.assertIsNone(start_menu_shortcut_path({}))

    def test_shortcut_script_points_at_the_exe(self) -> None:
        from tripwire.core.shortcut import build_shortcut_script

        script = build_shortcut_script(PureWindowsPath("C:/Users/al'ex/Start Menu/TripWire OS.lnk"),
                                       PureWindowsPath("C:/Apps/TripWireOS-v1.5.0-windows-x64.exe"))
        self.assertIn("$shortcut = 'C:\\Users\\al''ex\\Start Menu\\TripWire OS.lnk'", script)
        self.assertIn("$target = 'C:\\Apps\\TripWireOS-v1.5.0-windows-x64.exe'", script)
        self.assertIn('$link.IconLocation = "$target,0"', script)
        self.assertIn("$link.Save()", script)

    def test_create_is_refused_off_windows(self) -> None:
        import os

        from tripwire.core.shortcut import create_start_menu_shortcut

        if os.name == "nt":
            self.skipTest("Windows creates real shortcuts")
        ok, message = create_start_menu_shortcut(Path("/tmp/tripwire"))
        self.assertFalse(ok)
        self.assertIn("only available on Windows", message)

    @unittest.skipUnless(__import__("shutil").which("powershell") or __import__("shutil").which("pwsh"),
                         "PowerShell is not installed")
    def test_shortcut_script_parses_in_powershell(self) -> None:
        import shutil
        import subprocess

        from tripwire.core.shortcut import build_shortcut_script

        shell = shutil.which("powershell") or shutil.which("pwsh")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "shortcut.ps1"
            path.write_text(build_shortcut_script(PureWindowsPath("C:/x/TripWire OS.lnk"),
                                                  PureWindowsPath("C:/x/t.exe")), encoding="utf-8")
            check = (
                "$errors = $null; "
                f"[void][System.Management.Automation.Language.Parser]::ParseFile('{path}', [ref]$null, [ref]$errors); "
                "if ($errors) { $errors | ForEach-Object { $_.ToString() }; exit 1 }"
            )
            result = subprocess.run([shell, "-NoLogo", "-NoProfile", "-Command", check],
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

"""Unit tests for the GitHub Releases updater and repository hygiene."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tripwire.core.updater import (
    ReleaseAsset,
    UpdateCheckResult,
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

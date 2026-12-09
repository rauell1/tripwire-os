"""Tests for the helper scripts used by the release build."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class VersionInfoScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load("make_version_info")

    def test_version_tuple(self) -> None:
        self.assertEqual(self.mod.version_tuple("v1.5.0"), (1, 5, 0, 0))
        self.assertEqual(self.mod.version_tuple("2.0.3"), (2, 0, 3, 0))
        self.assertEqual(self.mod.version_tuple("v1.2.3.4"), (1, 2, 3, 4))
        for bad in ("latest", "v1.5", "v1.5.0-beta"):
            with self.assertRaises(ValueError):
                self.mod.version_tuple(bad)

    def test_rendered_file_is_valid_and_complete(self) -> None:
        text = self.mod.render("v1.5.0", "TripWireOS-v1.5.0-windows-x64.exe")
        compile(text, "version_info.txt", "eval")  # PyInstaller evaluates it as one expression
        for expected in ("filevers=(1, 5, 0, 0)", "'ProductName', 'TripWire OS'",
                         "'FileDescription', 'TripWire OS'", "'ProductVersion', '1.5.0'",
                         "'OriginalFilename', 'TripWireOS-v1.5.0-windows-x64.exe'"):
            self.assertIn(expected, text)

    def test_icon_has_every_size_as_bitmap(self) -> None:
        import struct

        raw = (ROOT / "src" / "tripwire" / "assets" / "tripwire.ico").read_bytes()
        count = struct.unpack("<H", raw[4:6])[0]
        sizes = []
        for index in range(count):
            width, _h, _c, _r, _p, _b, _size, offset = struct.unpack("<BBBBHHII", raw[6 + 16 * index:22 + 16 * index])
            sizes.append(width or 256)
            self.assertNotEqual(raw[offset:offset + 4], b"\x89PNG", f"{width or 256}px frame is PNG")
        self.assertEqual(sorted(sizes), [16, 20, 24, 32, 40, 48, 64, 128, 256])


if __name__ == "__main__":
    unittest.main()

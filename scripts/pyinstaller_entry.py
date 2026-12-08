"""Top-level entry point used when bundling TripWire OS with PyInstaller."""

from __future__ import annotations

from tripwire.cli import main

if __name__ == "__main__":
    raise SystemExit(main())

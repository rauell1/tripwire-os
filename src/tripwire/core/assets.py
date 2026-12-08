"""Find files shipped in the ``tripwire/assets`` folder (icons)."""

from __future__ import annotations

import sys
from importlib import resources
from pathlib import Path


def asset_path(name: str) -> Path | None:
    """Path to a bundled asset, in the PyInstaller exe or the installed package."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        bundled = Path(getattr(sys, "_MEIPASS")) / "tripwire" / "assets" / name
        if bundled.is_file():
            return bundled
    try:
        candidate = Path(str(resources.files("tripwire").joinpath("assets", name)))
    except Exception:
        return None
    return candidate if candidate.is_file() else None

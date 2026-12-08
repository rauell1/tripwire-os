"""Text for the About dialog's "Copy diagnostics" button.

The report helps with bug reports. It holds versions, settings that are on or
off and folder locations, never event contents or secrets, and it replaces
the home folder with ``~`` so a pasted report does not reveal the user name.
"""

from __future__ import annotations

from pathlib import Path


def mask_home(text: str, home: Path | str | None = None) -> str:
    """Replace the home folder (either slash style) with ``~``."""
    home_text = str(home if home is not None else Path.home())
    if len(home_text) < 3:
        return text
    for variant in {home_text, home_text.replace("\\", "/"), home_text.replace("/", "\\")}:
        text = text.replace(variant, "~")
    return text


def build_diagnostics(sections: list[tuple[str, list[tuple[str, object]]]], home: Path | str | None = None) -> str:
    """Plain-text report: one heading per section, then ``Name: value`` lines."""
    lines: list[str] = []
    for title, rows in sections:
        if lines:
            lines.append("")
        lines.append(f"[{title}]")
        for name, value in rows:
            if isinstance(value, bool):
                value = "on" if value else "off"
            elif value is None or value == "":
                value = "not set"
            lines.append(f"{name}: {value}")
    return mask_home("\n".join(lines), home) + "\n"

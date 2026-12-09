"""Colour palettes, system dark mode detection and saved appearance settings.

Every colour the desktop app draws comes from a :class:`Palette`, so the light
and dark themes stay consistent and a restyle only touches this file.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path

THEME_CHOICES: tuple[str, ...] = ("light", "dark", "system")
UI_SETTINGS_NAME = "ui-settings.json"

# Accent colour presets. Each sets the accent roles for the light and dark
# palettes; every combination is checked for WCAG AA contrast in the tests.
ACCENTS: dict[str, dict] = {
    "blue": {
        "label": "Blue",
        "light": {"accent": "#0369a1", "accent_hover": "#075985", "link": "#0369a1",
                  "sidebar_accent": "#38bdf8", "select_bg": "#bae6fd", "select_text": "#0f172a"},
        "dark": {"accent": "#0369a1", "accent_hover": "#075985", "link": "#38bdf8",
                 "sidebar_accent": "#38bdf8", "select_bg": "#075985", "select_text": "#ffffff"},
    },
    "teal": {
        "label": "Teal",
        "light": {"accent": "#0f766e", "accent_hover": "#115e59", "link": "#0f766e",
                  "sidebar_accent": "#2dd4bf", "select_bg": "#99f6e4", "select_text": "#0f172a"},
        "dark": {"accent": "#0f766e", "accent_hover": "#115e59", "link": "#2dd4bf",
                 "sidebar_accent": "#2dd4bf", "select_bg": "#115e59", "select_text": "#ffffff"},
    },
    "indigo": {
        "label": "Indigo",
        "light": {"accent": "#4338ca", "accent_hover": "#3730a3", "link": "#4338ca",
                  "sidebar_accent": "#818cf8", "select_bg": "#c7d2fe", "select_text": "#0f172a"},
        "dark": {"accent": "#4338ca", "accent_hover": "#3730a3", "link": "#a5b4fc",
                 "sidebar_accent": "#818cf8", "select_bg": "#3730a3", "select_text": "#ffffff"},
    },
    "violet": {
        "label": "Violet",
        "light": {"accent": "#6d28d9", "accent_hover": "#5b21b6", "link": "#6d28d9",
                  "sidebar_accent": "#a78bfa", "select_bg": "#ddd6fe", "select_text": "#0f172a"},
        "dark": {"accent": "#6d28d9", "accent_hover": "#5b21b6", "link": "#c4b5fd",
                 "sidebar_accent": "#a78bfa", "select_bg": "#5b21b6", "select_text": "#ffffff"},
    },
}
ACCENT_CHOICES: tuple[str, ...] = tuple(ACCENTS)

# Text size zooms fonts and the layout together, like a page zoom.
TEXT_SIZES: dict[str, tuple[str, float]] = {
    "normal": ("Normal", 1.0),
    "large": ("Large", 1.12),
    "larger": ("Larger", 1.25),
}
TEXT_SIZE_CHOICES: tuple[str, ...] = tuple(TEXT_SIZES)

# Compact shrinks spacing more than text, for small laptop screens.
DENSITIES: dict[str, tuple[str, float, float]] = {
    "comfortable": ("Comfortable", 1.0, 1.0),
    "compact": ("Compact", 0.92, 0.8),
}
DENSITY_CHOICES: tuple[str, ...] = tuple(DENSITIES)

DEFAULT_UI_SETTINGS: dict = {
    "theme": "light",
    "accent": "blue",
    "text_size": "normal",
    "density": "comfortable",
    "close_to_tray": False,
    "setup_done": False,
}


def layout_factors(text_size: str, density: str) -> tuple[float, float]:
    """(font zoom, spacing zoom) for a text size and density choice."""
    text_zoom = TEXT_SIZES.get(text_size, TEXT_SIZES["normal"])[1]
    _label, font_k, space_k = DENSITIES.get(density, DENSITIES["comfortable"])
    return text_zoom * font_k, text_zoom * space_k


@dataclass(frozen=True)
class Palette:
    """Named colour roles used by every widget in the desktop app."""

    name: str
    # Page and surfaces
    bg: str
    surface: str
    surface_alt: str
    border: str
    border_strong: str
    input_bg: str
    # Text
    text: str
    text_muted: str
    text_subtle: str
    # Accent (primary actions, links, focus)
    accent: str
    accent_hover: str
    accent_text: str
    link: str
    # Buttons
    button_bg: str
    button_hover: str
    disabled_bg: str
    disabled_text: str
    # Sidebar (dark in both themes)
    sidebar_bg: str
    sidebar_hover: str
    sidebar_text: str
    sidebar_text_active: str
    sidebar_accent: str
    sidebar_footer: str
    # Status tones: foreground and tinted background
    ok: str
    ok_bg: str
    warn: str
    warn_bg: str
    bad: str
    bad_bg: str
    info: str
    info_bg: str
    # Selection
    select_bg: str
    select_text: str

    def tone(self, tone: str) -> str:
        """Foreground colour for a status tone (ok, warn, bad, info or neutral)."""
        return {"ok": self.ok, "warn": self.warn, "bad": self.bad, "info": self.info}.get(tone, self.text)

    def tone_bg(self, tone: str) -> str:
        """Tinted background colour for a status tone."""
        return {"ok": self.ok_bg, "warn": self.warn_bg, "bad": self.bad_bg, "info": self.info_bg}.get(tone, self.surface_alt)


LIGHT = Palette(
    name="light",
    bg="#f1f5f9",
    surface="#ffffff",
    surface_alt="#f8fafc",
    border="#e2e8f0",
    border_strong="#cbd5e1",
    input_bg="#ffffff",
    text="#0f172a",
    text_muted="#475569",
    text_subtle="#5b6b80",
    accent="#0369a1",
    accent_hover="#075985",
    accent_text="#ffffff",
    link="#0369a1",
    button_bg="#f1f5f9",
    button_hover="#e2e8f0",
    disabled_bg="#e2e8f0",
    disabled_text="#526075",
    sidebar_bg="#0f172a",
    sidebar_hover="#1e293b",
    sidebar_text="#cbd5e1",
    sidebar_text_active="#ffffff",
    sidebar_accent="#38bdf8",
    sidebar_footer="#1e293b",
    ok="#15803d",
    ok_bg="#dcfce7",
    warn="#b45309",
    warn_bg="#fef3c7",
    bad="#b91c1c",
    bad_bg="#fee2e2",
    info="#0369a1",
    info_bg="#e0f2fe",
    select_bg="#bae6fd",
    select_text="#0f172a",
)

DARK = Palette(
    name="dark",
    bg="#0b1120",
    surface="#111827",
    surface_alt="#1f2937",
    border="#1f2937",
    border_strong="#374151",
    input_bg="#0f172a",
    text="#e5e7eb",
    text_muted="#9ca3af",
    text_subtle="#94a3b8",
    accent="#0369a1",
    accent_hover="#075985",
    accent_text="#ffffff",
    link="#38bdf8",
    button_bg="#1f2937",
    button_hover="#374151",
    disabled_bg="#1f2937",
    disabled_text="#94a3b8",
    sidebar_bg="#020617",
    sidebar_hover="#111827",
    sidebar_text="#cbd5e1",
    sidebar_text_active="#ffffff",
    sidebar_accent="#38bdf8",
    sidebar_footer="#0b1120",
    ok="#4ade80",
    ok_bg="#14532d",
    warn="#fbbf24",
    warn_bg="#451a03",
    bad="#f87171",
    bad_bg="#450a0a",
    info="#38bdf8",
    info_bg="#082f49",
    select_bg="#075985",
    select_text="#ffffff",
)


def _channel(value: int) -> float:
    c = value / 255.0
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def relative_luminance(color: str) -> float:
    """WCAG relative luminance of a #rrggbb colour."""
    color = color.lstrip("#")
    r, g, b = (int(color[i:i + 2], 16) for i in (0, 2, 4))
    return 0.2126 * _channel(r) + 0.7152 * _channel(g) + 0.0722 * _channel(b)


def contrast_ratio(foreground: str, background: str) -> float:
    """WCAG contrast ratio between two #rrggbb colours (1.0 to 21.0)."""
    a, b = relative_luminance(foreground), relative_luminance(background)
    lighter, darker = max(a, b), min(a, b)
    return (lighter + 0.05) / (darker + 0.05)


def _run_quiet(command: list[str]) -> str:
    kwargs: dict = {"capture_output": True, "text": True, "timeout": 2, "check": False}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        return subprocess.run(command, **kwargs).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def system_prefers_dark() -> bool:
    """Best-effort check of the operating system's light or dark app setting."""
    if sys.platform == "win32":
        try:
            import winreg

            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            )
            try:
                value, _kind = winreg.QueryValueEx(key, "AppsUseLightTheme")
            finally:
                winreg.CloseKey(key)
            return int(value) == 0
        except OSError:
            return False
    if sys.platform == "darwin":
        return _run_quiet(["defaults", "read", "-g", "AppleInterfaceStyle"]).casefold() == "dark"
    gtk_theme = os.environ.get("GTK_THEME", "")
    if gtk_theme:
        return "dark" in gtk_theme.casefold()
    scheme = _run_quiet(["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"])
    return "dark" in scheme.casefold()


def with_accent(palette: Palette, accent: str) -> Palette:
    """The palette with an accent preset applied (unknown names keep it as is)."""
    preset = ACCENTS.get(accent)
    if not preset:
        return palette
    return replace(palette, **preset["dark" if palette.name == "dark" else "light"])


def resolve_palette(choice: str, prefers_dark: bool | None = None, accent: str = "blue") -> Palette:
    """Pick the palette for a saved choice of system, light or dark and an accent."""
    if choice == "dark":
        base = DARK
    elif choice == "light":
        base = LIGHT
    else:
        dark = system_prefers_dark() if prefers_dark is None else prefers_dark
        base = DARK if dark else LIGHT
    return with_accent(base, accent)


_SETTING_CHOICES: dict[str, tuple] = {
    "theme": THEME_CHOICES,
    "accent": ACCENT_CHOICES,
    "text_size": TEXT_SIZE_CHOICES,
    "density": DENSITY_CHOICES,
}


def load_ui_settings(state_dir: Path) -> dict:
    """Read saved desktop app preferences; missing, broken or unknown values give defaults."""
    settings = dict(DEFAULT_UI_SETTINGS)
    try:
        data = json.loads((Path(state_dir) / UI_SETTINGS_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return settings
    if not isinstance(data, dict):
        return settings
    for key, choices in _SETTING_CHOICES.items():
        if data.get(key) in choices:
            settings[key] = data[key]
    for key in ("close_to_tray", "setup_done"):
        if isinstance(data.get(key), bool):
            settings[key] = data[key]
    return settings


def save_ui_settings(state_dir: Path, settings: dict) -> None:
    """Write desktop app preferences atomically."""
    path = Path(state_dir) / UI_SETTINGS_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    os.replace(temp, path)

"""Tests for the desktop app's colour palettes and saved appearance setting."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import fields
from pathlib import Path

from tripwire.ui.theme import (
    ACCENT_CHOICES,
    DEFAULT_UI_SETTINGS,
    THEME_CHOICES,
    layout_factors,
    with_accent,
    DARK,
    LIGHT,
    UI_SETTINGS_NAME,
    contrast_ratio,
    load_ui_settings,
    resolve_palette,
    save_ui_settings,
)

# (foreground role, background role) pairs that carry readable text.
TEXT_PAIRS = [
    ("text", "bg"),
    ("text", "surface"),
    ("text", "surface_alt"),
    ("text", "input_bg"),
    ("text", "button_bg"),
    ("text_muted", "surface"),
    ("text_subtle", "surface"),
    ("text_subtle", "bg"),
    ("link", "surface"),
    ("accent_text", "accent"),
    ("accent_text", "accent_hover"),
    ("disabled_text", "disabled_bg"),
    ("sidebar_text", "sidebar_bg"),
    ("sidebar_text_active", "sidebar_hover"),
    ("sidebar_accent", "sidebar_footer"),
    ("ok", "surface"),
    ("warn", "surface"),
    ("bad", "surface"),
    ("info", "surface"),
    ("ok", "ok_bg"),
    ("warn", "warn_bg"),
    ("bad", "bad_bg"),
    ("info", "info_bg"),
    ("text", "ok_bg"),
    ("text", "warn_bg"),
    ("text", "bad_bg"),
    ("select_text", "select_bg"),
]


class PaletteTests(unittest.TestCase):
    def test_every_text_colour_meets_wcag_aa(self) -> None:
        for palette in [with_accent(base, accent) for base in (LIGHT, DARK) for accent in ACCENT_CHOICES]:
            for fg, bg in TEXT_PAIRS:
                ratio = contrast_ratio(getattr(palette, fg), getattr(palette, bg))
                with self.subTest(palette=palette.name, accent=palette.accent, pair=f"{fg} on {bg}"):
                    self.assertGreaterEqual(ratio, 4.5)

    def test_palettes_define_every_role_as_a_hex_colour(self) -> None:
        for palette in (LIGHT, DARK):
            for item in fields(palette):
                if item.name == "name":
                    continue
                value = getattr(palette, item.name)
                with self.subTest(palette=palette.name, role=item.name):
                    self.assertRegex(value, r"^#[0-9a-f]{6}$")

    def test_tones_map_to_roles(self) -> None:
        self.assertEqual(LIGHT.tone("ok"), LIGHT.ok)
        self.assertEqual(LIGHT.tone_bg("bad"), LIGHT.bad_bg)
        self.assertEqual(DARK.tone("neutral"), DARK.text)

    def test_contrast_ratio_extremes(self) -> None:
        self.assertAlmostEqual(contrast_ratio("#000000", "#ffffff"), 21.0, places=1)
        self.assertAlmostEqual(contrast_ratio("#777777", "#777777"), 1.0)

    def test_resolve_palette(self) -> None:
        self.assertEqual(resolve_palette("light"), LIGHT)
        self.assertEqual(resolve_palette("dark"), DARK)
        self.assertEqual(resolve_palette("system", prefers_dark=True), DARK)
        self.assertEqual(resolve_palette("system", prefers_dark=False), LIGHT)


class UiSettingsTests(unittest.TestCase):
    def test_round_trip_and_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            self.assertEqual(load_ui_settings(state), DEFAULT_UI_SETTINGS)
            save_ui_settings(state, {"theme": "dark"})
            self.assertEqual(load_ui_settings(state)["theme"], "dark")
            save_ui_settings(state, {"theme": "system"})
            self.assertEqual(load_ui_settings(state)["theme"], "system")
            full = {"theme": "dark", "accent": "teal", "text_size": "larger", "density": "compact",
                    "close_to_tray": True, "setup_done": True}
            save_ui_settings(state, full)
            self.assertEqual(load_ui_settings(state), full)

    def test_unknown_values_fall_back_one_by_one(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            save_ui_settings(state, {"theme": "dark", "accent": "neon", "text_size": 3, "close_to_tray": "yes"})
            loaded = load_ui_settings(state)
            self.assertEqual(loaded["theme"], "dark")
            self.assertEqual(loaded["accent"], "blue")
            self.assertEqual(loaded["text_size"], "normal")
            self.assertFalse(loaded["close_to_tray"])
            (state / UI_SETTINGS_NAME).write_text("[1, 2]", encoding="utf-8")
            self.assertEqual(load_ui_settings(state), DEFAULT_UI_SETTINGS)

    def test_light_comes_first(self) -> None:
        self.assertEqual(THEME_CHOICES[0], "light")

    def test_broken_or_unknown_values_fall_back_to_light(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / UI_SETTINGS_NAME).write_text("{not json", encoding="utf-8")
            self.assertEqual(load_ui_settings(state)["theme"], "light")
            (state / UI_SETTINGS_NAME).write_text('{"theme": "purple"}', encoding="utf-8")
            self.assertEqual(load_ui_settings(state)["theme"], "light")



class AccentAndLayoutTests(unittest.TestCase):
    def test_accents_change_only_accent_roles(self) -> None:
        teal = with_accent(LIGHT, "teal")
        self.assertNotEqual(teal.accent, LIGHT.accent)
        self.assertEqual(teal.bg, LIGHT.bg)
        self.assertEqual(teal.bad, LIGHT.bad)
        self.assertIs(with_accent(LIGHT, "unknown"), LIGHT)
        self.assertEqual(resolve_palette("dark", accent="violet").link, with_accent(DARK, "violet").link)

    def test_layout_factors(self) -> None:
        self.assertEqual(layout_factors("normal", "comfortable"), (1.0, 1.0))
        font, space = layout_factors("normal", "compact")
        self.assertLess(space, font)
        self.assertLess(font, 1.0)
        self.assertGreater(layout_factors("larger", "comfortable")[0], layout_factors("large", "comfortable")[0])
        self.assertEqual(layout_factors("bogus", "bogus"), (1.0, 1.0))


if __name__ == "__main__":
    unittest.main()

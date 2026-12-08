"""Window-level tests for the desktop app. They need a display, so they are
skipped on headless machines (they run on the Windows and macOS CI jobs)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    import tkinter as tk
    from tkinter import ttk

    _root_probe = tk.Tk()
    _root_probe.destroy()
    _HAS_DISPLAY = True
except Exception:  # no tkinter, or no display
    _HAS_DISPLAY = False

from tripwire.config import AppConfig, load_config, save_config
from tripwire.hardening.profile import HostProtectionProfile
from tripwire.models import TripWireEvent


def _fake_profile() -> HostProtectionProfile:
    return HostProtectionProfile(os_name="Linux", os_release="6.0", architecture="x86_64", administrator=False)


@unittest.skipUnless(_HAS_DISPLAY, "needs tkinter and a display")
class DesktopAppWindowTests(unittest.TestCase):
    def setUp(self) -> None:
        from tripwire.ui import app as app_module

        self.app_module = app_module
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        env = {"HOME": str(base), "XDG_STATE_HOME": str(base / "state"), "XDG_CONFIG_HOME": str(base / "config"),
               "LOCALAPPDATA": str(base / "local"), "APPDATA": str(base / "roaming")}
        patches = [
            mock.patch.dict(os.environ, env),
            mock.patch.object(app_module.TripWireApp, "_silent_update_check", lambda self: None),
            mock.patch.object(app_module, "inspect_host", _fake_profile),
            mock.patch.object(app_module, "candidate_mounts", lambda: []),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.config_path = base / "config" / "config.json"
        save_config(AppConfig(), self.config_path)
        self.root = tk.Tk()
        self.app = app_module.TripWireApp(self.root, self.config_path)
        self.addCleanup(self._close)
        self.pump(lambda: self.app._records_loaded)

    def _close(self) -> None:
        try:
            for pending in self.root.tk.splitlist(self.root.tk.call("after", "info")):
                self.root.after_cancel(pending)
            self.root.destroy()
        except tk.TclError:
            pass
        self.temp.cleanup()

    def pump(self, condition=lambda: False, timeout: float = 5.0) -> None:
        """Run the real event loop until ``condition`` holds or time runs out.

        Worker threads hand results back with ``root.after``, which Tk only
        accepts while the main thread is inside ``mainloop``.
        """
        deadline = time.monotonic() + timeout

        def check() -> None:
            if condition() or time.monotonic() >= deadline:
                self.root.quit()
            else:
                self.root.after(20, check)

        self.root.after(20, check)
        self.root.mainloop()
        self.root.update_idletasks()

    def _mapped_buttons(self, widget: tk.Misc) -> list[ttk.Button]:
        found = []
        for child in widget.winfo_children():
            if isinstance(child, ttk.Button) and child.winfo_viewable():
                found.append(child)
            found.extend(self._mapped_buttons(child))
        return found

    def test_no_button_is_clipped_at_the_minimum_window_size(self) -> None:
        width, height = self.root.minsize()
        self.root.geometry(f"{width}x{height}")
        for key, _title, _subtitle in self.app_module.NAV_PAGES:
            self.app._show_page(key)
            self.pump(timeout=0.3)
            stack_right = self.app.page_stack.winfo_rootx() + self.app.page_stack.winfo_width()
            for button in self._mapped_buttons(self.app._pages[key]):
                with self.subTest(page=key, button=button.cget("text")):
                    self.assertGreaterEqual(button.winfo_width() + 2, button.winfo_reqwidth())
                    self.assertLessEqual(button.winfo_rootx() + button.winfo_width(), stack_right + 1)

    def test_theme_switch_rebuilds_and_is_saved(self) -> None:
        from tripwire.ui.theme import DARK, LIGHT, UI_SETTINGS_NAME

        # With no saved choice the app opens in light mode.
        self.assertFalse((self.app.state_dir / UI_SETTINGS_NAME).exists())
        self.assertIs(self.app.p, LIGHT)
        self.assertEqual(self.app.theme_link_var.get(), "Theme: Light")
        self.app._show_page("evidence")
        self.app._set_theme("dark")
        self.pump(timeout=0.3)
        self.assertIs(self.app.p, DARK)
        self.assertEqual(self.app._current_page, "evidence")
        self.assertEqual(self.root.cget("bg"), DARK.bg)
        saved = json.loads((self.app.state_dir / UI_SETTINGS_NAME).read_text(encoding="utf-8"))
        self.assertEqual(saved["theme"], "dark")
        self.app._set_theme("light")
        self.pump(timeout=0.3)
        self.assertIs(self.app.p, LIGHT)

    def test_rules_form_validates_and_tracks_unsaved_changes(self) -> None:
        app = self.app
        self.assertEqual(str(app.save_rules_button.cget("state")), "disabled")
        app.poll_interval_var.set("0")
        self.assertEqual(str(app.save_rules_button.cget("state")), "disabled")
        self.assertEqual(app._rule_entries["poll_interval"].cget("style"), "Invalid.TEntry")
        self.assertIn("Fix", app.rules_status_var.get())
        app.poll_interval_var.set("5")
        app.capture_cooldown_var.set("30")
        self.assertEqual(app._rule_entries["poll_interval"].cget("style"), "TEntry")
        self.assertEqual(app.rules_status_var.get(), "Unsaved changes")
        self.assertEqual(str(app.save_rules_button.cget("state")), "normal")
        app._save_rules_settings()
        self.assertEqual(load_config(self.config_path).agent.capture_cooldown_seconds, 30)
        self.assertTrue(app.rules_status_var.get().startswith("Saved"))
        self.assertEqual(str(app.save_rules_button.cget("state")), "disabled")

    def test_evidence_shows_an_empty_state_then_new_events(self) -> None:
        app = self.app
        self.assertEqual(app.events_empty.winfo_manager(), "place")
        self.assertEqual(app.recent_empty.winfo_manager(), "pack")
        event = TripWireEvent(event_type="TEST_ALERT", source="test", details={"synthetic": True})
        app.storage.record_event(event)
        app._request_refresh()
        self.pump(lambda: bool(app.events_tree.get_children()))
        self.assertEqual(list(app.events_tree.get_children()), [event.event_id])
        self.assertEqual(app.events_empty.winfo_manager(), "")
        self.assertEqual(app.recent_empty.winfo_manager(), "")
        self.assertEqual(app.event_count_var.get(), "1 event")

    def test_platform_specific_controls(self) -> None:
        on_windows = os.name == "nt"
        self.assertEqual(hasattr(self.app, "task_install_button"), on_windows)
        self.assertEqual(bool(self.app.bitlocker_button.winfo_manager()), on_windows)

    def test_windows_app_section_and_start_menu_button(self) -> None:
        self.assertFalse(hasattr(self.app, "shortcut_button"))  # tests never run as the frozen exe
        with mock.patch.object(self.app_module.TripWireApp, "_is_windows_exe", staticmethod(lambda: True)):
            self.app._rebuild_ui()
        self.pump(timeout=0.3)
        app = self.app
        self.assertEqual(app.shortcut_button.cget("text"), "Add to Start menu")
        self.assertEqual(app.shortcut_status_var.get(), "Not in the Start menu yet")
        shortcut = Path(os.environ["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "TripWire OS.lnk"
        shortcut.parent.mkdir(parents=True)
        shortcut.write_bytes(b"lnk")
        with mock.patch.object(self.app_module.messagebox, "showinfo") as shown:
            app._on_shortcut_done(True, "Added")
        shown.assert_called_once()
        self.assertEqual(app.shortcut_button.cget("text"), "Update Start menu shortcut")
        self.assertEqual(app.shortcut_status_var.get(), "In the Start menu")
        # The section's buttons fit at the minimum window size.
        width, height = self.root.minsize()
        self.root.geometry(f"{width}x{height}")
        app._show_page("updates")
        self.pump(timeout=0.3)
        stack_right = app.page_stack.winfo_rootx() + app.page_stack.winfo_width()
        for button in self._mapped_buttons(app._pages["updates"]):
            with self.subTest(button=button.cget("text")):
                self.assertGreaterEqual(button.winfo_width() + 2, button.winfo_reqwidth())
                self.assertLessEqual(button.winfo_rootx() + button.winfo_width(), stack_right + 1)

    def test_page_shortcuts_are_bound(self) -> None:
        modifier = "Command" if sys.platform == "darwin" else "Control"
        for index in range(1, len(self.app_module.NAV_PAGES) + 1):
            self.assertTrue(self.root.bind_all(f"<{modifier}-Key-{index}>"))
        self.assertTrue(self.root.bind_all("<F5>"))


if __name__ == "__main__":
    unittest.main()

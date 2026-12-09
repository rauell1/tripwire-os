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
        env = {"HOME": str(base), "USERPROFILE": str(base), "XDG_STATE_HOME": str(base / "state"), "XDG_CONFIG_HOME": str(base / "config"),
               "LOCALAPPDATA": str(base / "local"), "APPDATA": str(base / "roaming")}
        patches = [
            mock.patch.dict(os.environ, env),
            mock.patch.object(app_module.TripWireApp, "_silent_update_check", lambda self: None),
            mock.patch.object(app_module.TripWireApp, "SHOW_SETUP_ON_FIRST_RUN", False),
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
        self.assertEqual(self.app.p, LIGHT)
        self.assertEqual(self.app.theme_link_var.get(), "Theme: Light")
        self.app._show_page("evidence")
        self.app._set_theme("dark")
        self.pump(timeout=0.3)
        self.assertEqual(self.app.p, DARK)
        self.assertEqual(self.app._current_page, "evidence")
        self.assertEqual(self.root.cget("bg"), DARK.bg)
        saved = json.loads((self.app.state_dir / UI_SETTINGS_NAME).read_text(encoding="utf-8"))
        self.assertEqual(saved["theme"], "dark")
        self.app._set_theme("light")
        self.pump(timeout=0.3)
        self.assertEqual(self.app.p, LIGHT)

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
        self.assertTrue(self.root.bind_all(f"<{modifier}-Key-f>"))
        self.app._focus_search()
        self.pump(timeout=0.2)
        self.assertEqual(self.app._current_page, "evidence")

    def test_appearance_settings_are_saved_and_nothing_clips(self) -> None:
        from tripwire.ui.theme import ACCENTS, UI_SETTINGS_NAME

        app = self.app
        app._set_ui_setting("accent", "teal")
        app._set_ui_setting("text_size", "larger")
        app._set_ui_setting("density", "compact")
        self.pump(timeout=0.3)
        self.assertEqual(app.p.accent, ACCENTS["teal"]["light"]["accent"])
        saved = json.loads((app.state_dir / UI_SETTINGS_NAME).read_text(encoding="utf-8"))
        self.assertEqual((saved["accent"], saved["text_size"], saved["density"]), ("teal", "larger", "compact"))
        width, height = self.root.minsize()
        self.root.geometry(f"{width}x{height}")
        for key, _title, _subtitle in self.app_module.NAV_PAGES:
            app._show_page(key)
            self.pump(timeout=0.3)
            stack_right = app.page_stack.winfo_rootx() + app.page_stack.winfo_width()
            for button in self._mapped_buttons(app._pages[key]):
                with self.subTest(page=key, button=button.cget("text")):
                    self.assertGreaterEqual(button.winfo_width() + 2, button.winfo_reqwidth())
                    self.assertLessEqual(button.winfo_rootx() + button.winfo_width(), stack_right + 1)

    def test_about_dialog_and_diagnostics(self) -> None:
        app = self.app
        app._open_about()
        self.pump(timeout=0.2)
        self.assertTrue(app._about_window.winfo_exists())
        text = app._diagnostics_text()
        self.assertIn("[TripWire OS]", text)
        self.assertIn(self.app_module.__version__, text)
        self.assertNotIn(os.environ["HOME"], text)

    def test_setup_guide_walks_to_the_end_and_is_remembered(self) -> None:
        from tripwire.ui.theme import UI_SETTINGS_NAME

        app = self.app
        self.assertTrue(app._needs_setup_guide())
        app._open_setup_guide()
        guide = app._guide
        self.pump(timeout=0.2)
        seen = [guide.step]
        while guide.step != "done":
            guide.next()
            self.pump(timeout=0.05)
            seen.append(guide.step)
        self.assertEqual(seen, guide.steps)
        guide.back()
        self.assertNotEqual(guide.step, "done")
        guide.next()
        guide.start_agent_var.set(False)
        guide.next()  # Finish
        self.pump(timeout=0.2)
        self.assertIsNone(app._guide)
        saved = json.loads((app.state_dir / UI_SETTINGS_NAME).read_text(encoding="utf-8"))
        self.assertTrue(saved["setup_done"])
        self.assertFalse(app._needs_setup_guide())

    def _record(self, event_type: str, username: str, **extra) -> TripWireEvent:
        event = TripWireEvent(event_type=event_type, source="test", username=username, **extra)
        self.app.storage.record_event(event)
        return event

    def test_evidence_search_filters_chart_and_export(self) -> None:
        app = self.app
        failed = self._record("LOGIN_FAILED", "alice")
        self._record("SESSION_LOCKED", "bob")
        self._record("USB_STORAGE_CONNECTED", "bob")
        app._request_refresh()
        self.pump(lambda: len(app.events_tree.get_children()) == 3)
        # The chart counts today's events, one of them risky.
        self.assertEqual(app._chart_days[-1][1:], (1, 2))
        self.assertTrue(app.activity_chart.find_all())
        app.search_var.set("alice")
        app._render_events()
        self.assertEqual(list(app.events_tree.get_children()), [failed.event_id])
        app.search_var.set("")
        app.event_filter_var.set("Risky only")
        app._render_events()
        self.assertEqual(list(app.events_tree.get_children()), [failed.event_id])
        app._clear_filters()
        app.date_filter_var.set("2001-01-01")
        app._render_events()
        self.assertEqual(app.events_tree.get_children(), ())
        self.assertEqual(app.events_empty.winfo_manager(), "place")
        app.date_filter_var.set("not a day")
        app._render_events()
        self.assertEqual(len(app.events_tree.get_children()), 3)
        self.assertIn("YYYY-MM-DD", app.event_count_var.get())
        app._clear_filters()
        app._show_day_in_evidence(app._chart_days[-1][0])
        self.assertEqual(len(app.events_tree.get_children()), 3)
        app._clear_filters()

        out = Path(self.temp.name)
        for kind in ("csv", "pdf"):
            dialog = tk.Toplevel(self.root)
            status = tk.StringVar(master=self.root)
            button = ttk.Button(dialog)
            target = out / f"export.{kind}"
            with mock.patch.object(self.app_module.messagebox, "askyesno", return_value=False) as asked:
                app._run_export(target, kind, None, None, dialog, status, button)
                self.pump(lambda: asked.called, timeout=5)
            with self.subTest(kind=kind):
                self.assertTrue(asked.called, status.get())
                self.assertIn("Saved 3 events", asked.call_args[0][1])
                self.assertTrue(target.read_bytes().startswith(b"%PDF" if kind == "pdf" else b"\xef\xbb\xbfTime"))

        app._open_export_dialog()
        self.pump(timeout=0.1)
        self.assertTrue(app._export_dialog.winfo_exists())
        app._export_dialog.destroy()

    @unittest.skipUnless(__import__("importlib").util.find_spec("PIL"), "Pillow is not installed")
    def test_photo_viewer_moves_between_photos(self) -> None:
        from tripwire.ui.app import pillow_available

        if not pillow_available():
            self.skipTest("Pillow without Tk support")
        from PIL import Image

        app = self.app
        folder = app.state_dir / "local-evidence"
        folder.mkdir(parents=True, exist_ok=True)
        events = []
        for index in range(3):
            name = f"photo{index}.jpg"
            Image.new("RGB", (64, 48), (index * 80, 90, 120)).save(folder / name)
            events.append(self._record("LOGIN_FAILED", f"user{index}", file_path=f"fallback:/{name}"))
        app._request_refresh()
        self.pump(lambda: len(app.events_tree.get_children()) == 3)
        self.pump(lambda: len(app._thumb_cache) == 3)
        self.assertEqual(len(app._thumb_cache), 3)
        first = app.events_tree.get_children()[0]
        app.events_tree.selection_set(first)
        app._open_selected_capture()
        viewer = app._viewer
        self.pump(timeout=0.2)
        self.assertEqual(viewer.index, 0)
        self.assertEqual(viewer.position.cget("text"), "Photo 1 of 3")
        viewer.next()
        viewer.next()
        viewer.next()  # stays on the last photo
        self.assertEqual(viewer.index, 2)
        viewer.previous()
        self.assertEqual(viewer.position.cget("text"), "Photo 2 of 3")
        viewer.destroy()

    def test_protection_checklist_shows_score_and_fix_buttons(self) -> None:
        profile = HostProtectionProfile(
            os_name="Windows", os_release="10", architecture="AMD64", administrator=True, bitlocker_supported=True,
            bitlocker_state="FullyEncrypted", bitlocker_protection="On", bitlocker_protectors=["Tpm", "RecoveryPassword"],
            tpm_present=True, tpm_ready=True, lockout_threshold=0, idle_lock_seconds=0, screen_saver_lock_seconds=0,
            accounts_without_password=[], secure_boot=False, kernel_dma_protection=True,
        )
        # Let any check that is already running finish, then hold off new ones,
        # so the real result cannot replace this test's profile.
        deadline = time.monotonic() + 30
        while self.app._protection_busy and time.monotonic() < deadline:
            self.pump(timeout=0.1)
        with mock.patch.object(self.app, "_refresh_protection"):
            self.app._show_page("protection")
            self.pump(timeout=0.2)
        self.app._render_checklist(profile)
        self.pump(timeout=0.2)
        self.assertIn("/100", self.app.protection_score_var.get())
        labels = [button.cget("text") for button in self._mapped_buttons(self.app.checklist_frame)]
        self.assertIn("Firmware guide", labels)  # guidance is offered on every system
        if os.name == "nt":
            self.assertIn("Add startup PIN...", labels)
            self.assertIn("Turn on lockout", labels)
        else:
            self.assertNotIn("Add startup PIN...", labels)

    def test_paste_connect_command_fills_the_fleet_fields(self) -> None:
        command = ('tripwire server connect --url "http://192.168.1.20:8787" --device-id "dev-abc" '
                   '--token "tw_secret" --allow-remote-lock --allow-insecure-http')
        with mock.patch.object(self.app.root, "clipboard_get", return_value=command):
            self.app._paste_connect_command()
        self.assertTrue(self.app.server_enabled_var.get())
        self.assertEqual(self.app.server_url_var.get(), "http://192.168.1.20:8787")
        self.assertEqual(self.app.server_device_id_var.get(), "dev-abc")
        self.assertEqual(self.app.server_token_var.get(), "tw_secret")
        self.assertTrue(self.app.server_remote_lock_var.get())
        self.assertTrue(self.app.server_insecure_http_var.get())
        with mock.patch.object(self.app.root, "clipboard_get", return_value="not a command"), \
                mock.patch.object(self.app_module.messagebox, "showinfo") as shown:
            self.app._paste_connect_command()
        shown.assert_called_once()
        self.app.server_token_var.set("")
        self.app._test_server_connection()
        self.pump(lambda: self.app.server_test_var.get().startswith("Problem"), timeout=5)
        self.assertIn("Fill in", self.app.server_test_var.get())

    def test_changes_section_and_uninstall_keeps_evidence(self) -> None:
        from tripwire.ui import undo

        self.app._show_page("settings")
        self.pump(timeout=0.2)
        self.assertTrue(self.app.changes_var.get())
        self.app.state_dir.mkdir(parents=True, exist_ok=True)
        marker = self.app.state_dir / "keep-me.txt"
        marker.write_text("evidence", encoding="utf-8")
        with mock.patch.object(undo.messagebox, "showinfo") as info, \
                mock.patch.object(self.app, "quit_after_uninstall") as quit_app, \
                mock.patch("tripwire.core.autostart.uninstall_autostart", return_value=(True, "Removed")), \
                mock.patch.object(undo, "run_elevated_script_and_wait", return_value=0):
            dialog = undo.UndoDialog(self.app, uninstall=True)
            plan = dialog.plan_text.get("1.0", "end")
            self.assertIn("Keep: your settings and evidence", plan)
            dialog._start()
            self.pump(lambda: quit_app.called, timeout=5)
        quit_app.assert_called_once()
        info.assert_called_once()
        self.assertTrue(marker.exists())

    def test_undo_dialog_cancel_changes_nothing(self) -> None:
        from tripwire.ui import undo

        dialog = undo.UndoDialog(self.app, uninstall=False)
        self.pump(timeout=0.1)
        dialog._close()
        self.assertFalse(dialog.win.winfo_exists())
    def test_phone_alerts_section_saves_and_sends_a_test(self) -> None:
        app = self.app
        app._show_page("settings")
        app.phone_enabled_var.set(True)
        app._new_ntfy_topic()
        topic = app.phone_vars["ntfy_topic"].get()
        self.assertTrue(topic.startswith("tripwire-"))
        self.assertGreater(int(app.phone_qr_canvas.cget("width")), 50)  # the subscribe QR code is drawn
        self.assertTrue(app._save_phone_alerts())
        saved = load_config(self.config_path).phone_alerts
        self.assertTrue(saved.enabled)
        self.assertEqual((saved.service, saved.ntfy_topic), ("ntfy", topic))

        app.phone_service_var.set("telegram")
        app._show_phone_service()
        self.assertTrue(app.phone_forms["telegram"].winfo_ismapped() or app.phone_forms["telegram"].winfo_manager())
        self.assertEqual(app.phone_forms["ntfy"].winfo_manager(), "")
        app.phone_vars["email_smtp_port"].set("abc")
        self.assertFalse(app._save_phone_alerts())
        self.assertIn("port", app.phone_status_var.get())
        app.phone_vars["email_smtp_port"].set("587")

        from tripwire.core import phone_alerts

        with mock.patch.object(phone_alerts.PhoneAlertSender, "send_test", return_value=(True, "Sent. Check your phone.")):
            app.phone_service_var.set("ntfy")
            app._send_phone_test()
            self.pump(lambda: "Sent" in app.phone_status_var.get(), timeout=5)
        self.assertEqual(app.phone_status_var.get(), "Sent. Check your phone.")


if __name__ == "__main__":
    unittest.main()

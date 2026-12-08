from __future__ import annotations

import csv
import importlib.util
import re
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from tripwire.core.export import column_widths, write_csv, write_pdf
from tripwire.ui.about import build_diagnostics, mask_home
from tripwire.ui.evidence import daily_counts, in_date_range, is_risky, local_date, parse_day, record_matches


def stamp(day: date, hour: int = 12) -> str:
    local = datetime(day.year, day.month, day.day, hour, tzinfo=datetime.now().astimezone().tzinfo)
    return local.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class SearchTests(unittest.TestCase):
    record = {"event_type": "LOGIN_FAILED", "username": "Alice", "source": "Windows Security log",
              "risk_flags": ["off_hours"], "details": {"workstation": "DESK-7"}}

    def test_every_word_must_match_any_field(self):
        self.assertTrue(record_matches(self.record, "alice desk-7"))
        self.assertTrue(record_matches(self.record, "OFF HOURS"))
        self.assertFalse(record_matches(self.record, "alice bob"))

    def test_friendly_label_is_searchable(self):
        label = lambda code: "Wrong Password Attempt" if code == "LOGIN_FAILED" else code
        self.assertTrue(record_matches(self.record, "wrong password", label))
        self.assertFalse(record_matches(self.record, "wrong password"))

    def test_empty_query_matches_everything(self):
        self.assertTrue(record_matches({}, "   "))

    def test_risky(self):
        self.assertTrue(is_risky({"event_type": "LOGIN_FAILED"}))
        self.assertTrue(is_risky({"event_type": "SESSION_UNLOCKED", "risk_flags": ["off_hours"]}))
        self.assertFalse(is_risky({"event_type": "SESSION_LOCKED"}))


class DateTests(unittest.TestCase):
    def test_parse_day(self):
        self.assertIsNone(parse_day(""))
        self.assertEqual(parse_day(" 2026-12-01 "), date(2026, 12, 1))
        with self.assertRaises(ValueError):
            parse_day("12/01/2026")

    def test_local_date_handles_bad_input(self):
        self.assertIsNone(local_date("not a time"))
        self.assertIsNone(local_date(None))
        self.assertEqual(local_date(stamp(date(2026, 3, 4), 23)), date(2026, 3, 4))

    def test_range_is_inclusive_and_open_ended(self):
        record = {"timestamp": stamp(date(2026, 5, 10))}
        self.assertTrue(in_date_range(record, date(2026, 5, 10), date(2026, 5, 10)))
        self.assertTrue(in_date_range(record, None, date(2026, 5, 10)))
        self.assertTrue(in_date_range(record, date(2026, 5, 1), None))
        self.assertFalse(in_date_range(record, date(2026, 5, 11), None))
        self.assertTrue(in_date_range({}, None, None))
        self.assertFalse(in_date_range({}, date(2026, 5, 1), None))

    def test_daily_counts_split_risky_and_other(self):
        today = date(2026, 12, 8)
        records = [
            {"timestamp": stamp(today), "event_type": "LOGIN_FAILED"},
            {"timestamp": stamp(today), "event_type": "SESSION_LOCKED"},
            {"timestamp": stamp(today - timedelta(days=13)), "event_type": "SESSION_LOCKED"},
            {"timestamp": stamp(today - timedelta(days=14)), "event_type": "SESSION_LOCKED"},
            {"timestamp": "garbage", "event_type": "LOGIN_FAILED"},
        ]
        days = daily_counts(records, 14, today=today)
        self.assertEqual(len(days), 14)
        self.assertEqual(days[0], (today - timedelta(days=13), 0, 1))
        self.assertEqual(days[-1], (today, 1, 1))
        self.assertEqual(sum(risky + other for _day, risky, other in days), 3)


class ExportTests(unittest.TestCase):
    headers = ("Time", "What", "Account")

    def test_csv_round_trip_and_formula_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "out.csv"
            count = write_csv(path, self.headers, [["2026-12-01", "=HYPERLINK(\"x\")", "Zoë"]])
            self.assertEqual(count, 1)
            with open(path, encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.reader(handle))
        self.assertEqual(rows[0], list(self.headers))
        self.assertEqual(rows[1], ["2026-12-01", "'=HYPERLINK(\"x\")", "Zoë"])

    def test_pdf_is_well_formed_and_paginates(self):
        rows = [[f"2026-12-{day % 28 + 1:02d}", "Wrong (password) \\ attempt", "Zoë"] for day in range(120)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "out.pdf"
            pages = write_pdf(path, "Report", "Subtitle", self.headers, rows)
            data = path.read_bytes()
        self.assertGreater(pages, 1)
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))
        self.assertIn(f"/Count {pages}".encode(), data)
        self.assertIn(b"Wrong \\(password\\) \\\\ attempt", data)
        # Every xref offset must point at the start of its object.
        xref_at = int(re.search(rb"startxref\n(\d+)", data).group(1))
        self.assertTrue(data[xref_at:].startswith(b"xref"))
        offsets = re.findall(rb"(\d{10}) 00000 n", data)
        for number, offset in enumerate(offsets, start=1):
            self.assertTrue(data[int(offset):].startswith(f"{number} 0 obj".encode()), number)

    def test_empty_pdf_still_has_one_page(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.pdf"
            self.assertEqual(write_pdf(path, "Report", "None", self.headers, []), 1)
            self.assertIn(b"No events in this date range.", path.read_bytes())

    def test_column_widths_fit(self):
        widths = column_widths(("A", "B"), [["x" * 300, "y" * 10]], 100)
        self.assertLessEqual(sum(widths) + 2, 100)
        self.assertGreaterEqual(min(widths), 6)


class AboutAndGuideTests(unittest.TestCase):
    def test_diagnostics_masks_home_and_formats_values(self):
        text = build_diagnostics([("App", [("Version", "1.5.0"), ("Tray", True), ("Vault", None)]),
                                  ("Folders", [("State", "/home/alex/.local/state/tripwire")])], home="/home/alex")
        self.assertIn("[App]\nVersion: 1.5.0\nTray: on\nVault: not set\n\n[Folders]", text)
        self.assertIn("State: ~/.local/state/tripwire", text)
        self.assertNotIn("alex", text)

    def test_mask_home_handles_windows_slashes(self):
        self.assertEqual(mask_home("C:/Users/alex/x and C:\\Users\\alex\\y", "C:\\Users\\alex"), "~/x and ~\\y")

    @unittest.skipUnless(importlib.util.find_spec("tkinter"), "tkinter is not installed")
    def test_guide_steps(self):
        from tripwire.ui.guide import STEP_TITLES, guide_steps

        plain = guide_steps(windows=False, windows_exe=False)
        self.assertEqual(plain[0], "welcome")
        self.assertEqual(plain[-1], "done")
        self.assertNotIn("start_menu", plain)
        self.assertIn("start_menu", guide_steps(windows=True, windows_exe=True))
        for step in guide_steps(windows=True, windows_exe=True):
            self.assertIn(step, STEP_TITLES)


if __name__ == "__main__":
    unittest.main()

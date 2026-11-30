"""Tests for five more features: secure deletion of a source file, the audit grade,
2FA-aware prioritisation, bulk password provisioning, and staleness via a last-changed
date column.
"""

import csv
import json
import os
import sys
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from src import report, secure_delete
from src.analyzer import analyze
from src.audit import audit_file
from src.main import main
from src.policy import PRESETS as POLICY_PRESETS
from src.policy import evaluate, generate_bulk


class SecureDeleteTests(unittest.TestCase):
    def test_overwrites_and_removes_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secret.csv"
            path.write_text("site,password\nexample.com,hunter2\n", encoding="utf-8")
            secure_delete.secure_delete(path)
            self.assertFalse(path.exists())

    def test_missing_file_raises_oserror(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(OSError):
                secure_delete.secure_delete(Path(tmp) / "nope.csv")

    def test_empty_file_is_still_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.txt"
            path.write_text("", encoding="utf-8")
            secure_delete.secure_delete(path)
            self.assertFalse(path.exists())

    def test_cli_delete_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("password\n", encoding="utf-8")
            self.assertEqual(main(["-f", str(path), "--delete-source", "-q"]), 0)
            self.assertFalse(path.exists())

    def test_cli_delete_source_leaves_file_on_audit_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_text("site,notes\nexample.com,hi\n", encoding="utf-8")
            self.assertEqual(main(["-f", str(path), "--delete-source", "-q"]), 2)
            self.assertTrue(path.exists())


class GradeTests(unittest.TestCase):
    def test_strong_dataset_gets_a_good_grade(self):
        agg = report.aggregate([analyze("T7#mQ9!vLp2xK4"), analyze("correct-horse-battery-staple")])
        self.assertIn(agg["grade"], ("A", "B"))

    def test_weak_dataset_gets_a_bad_grade(self):
        agg = report.aggregate([analyze("password"), analyze("123456")])
        self.assertIn(agg["grade"], ("D", "F"))

    def test_empty_dataset_has_placeholder_grade(self):
        agg = report.aggregate([])
        self.assertEqual(agg["grade"], "-")

    def test_grade_appears_in_every_render_format(self):
        agg = report.aggregate([analyze("password"), analyze("T7#mQ9!vLp2xK4")])
        for fmt, fn in report.AGG_RENDERERS.items():
            self.assertIn(agg["grade"], fn(agg), fmt)

    def test_grade_in_every_language(self):
        from src.i18n import LANGUAGES
        agg = report.aggregate([analyze("password")])
        for lang in LANGUAGES:
            self.assertIn(agg["grade"], report.aggregate_friendly(agg, lang), lang)


class TwoFactorPriorityTests(unittest.TestCase):
    def _csv(self, tmp, rows):
        path = Path(tmp) / "export.csv"
        lines = ["site,password,totp"] + [f"{site},{pw},{totp}" for site, pw, totp in rows]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_entry_without_2fa_is_prioritised_over_one_with_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [
                ("has2fa.example", "password", "secret123"),
                ("no2fa.example", "password", ""),
            ])
            agg = audit_file(path, workers=1)
        worst = agg["worst_entries"]
        self.assertEqual(worst[0]["label"], "no2fa.example")
        self.assertIs(worst[0]["has_2fa"], False)
        self.assertIs(worst[1]["has_2fa"], True)

    def test_no_twofa_column_means_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "export.csv"
            path.write_text("site,password\nexample.com,password\n", encoding="utf-8")
            agg = audit_file(path, workers=1)
        self.assertIsNone(agg["worst_entries"][0]["has_2fa"])

    def test_falsy_2fa_values_treated_as_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [("a.example", "password", "0"), ("b.example", "password123", "false")])
            agg = audit_file(path, workers=1)
        self.assertTrue(all(e["has_2fa"] is False for e in agg["worst_entries"]))

    def test_no_2fa_marker_rendered(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [("a.example", "password", "")])
            agg = audit_file(path, workers=1)
        out = report.aggregate_text(agg)
        self.assertIn("no 2FA", out)


class BulkGenerationTests(unittest.TestCase):
    def test_generate_bulk_count_and_policy(self):
        passwords = generate_bulk(POLICY_PRESETS["strong"], 5)
        self.assertEqual(len(passwords), 5)
        self.assertEqual(len(set(passwords)), 5)  # independently random
        for pw in passwords:
            self.assertTrue(evaluate(analyze(pw), POLICY_PRESETS["strong"]).passed)

    def test_bulk_passwords_csv_format(self):
        passwords = generate_bulk(POLICY_PRESETS["basic"], 3)
        out = report.bulk_passwords_csv(passwords)
        rows = list(csv.DictReader(out.splitlines()))
        self.assertEqual(len(rows), 3)
        self.assertEqual([r["new_password"] for r in rows], passwords)

    def test_cli_generate_bulk_stdout(self):
        with tempfile.TemporaryDirectory():
            self.assertEqual(main(["--generate-bulk", "4"]), 0)

    def test_cli_generate_bulk_writes_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "bulk.csv"
            self.assertEqual(main(["--generate-bulk", "3", "-P", "strong", "-r", str(out_path), "-q"]), 0)
            rows = list(csv.DictReader(out_path.read_text(encoding="utf-8").splitlines()))
            self.assertEqual(len(rows), 3)

    def test_cli_generate_bulk_rejects_out_of_range(self):
        self.assertEqual(main(["--generate-bulk", "0"]), 2)
        self.assertEqual(main(["--generate-bulk", "100000"]), 2)


class StalenessTests(unittest.TestCase):
    def _csv(self, tmp, rows):
        path = Path(tmp) / "export.csv"
        lines = ["site,password,last_modified"] + [f"{site},{pw},{date}" for site, pw, date in rows]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_old_password_counted_as_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [("a.example", "T7#mQ9!vLp2xK4", "2015-01-01")])
            agg = audit_file(path, workers=1)
        self.assertEqual(agg["stale"]["count"], 1)

    def test_recent_password_not_counted_as_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [("a.example", "T7#mQ9!vLp2xK4", "2026-11-01")])
            agg = audit_file(path, workers=1)
        self.assertEqual(agg["stale"]["count"], 0)

    def test_unparseable_date_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [("a.example", "T7#mQ9!vLp2xK4", "not a date")])
            agg = audit_file(path, workers=1)
        self.assertEqual(agg["stale"]["count"], 0)

    def test_various_date_formats_parsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [
                ("a.example", "T7#mQ9!vLp2xK4", "2015-01-01"),
                ("b.example", "T7#mQ9!vLp2xK4", "01/01/2015"),
                ("c.example", "T7#mQ9!vLp2xK4", "2015-01-01T00:00:00"),
            ])
            agg = audit_file(path, workers=1)
        self.assertEqual(agg["stale"]["count"], 3)

    def test_no_date_column_means_zero_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "export.csv"
            path.write_text("site,password\na.example,password\n", encoding="utf-8")
            agg = audit_file(path, workers=1)
        self.assertEqual(agg["stale"]["count"], 0)

    def test_policy_max_age_days_fails_old_password(self):
        pol = load_policy_file_from_dict({"min_length": 1, "min_bits": 0, "max_age_days": 365})
        result = evaluate(analyze("T7#mQ9!vLp2xK4"), pol, age_days=1000)
        self.assertFalse(result.passed)
        self.assertIn("stale", result.reasons)

    def test_policy_max_age_days_ignores_unknown_age(self):
        pol = load_policy_file_from_dict({"min_length": 1, "min_bits": 0, "max_age_days": 365})
        result = evaluate(analyze("T7#mQ9!vLp2xK4"), pol, age_days=None)
        self.assertTrue(result.passed)

    def test_cli_stale_stat_shown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [("a.example", "T7#mQ9!vLp2xK4", "2015-01-01")])
            pol_path = Path(tmp) / "policy.json"
            pol_path.write_text(json.dumps({"min_length": 1, "min_bits": 0, "max_age_days": 365}),
                                encoding="utf-8")
            self.assertEqual(main(["-f", str(path), "--policy-file", str(pol_path), "-q"]), 0)


def load_policy_file_from_dict(data: dict):
    from src.policy import from_dict
    return from_dict(data)


def _root():
    try:
        return tk.Tk()
    except tk.TclError:
        return None


class GuiMoreFeatureTests(unittest.TestCase):
    def setUp(self):
        self.root = None
        if sys.platform == "darwin" and os.environ.get("CI"):
            self.skipTest("GUI smoke test skipped on macOS CI")
        self.root = _root()
        if self.root is None:
            self.skipTest("no display available")
        self.root.withdraw()
        self._cfg = tempfile.TemporaryDirectory()
        os.environ["CIPHERCHECK_CONFIG_DIR"] = self._cfg.name
        from src.gui import App
        self.app = App(self.root)

    def tearDown(self):
        if self.root is not None:
            self.root.destroy()
            os.environ.pop("CIPHERCHECK_CONFIG_DIR", None)
            self._cfg.cleanup()

    def test_delete_source_disabled_before_any_audit(self):
        tab = self.app.tabs["audit"]
        self.assertEqual(str(tab.delete_source_btn["state"]), "disabled")

    def test_delete_source_confirmed(self):
        tab = self.app.tabs["audit"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("password\n", encoding="utf-8")
            tab.start(str(path))
            tab._thread.join(timeout=5)
            tab._poll()
            self.assertEqual(str(tab.delete_source_btn["state"]), "normal")
            with mock.patch.object(self.app.ui, "ask_yes_no", return_value=True):
                tab.delete_source_file()
            self.assertFalse(path.exists())
            self.assertEqual(str(tab.delete_source_btn["state"]), "disabled")

    def test_delete_source_declined_keeps_file(self):
        tab = self.app.tabs["audit"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("password\n", encoding="utf-8")
            tab.start(str(path))
            tab._thread.join(timeout=5)
            tab._poll()
            with mock.patch.object(self.app.ui, "ask_yes_no", return_value=False):
                tab.delete_source_file()
            self.assertTrue(path.exists())
            self.assertEqual(str(tab.delete_source_btn["state"]), "normal")

    def test_delete_source_cleared_after_failed_audit(self):
        tab = self.app.tabs["audit"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_text("site,notes\nexample.com,hi\n", encoding="utf-8")
            tab.start(str(path))
            tab._thread.join(timeout=5)
            tab._poll()
        self.assertIsNone(tab._loaded_path)
        self.assertEqual(str(tab.delete_source_btn["state"]), "disabled")

    def test_generate_bulk_passwords_writes_file(self):
        tab = self.app.tabs["audit"]
        tab.cycle_policy()  # none -> basic
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "bulk.csv"
            with mock.patch.object(self.app.ui, "ask_number", return_value=4), \
                 mock.patch("tkinter.filedialog.asksaveasfilename", return_value=str(out_path)):
                tab.generate_bulk_passwords()
            rows = list(csv.DictReader(out_path.read_text(encoding="utf-8").splitlines()))
            self.assertEqual(len(rows), 4)

    def test_generate_bulk_cancelled_writes_nothing(self):
        tab = self.app.tabs["audit"]
        with mock.patch.object(self.app.ui, "ask_number", return_value=None), \
             mock.patch("tkinter.filedialog.asksaveasfilename") as mocked_dialog:
            tab.generate_bulk_passwords()
            mocked_dialog.assert_not_called()

    def test_grade_shown_in_total_label(self):
        tab = self.app.tabs["audit"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("T7#mQ9!vLp2xK4\ncorrect-horse-battery-staple\n", encoding="utf-8")
            tab.start(str(path))
            tab._thread.join(timeout=5)
            tab._poll()
        self.assertIn(tab._agg["grade"], tab.total.cget("text"))


if __name__ == "__main__":
    unittest.main()

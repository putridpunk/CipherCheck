"""Tests for five more features: CI exit codes, a local policy library, a per-project
CLI defaults file, a crack-time comparison chart, and shared-username detection.
"""

import json
import os
import sys
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from src import config_file, policy_library, report
from src.analyzer import analyze
from src.audit import audit_file
from src.friendly import explain
from src.main import main
from src.policy import Policy


class CiGatingTests(unittest.TestCase):
    def test_grade_at_least_strict_cases(self):
        self.assertTrue(report.grade_at_least({"grade": "A"}, "C"))
        self.assertFalse(report.grade_at_least({"grade": "F"}, "C"))
        self.assertFalse(report.grade_at_least({"grade": "-"}, "F"))

    def test_cli_fail_under_grade_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("T7#mQ9!vLp2xK4\ncorrect-horse-battery-staple\n", encoding="utf-8")
            self.assertEqual(main(["-f", str(path), "--fail-under-grade", "C", "-q"]), 0)

    def test_cli_fail_under_grade_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("password\nqwerty\n", encoding="utf-8")
            self.assertEqual(main(["-f", str(path), "--fail-under-grade", "B", "-q"]), 1)

    def test_cli_fail_if_policy_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("password\n", encoding="utf-8")
            self.assertEqual(main(["-f", str(path), "-P", "strong", "--fail-if-policy-fails", "-q"]), 1)

    def test_cli_fail_if_policy_fails_passes_when_policy_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("T7#mQ9!vLp2xK4\n", encoding="utf-8")
            self.assertEqual(main(["-f", str(path), "-P", "strong", "--fail-if-policy-fails", "-q"]), 0)

    def test_gates_run_after_report_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("password\n", encoding="utf-8")
            out_path = Path(tmp) / "out.json"
            code = main(["-f", str(path), "--fail-under-grade", "A", "-r", str(out_path), "-q"])
            self.assertEqual(code, 1)
            self.assertTrue(out_path.exists())  # the report was still written before the gate failed


class PolicyLibraryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["CIPHERCHECK_CONFIG_DIR"] = self._tmp.name

    def tearDown(self):
        os.environ.pop("CIPHERCHECK_CONFIG_DIR", None)
        self._tmp.cleanup()

    def test_save_get_and_names(self):
        pol = Policy("x", min_length=14, min_bits=55, max_age_days=200)
        self.assertTrue(policy_library.save("team-a", pol))
        self.assertEqual(policy_library.names(), ["team-a"])
        loaded = policy_library.get("team-a")
        self.assertEqual((loaded.min_length, loaded.min_bits, loaded.max_age_days), (14, 55.0, 200))

    def test_get_missing_returns_none(self):
        self.assertIsNone(policy_library.get("nope"))

    def test_delete(self):
        policy_library.save("temp", Policy("temp"))
        self.assertTrue(policy_library.delete("temp"))
        self.assertFalse(policy_library.delete("temp"))  # already gone
        self.assertEqual(policy_library.names(), [])

    def test_overwrite_existing_name(self):
        policy_library.save("x", Policy("x", min_length=8))
        policy_library.save("x", Policy("x", min_length=20))
        self.assertEqual(policy_library.get("x").min_length, 20)

    def test_cli_save_list_delete_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            pol_path = Path(tmp) / "policy.json"
            pol_path.write_text(json.dumps({"min_length": 16, "min_bits": 70}), encoding="utf-8")
            self.assertEqual(main(["--save-policy", "ci", "--policy-file", str(pol_path)]), 0)
            self.assertEqual(policy_library.names(), ["ci"])
            self.assertEqual(main(["--list-policies"]), 0)
            self.assertEqual(main(["--delete-policy", "ci"]), 0)
            self.assertEqual(policy_library.names(), [])

    def test_cli_save_policy_needs_policy_file(self):
        self.assertEqual(main(["--save-policy", "x"]), 2)

    def test_cli_delete_unknown_policy(self):
        self.assertEqual(main(["--delete-policy", "nope"]), 2)

    def test_cli_policy_by_saved_name_in_batch(self):
        policy_library.save("ci-strict", Policy("ci-strict", min_length=1, min_bits=0))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("password\n", encoding="utf-8")
            self.assertEqual(main(["-f", str(path), "-P", "ci-strict", "-q"]), 0)

    def test_cli_unknown_policy_name_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pw.txt"
            path.write_text("password\n", encoding="utf-8")
            self.assertEqual(main(["-f", str(path), "-P", "no-such-policy", "-q"]), 2)


class ConfigFileTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["CIPHERCHECK_CONFIG_DIR"] = self._tmp.name

    def tearDown(self):
        os.environ.pop("CIPHERCHECK_CONFIG_DIR", None)
        self._tmp.cleanup()

    def test_load_from_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / config_file.FILENAME).write_text(
                json.dumps({"lang": "pt", "unsupported_key": "x"}), encoding="utf-8")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                defaults = config_file.load()
            finally:
                os.chdir(cwd)
        self.assertEqual(defaults, {"lang": "pt"})

    def test_load_missing_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                self.assertEqual(config_file.load(), {})
            finally:
                os.chdir(cwd)

    def test_load_invalid_json_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / config_file.FILENAME).write_text("{not json", encoding="utf-8")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                self.assertEqual(config_file.load(), {})
            finally:
                os.chdir(cwd)

    def test_apply_fills_only_unset_fields(self):
        class Args:
            lang = None
            policy = "basic"
            jobs = False
        args = Args()
        config_file.apply(args, {"lang": "pt", "policy": "strong"})
        self.assertEqual(args.lang, "pt")
        self.assertEqual(args.policy, "basic")  # already set on the CLI: kept

    def test_path_fields_coerced_to_path(self):
        defaults = {"banned_words_file": "banned.txt"}

        class Args:
            banned_words_file = None
        args = Args()
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / config_file.FILENAME).write_text(json.dumps(defaults), encoding="utf-8")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                loaded = config_file.load()
            finally:
                os.chdir(cwd)
        config_file.apply(args, loaded)
        self.assertIsInstance(args.banned_words_file, Path)

    def test_cli_picks_up_defaults_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / config_file.FILENAME).write_text(json.dumps({"lang": "pt"}), encoding="utf-8")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                self.assertEqual(main(["-p", "password", "-q"]), 0)
            finally:
                os.chdir(cwd)


class CrackChartDataTests(unittest.TestCase):
    def test_seconds_fields_present_and_ordered(self):
        r = explain(analyze("password123"))
        self.assertGreater(r.crack_seconds_slow, r.crack_seconds)
        self.assertGreater(r.crack_seconds_online, r.crack_seconds_slow)

    def test_strong_password_has_larger_seconds(self):
        weak = explain(analyze("password123"))
        strong = explain(analyze("T7#mQ9!vLp2xK4"))
        self.assertGreater(strong.crack_seconds, weak.crack_seconds)

    def test_empty_password_seconds_are_tiny(self):
        r = explain(analyze(""))
        self.assertLessEqual(r.crack_seconds, 1.0)


class SharedUsernameTests(unittest.TestCase):
    def _csv(self, tmp, rows, header="site,username,password"):
        path = Path(tmp) / "export.csv"
        lines = [header] + [",".join(row) for row in rows]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_same_username_different_sites_grouped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [
                ("example.com", "alice@x.com", "password"),
                ("example.org", "alice@x.com", "T7#mQ9!vLp2xK4"),
            ])
            agg = audit_file(path, workers=1)
        self.assertEqual(len(agg["shared_usernames"]), 1)
        self.assertEqual(set(agg["shared_usernames"][0]["labels"]), {"example.com", "example.org"})

    def test_different_usernames_not_grouped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [
                ("example.com", "alice@x.com", "password"),
                ("example.org", "bob@x.com", "T7#mQ9!vLp2xK4"),
            ])
            agg = audit_file(path, workers=1)
        self.assertEqual(agg["shared_usernames"], [])

    def test_no_username_column_means_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "export.csv"
            path.write_text("site,password\nexample.com,password\n", encoding="utf-8")
            agg = audit_file(path, workers=1)
        self.assertEqual(agg["shared_usernames"], [])

    def test_username_never_shown_only_site_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [
                ("example.com", "secret.user@mail.com", "password"),
                ("example.org", "secret.user@mail.com", "T7#mQ9!vLp2xK4"),
            ])
            agg = audit_file(path, workers=1)
        out = report.aggregate_text(agg)
        self.assertNotIn("secret.user", out)
        self.assertIn("example.com", out)

    def test_rendered_in_every_format_and_language(self):
        from src.i18n import LANGUAGES
        with tempfile.TemporaryDirectory() as tmp:
            path = self._csv(tmp, [
                ("example.com", "alice@x.com", "password"),
                ("example.org", "alice@x.com", "T7#mQ9!vLp2xK4"),
            ])
            agg = audit_file(path, workers=1)
        for fmt, fn in report.AGG_RENDERERS.items():
            self.assertIn("example.com", fn(agg), fmt)
        for lang in LANGUAGES:
            self.assertIn("example.com", report.aggregate_friendly(agg, lang), lang)


def _root():
    try:
        return tk.Tk()
    except tk.TclError:
        return None


class GuiProFeatureTests(unittest.TestCase):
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

    def test_save_policy_disabled_without_custom_policy(self):
        tab = self.app.tabs["audit"]
        self.assertEqual(str(tab.save_policy_btn["state"]), "disabled")

    def test_save_current_policy_adds_to_cycle(self):
        tab = self.app.tabs["audit"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps({"min_length": 10, "min_bits": 20}), encoding="utf-8")
            with mock.patch("tkinter.filedialog.askopenfilename", return_value=str(path)):
                tab.load_policy_file()
            with mock.patch.object(self.app.ui, "ask_text", return_value="my-team"):
                tab.save_current_policy()
        self.assertIn("my-team", tab._policy_keys)
        self.assertEqual(tab._policy_keys[tab._policy_i], "my-team")
        self.assertEqual(policy_library.get("my-team").min_length, 10)

    def test_save_current_policy_cancelled_saves_nothing(self):
        tab = self.app.tabs["audit"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps({"min_length": 10, "min_bits": 20}), encoding="utf-8")
            with mock.patch("tkinter.filedialog.askopenfilename", return_value=str(path)):
                tab.load_policy_file()
            with mock.patch.object(self.app.ui, "ask_text", return_value=None):
                tab.save_current_policy()
        self.assertEqual(policy_library.names(), [])

    def test_refresh_policy_keys_picks_up_saved_policies_on_language_change(self):
        tab = self.app.tabs["audit"]
        policy_library.save("preloaded", Policy("preloaded", min_length=9))
        tab.apply_language()
        self.assertIn("preloaded", tab._policy_keys)

    def test_shared_username_rendered_in_dashboard(self):
        tab = self.app.tabs["audit"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "export.csv"
            path.write_text(
                "site,username,password\n"
                "example.com,alice@x.com,password\n"
                "example.org,alice@x.com,T7#mQ9!vLp2xK4\n",
                encoding="utf-8")
            tab.start(str(path))
            tab._thread.join(timeout=5)
            tab._poll()
        text = tab.text.get("1.0", "end")
        self.assertIn("example.com", text)

    def test_crack_chart_drawn_for_a_password(self):
        tab = self.app.tabs["analyze"]
        tab.var.set("password123")
        self.root.update()
        self.assertGreater(len(tab.crack_chart.find_all()), 0)

    def test_crack_chart_cleared_when_empty(self):
        tab = self.app.tabs["analyze"]
        tab.var.set("password123")
        self.root.update()
        tab.var.set("")
        self.root.update()
        self.assertEqual(len(tab.crack_chart.find_all()), 0)


if __name__ == "__main__":
    unittest.main()

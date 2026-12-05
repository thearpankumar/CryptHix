"""Checks that need no virtual machine: the benchmark exits 1 when its target is missed, says
that gocryptfs was not measured, and the demo exits 1 when a check failed. Run:

    python3 tests/bench/test_report.py
"""
import contextlib
import io
import os
import sys
import unittest
from unittest import mock

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
sys.path.insert(0, os.path.join(here, "..", "demo"))
import bench  # noqa: E402
import demo  # noqa: E402

KEYS = ("extract", "stat", "read", "build", "git_init", "git_add", "git_commit", "git_status", "seq_write", "seq_read", "secret_write", "secret_read")


def runs(vault_build):
    plain = {k: 1.0 for k in KEYS}
    plain.update(files=10, source_bytes=1 << 20)
    vault = dict(plain, build=vault_build)
    return {"plain": plain, "vault": vault}


def report(vault_build):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try:
            bench.report("small", {"mib": 16}, runs(vault_build))
            code = None
        except SystemExit as exit_:
            code = exit_.code
    return code, out.getvalue()


class Report(unittest.TestCase):
    def test_a_build_over_the_target_exits_1_and_says_missed(self):
        code, text = report(1.26)
        self.assertEqual(code, 1)
        self.assertIn("target MISSED", text)
        self.assertNotIn("target met", text)

    def test_a_build_within_the_target_is_met(self):
        code, text = report(1.25)
        self.assertIsNone(code)
        self.assertIn("target met", text)

    def test_gocryptfs_is_not_counted_when_it_is_not_installed(self):
        with mock.patch("shutil.which", return_value=None):
            _, text = report(1.0)
        self.assertIn("gocryptfs: not measured (not installed)", text)
        self.assertNotIn("gocryptfs: met", text)


class Demo(unittest.TestCase):
    def setUp(self):
        demo.failures.clear()

    def test_a_failed_check_makes_the_demo_exit_1(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            demo.check(1, False, "x")
            with self.assertRaises(SystemExit) as caught:
                demo.finish()
        self.assertEqual(caught.exception.code, 1)
        self.assertIn("CHECK 1 FAILED", out.getvalue())

    def test_passing_checks_end_the_demo_ok(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            demo.check(1, True, "x")
            demo.finish()
        self.assertIn("demo ok: every check passed", out.getvalue())


if __name__ == "__main__":
    unittest.main()

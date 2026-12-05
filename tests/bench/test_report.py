"""Checks that need no virtual machine: the benchmark exits 1 when its target is missed, says
that gocryptfs is not measured, and the demo exits 1 when a check failed. Run:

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

    def test_gocryptfs_is_never_counted_even_when_it_is_installed(self):
        for installed in (None, "/usr/bin/gocryptfs"):
            with mock.patch("shutil.which", return_value=installed):
                _, text = report(1.0)
            self.assertIn("gocryptfs: not measured (this runner has no driver for it", text)
            self.assertNotIn("gocryptfs: met", text)


class Guard(unittest.TestCase):
    def test_only_a_virtme_ng_guest_is_a_guest(self):
        import vmstack

        guest = "virtme_hostname=virtme-ng nr_open=1 virtme.exec=`Y2F0` init=/x"
        self.assertTrue(vmstack.in_guest(guest))
        for host in ("BOOT_IMAGE=/vmlinuz root=UUID=1 quiet", "virtme_hostname=x", "virtme.exec=x", ""):
            self.assertFalse(vmstack.in_guest(host), host)

    def test_a_host_command_line_is_refused_before_anything_is_touched(self):
        import tempfile

        import vmstack

        with tempfile.NamedTemporaryFile("w") as host:
            host.write("BOOT_IMAGE=/vmlinuz root=UUID=1 quiet\n")
            host.flush()
            with self.assertRaises(SystemExit) as caught:
                vmstack.need_guest("/dev/shm/cx-never", host.name)
        self.assertIn("never on a host", str(caught.exception))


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

    def test_the_log_check_counts_programs_on_one_path_not_lines(self):
        line = "%d root 1 1 aa 1 denials of program %s on path %s from 1 to 1"
        two = "\n".join([line % (1, "p1", "x"), line % (2, "p2", "x"), line % (3, "p1", "x"), line % (4, "p3", "y")])
        self.assertEqual(demo.programs_denied_on_one_path(two), 2)
        three = two + "\n" + line % (5, "p3", "x")
        self.assertEqual(demo.programs_denied_on_one_path(three), 3)
        self.assertEqual(demo.programs_denied_on_one_path("Commit of 1 changes"), 0)

    def test_passing_checks_end_the_demo_ok(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            demo.check(1, True, "x")
            demo.finish()
        self.assertIn("demo ok: every check passed", out.getvalue())


if __name__ == "__main__":
    unittest.main()

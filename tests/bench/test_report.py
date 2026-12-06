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


class Disk(unittest.TestCase):
    """The work folder of a guest run: its own memory, or the disk image attached to the guest."""

    GUEST = "virtme_hostname=virtme-ng nr_open=1 virtme.exec=`Y2F0` init=/x\n"

    def need(self, work, mounts, env=None):
        import tempfile

        import vmstack

        with tempfile.NamedTemporaryFile("w") as cmdline, tempfile.NamedTemporaryFile("w") as table:
            cmdline.write(self.GUEST)
            cmdline.flush()
            table.write(mounts)
            table.flush()
            with mock.patch("os.geteuid", return_value=0):
                vmstack.need_guest(work, cmdline.name, table.name)

    def test_a_folder_on_a_tmpfs_or_on_the_guests_disk_is_accepted(self):
        mounts = "/dev/root / 9p rw 0 0\ntmpfs /dev/shm tmpfs rw 0 0\n/dev/vda /run/cxdisk ext4 rw 0 0\n"
        self.need("/dev/shm/cx-bench", mounts)
        self.need("/run/cxdisk/cx-bench", mounts)

    def test_a_folder_on_the_guests_shared_root_is_refused(self):
        mounts = "/dev/root / 9p rw 0 0\ntmpfs /dev/shm tmpfs rw 0 0\n/dev/vda /run/cxdisk ext4 rw 0 0\n"
        for work in ("/home/x/cx-bench", "/run/other/cx-bench", "/run/cxdisk-not/cx-bench"):
            with self.assertRaises(SystemExit, msg=work) as caught:
                self.need(work, mounts)
            self.assertIn("tmpfs or on the disk", str(caught.exception))

    def test_the_work_folder_follows_the_disk_the_runner_attached(self):
        import vmstack

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CRYPTHIX_VM_DISK_DEV", None)
            self.assertEqual(vmstack.work_dir("cx-x"), "/dev/shm/cx-x")
        with mock.patch.dict(os.environ, {"CRYPTHIX_VM_DISK_DEV": "/dev/sda"}), mock.patch(
            "vmstack.attach_disk", return_value="/run/cxdisk"
        ):
            self.assertEqual(vmstack.work_dir("cx-x"), "/run/cxdisk/cx-x")


class DiskGuard(unittest.TestCase):
    """Nothing is formatted or mounted before the guest, the user and the device are checked."""

    def test_a_host_exits_before_it_formats_anything(self):
        import tempfile

        import vmstack

        with tempfile.NamedTemporaryFile("w") as cmdline:
            cmdline.write("BOOT_IMAGE=/vmlinuz root=/dev/sda2 ro\n")
            cmdline.flush()
            with mock.patch("subprocess.run") as run, mock.patch("os.geteuid", return_value=0):
                with self.assertRaises(SystemExit) as caught:
                    vmstack.attach_disk("/dev/vda", cmdline.name)
                self.assertIn("never on a host", str(caught.exception))
                run.assert_not_called()

    def test_a_guest_refuses_any_device_but_the_virtual_disk(self):
        import tempfile

        import vmstack

        with tempfile.NamedTemporaryFile("w") as cmdline:
            cmdline.write(Disk.GUEST)
            cmdline.flush()
            with mock.patch("subprocess.run") as run, mock.patch("os.geteuid", return_value=0):
                with self.assertRaises(SystemExit) as caught:
                    vmstack.attach_disk("/dev/sda", cmdline.name)
                self.assertIn("/dev/vda", str(caught.exception))
                run.assert_not_called()

    def test_a_disk_that_holds_data_is_not_formatted(self):
        import tempfile

        import vmstack

        with tempfile.NamedTemporaryFile("w") as cmdline, tempfile.NamedTemporaryFile() as disk:
            cmdline.write(Disk.GUEST)
            cmdline.flush()
            disk.write(b"\x00" * 1000 + b"x")
            disk.flush()
            with mock.patch("subprocess.run") as run, mock.patch("os.geteuid", return_value=0), mock.patch(
                "os.path.ismount", return_value=False
            ), mock.patch("os.makedirs"), mock.patch.object(vmstack, "DISK_DEVICE", disk.name):
                with self.assertRaises(SystemExit) as caught:
                    vmstack.attach_disk(disk.name, cmdline.name)
                self.assertIn("already holds data", str(caught.exception))
                run.assert_not_called()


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

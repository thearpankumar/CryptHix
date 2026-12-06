"""Runs an ignored test binary of the workspace as root in the guest (run-vm.sh), on the guest's
disk, so that every test of the binary shares this one guest:

    tests/bench/run-vm.sh tests/bench/run_tests.py <test binary> [arguments for it]

The binary gets `CRYPTHIX_VM_DIR` (a folder on the disk image), `--ignored --nocapture
--test-threads=1` and the arguments given (a test name filter, for example `vm_`). The exit
status is the binary's."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmstack  # noqa: E402


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: run_tests.py <test binary> [arguments]")
    work = vmstack.work_dir("vmt")
    vmstack.need_guest(work)
    os.makedirs(work, exist_ok=True)
    env = dict(os.environ, CRYPTHIX_VM_DIR=work, RUST_BACKTRACE="1")
    command = [sys.argv[1], "--ignored", "--nocapture", "--test-threads=1", *sys.argv[2:]]
    sys.exit(subprocess.run(command, env=env).returncode)


if __name__ == "__main__":
    main()

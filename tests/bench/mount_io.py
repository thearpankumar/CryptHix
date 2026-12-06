"""Runs the `mount_io` bench of crypthix-fs against a mounted vault in the guest (run-vm.sh), on the
guest's disk image: sequential 1 GiB write and read through the mount against the engine's own.

    tests/bench/run-vm.sh tests/bench/mount_io.py <the mount_io bench binary>

Build it first: `cargo bench -p crypthix-fs --bench mount_io --no-run` (the binary is
target/release/deps/mount_io-*). Exits with the bench's status (1 when a target is missed)."""
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmstack as v  # noqa: E402


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: mount_io.py <the mount_io bench binary>")
    work = v.work_dir("cx-mount-io")
    stack = v.Stack(os.environ["CRYPTHIX_BIN"], work)
    stack.prepare()
    tools = stack.stage_tools(("cat",))
    shutil.copy(sys.argv[1], tools + "/mount_io")
    os.chmod(tools + "/mount_io", 0o755)
    tmp = work + "/bench-tmp"
    os.makedirs(tmp)
    os.chown(tmp, v.HUMAN, v.HUMAN)
    policy = (
        'version = 1\n[[program]]\nref = "%s/mount_io"\nkind = "tool"\n'
        '[[rule]]\npath = "**"\nallow = ["%s/mount_io"]\n' % (tools, tools)
    )
    stack.init_vault()
    stack.seed(policy)
    stack.start()
    v.say("unlock: " + stack.cli(v.HUMAN, "unlock", stdin=v.PASSPHRASE + "\n").stdout.strip())
    done = stack.cli(v.HUMAN, "mount", stack.mount)
    if done.returncode != 0:
        sys.exit("mount_io: mount failed: " + done.stderr)
    env = dict(stack.env(), CRYPTHIX_BENCH_MOUNT=stack.mount, CRYPTHIX_BENCH_TMP=tmp)
    status, text = stack.pty_run([tools + "/mount_io"], v.HUMAN, [], timeout=int(os.environ.get("CRYPTHIX_VM_STEP_TIMEOUT", "1500")), env=env)
    v.say(text.replace("\r", ""))
    v.say("mount_io exit status %s" % status)
    stack.stop()
    sys.exit(status)


if __name__ == "__main__":
    main()

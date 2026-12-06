"""The MVP benchmark, run in the guest of a throwaway virtual machine by run-vm.sh (see
tests/bench/README.md). It measures plain disk (a folder on the guest's disk image, or its tmpfs when none is attached) and
the mounted vault (its store in the same place) with the same workload: unpacking a copy of this
repository's sources, stat and read of every file, an offline build, sequential write and read,
the same for a secret-class file (direct I/O), and `git init`, `add`, `commit` and `status`.
gocryptfs is not measured: the runner has no driver for it. Exits 1 when a target is missed."""
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmstack as v  # noqa: E402

SIZES = {
    # files taken from `git archive HEAD` (a folder, or "" for all), MiB of sequential data
    "small": {"subdir": "crates/foundation/types", "mib": 16},
    "full": {"subdir": "", "mib": 128},
}
BUILD_TARGET = 1.25  # build at most 25 % slower than plain disk
REPO = os.environ.get("CRYPTHIX_REPO", os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))


def policy(tools):
    declared = "".join(
        '[[program]]\nref = "%s/%s"\nkind = "%s"\n' % (tools, n, k)
        for n, k in (("python3", "interpreter"), ("git", "tool"), ("dd", "tool"), ("cat", "tool"))
    )
    return (
        "version = 1\n" + declared
        + '[[rule]]\npath = "**"\nallow = ["%s/python3", "%s/git", "%s/dd", "%s/cat"]\nsteering_write = ["%s/python3", "%s/git"]\n' % ((tools,) * 6)
        + '[[rule]]\npath = "work/big.env"\nallow = ["%s/dd"]\n' % tools
    )


def main():
    size = "small"
    if "--size" in sys.argv:
        size = sys.argv[sys.argv.index("--size") + 1]
    cfg = SIZES[size]
    work = v.work_dir("cx-bench")
    stack = v.Stack(os.environ["CRYPTHIX_BIN"], work)
    stack.prepare()
    tools = stack.stage_tools(("git", "dd", "cat"))
    scripts = stack.TOOLS + "/scripts"
    os.makedirs(scripts)
    os.chmod(scripts, 0o755)
    here = os.path.dirname(os.path.abspath(__file__))
    shutil.copy(os.path.join(here, "workload.py"), scripts + "/workload.py")
    os.chmod(scripts + "/workload.py", 0o644)

    tarball = work + "/src.tar"
    command = ["git", "-c", "safe.directory=*", "-C", REPO, "archive", "--format=tar", "-o", tarball, "HEAD"]
    if cfg["subdir"]:
        command.append(cfg["subdir"])
    subprocess.run(command, check=True)
    os.chmod(tarball, 0o644)
    rand = work + "/random.bin"
    with open(rand, "wb") as out:
        out.write(os.urandom(cfg["mib"] * 1024 * 1024))
    os.chmod(rand, 0o644)

    stack.init_vault()
    stack.seed(policy(tools))
    stack.start()
    v.say("unlock: " + stack.cli(v.HUMAN, "unlock", stdin=v.PASSPHRASE + "\n").stdout.strip())
    keep = work + "/keep"
    open(keep, "w").write("x")
    os.chmod(keep, 0o644)
    done = stack.cli(v.HUMAN, "put", keep, "work/.keep")
    if done.returncode != 0:
        sys.exit("bench: put failed: " + done.stderr)
    done = stack.cli(v.HUMAN, "mount", stack.mount)
    if done.returncode != 0:
        sys.exit("bench: mount failed: " + done.stderr)

    plain = work + "/plain"
    os.makedirs(plain + "/work")
    os.chown(plain, v.HUMAN, v.HUMAN)
    os.chown(plain + "/work", v.HUMAN, v.HUMAN)
    runs = {}
    for name, root in (("plain", plain + "/work"), ("vault", stack.mount + "/work")):
        status, text = stack.pty_run(
            [tools + "/python3", scripts + "/workload.py", root, tarball, tools + "/dd", tools + "/git", rand, str(cfg["mib"])],
            v.HUMAN,
            [],
            timeout=int(os.environ.get("CRYPTHIX_VM_STEP_TIMEOUT", "1500")),
        )
        line = next((l for l in text.replace("\r", "").split("\n") if l.startswith("RESULT ")), None)
        if status != 0 or line is None:
            v.say("bench: the %s run failed (status %s):\n%s" % (name, status, text[-1500:]))
            stack.stop()
            sys.exit(1)
        runs[name] = json.loads(line[7:])
    stack.stop()
    report(size, cfg, runs)


def report(size, cfg, runs):
    plain, vault = runs["plain"], runs["vault"]
    v.say("benchmark size: %s (%d files, %.1f MiB of sources, %d MiB sequential)" % (size, plain["files"], plain["source_bytes"] / 2**20, cfg["mib"]))
    where = "the disk image attached to the guest (ext4)" if os.environ.get("CRYPTHIX_VM_DISK_DEV") else "the guest's tmpfs"
    v.say("plain disk = a folder on %s; mounted vault = crypthix mount, its store on the same" % where)
    v.say("%-14s %12s %12s %10s" % ("step", "plain (s)", "vault (s)", "vault/plain"))
    for key in ("extract", "stat", "read", "build", "git_init", "git_add", "git_commit", "git_status", "seq_write", "seq_read", "secret_write", "secret_read"):
        ratio = vault[key] / plain[key] if plain[key] else float("inf")
        v.say("%-14s %12.4f %12.4f %10.2f" % (key, plain[key], vault[key], ratio))
    for key in ("seq_write", "seq_read", "secret_write", "secret_read"):
        v.say("%-14s plain %8.1f MiB/s   vault %8.1f MiB/s" % (key, cfg["mib"] / plain[key], cfg["mib"] / vault[key]))
    cost = (vault["secret_write"] + vault["secret_read"]) / (vault["seq_write"] + vault["seq_read"])
    v.say("direct I/O of a secret class: %.2f times the time of an ordinary file of the same size in the vault" % cost)
    v.say("gocryptfs: not measured (this runner has no driver for it, and it is not installed in the guest)")
    ratio = vault["build"] / plain["build"]
    v.say("build: vault %.4f s against plain %.4f s: %.2f times (target at most %.2f times)" % (vault["build"], plain["build"], ratio, BUILD_TARGET))
    if ratio > BUILD_TARGET:
        v.say("target MISSED: build on the mounted vault")
        sys.exit(1)
    v.say("target met: build on the mounted vault")


if __name__ == "__main__":
    main()

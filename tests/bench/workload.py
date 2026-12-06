"""One round of the benchmark, run in the guest by the user (never root) on a terminal, under
the python copy the policy names. `workload.py <root> <tar> <dd> <git> <random file> <mib>`
works inside <root> (the plain folder or the mounted vault) and prints one JSON line of seconds.
The offline build is a stand-in for a compiler: it reads every source file, compresses it and
writes an object file beside it, then writes one archive of them all."""
import json
import os
import subprocess
import sys
import tarfile
import time
import zlib

root, tarball, dd, git, rand, mib = sys.argv[1:7]
mib = int(mib)
result = {}


def clock(name, work):
    start = time.perf_counter()
    value = work()
    result[name] = round(time.perf_counter() - start, 4)
    print("STEP %s %.2f s" % (name, result[name]), flush=True)
    return value


repo = os.path.join(root, "repo")
os.makedirs(repo, exist_ok=True)


def extract():
    with tarfile.open(tarball) as archive:
        archive.extractall(repo, filter="data")


clock("extract", extract)
files = []
for here, _, names in os.walk(repo):
    for name in names:
        files.append(os.path.join(here, name))
files.sort()
result["files"] = len(files)
result["source_bytes"] = sum(os.path.getsize(f) for f in files)


def stat_all():
    for f in files:
        os.stat(f)


clock("stat", stat_all)


def read_all():
    for f in files:
        with open(f, "rb") as handle:
            handle.read()


clock("read", read_all)


def build():
    out = os.path.join(root, "objects")
    os.makedirs(out, exist_ok=True)
    sizes = 0
    for index, f in enumerate(files):
        with open(f, "rb") as handle:
            packed = zlib.compress(handle.read(), 1)
        with open(os.path.join(out, "%06d.o" % index), "wb") as handle:
            handle.write(packed)
        sizes += len(packed)
    with open(os.path.join(root, "build.bin"), "wb") as handle:
        for index in range(len(files)):
            with open(os.path.join(out, "%06d.o" % index), "rb") as obj:
                handle.write(obj.read())


clock("build", build)

big = os.path.join(root, "big.dat")
secret = os.path.join(root, "big.env")


def dd_write(target):
    subprocess.run([dd, "if=" + rand, "of=" + target, "bs=1M", "count=%d" % mib, "status=none"], check=True)


def dd_read(target):
    subprocess.run([dd, "if=" + target, "of=/dev/null", "bs=1M", "status=none"], check=True)


clock("seq_write", lambda: dd_write(big))
clock("seq_read", lambda: dd_read(big))
clock("secret_write", lambda: dd_write(secret))
clock("secret_read", lambda: dd_read(secret))
result["mib"] = mib



def run_git(*args):
    done = subprocess.run([git, *args], cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if done.returncode != 0:
        print("git %s failed (%d): %s" % (" ".join(args), done.returncode, done.stdout))
        sys.exit(1)


clock("git_init", lambda: run_git("init", "-q"))
with open(os.path.join(repo, ".git", "config"), "a") as handle:
    handle.write("[user]\n\tname = bench\n\temail = bench@example.invalid\n[core]\n\tfsync = none\n[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n")
clock("git_add", lambda: run_git("add", "-A"))
clock("git_commit", lambda: run_git("commit", "-q", "-m", "bench"))
with open(os.path.join(repo, files[0]), "ab") as handle:
    handle.write(b"\n")
clock("git_status", lambda: run_git("status", "--porcelain"))
print("RESULT " + json.dumps(result))

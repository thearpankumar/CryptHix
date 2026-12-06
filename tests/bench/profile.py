"""Where the time of the mounted vault goes, per operation (run with run-vm.sh, see README):
brings the stack up as bench.py does and runs ops.py on a plain folder and on the mount."""
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmstack as v  # noqa: E402
from bench import policy  # noqa: E402


def main():
    work = v.work_dir("cx-bench")
    stack = v.Stack(os.environ["CRYPTHIX_BIN"], work)
    stack.prepare()
    tools = stack.stage_tools(("git", "dd", "cat"))
    scripts = stack.TOOLS + "/scripts"
    os.makedirs(scripts)
    os.chmod(scripts, 0o755)
    here = os.path.dirname(os.path.abspath(__file__))
    shutil.copy(os.path.join(here, "ops.py"), scripts + "/ops.py")
    os.chmod(scripts + "/ops.py", 0o644)
    stack.init_vault()
    stack.seed(policy(tools))
    stack.start()
    v.say("unlock: " + stack.cli(v.HUMAN, "unlock", stdin=v.PASSPHRASE + "\n").stdout.strip())
    keep = work + "/keep"
    open(keep, "w").write("x")
    os.chmod(keep, 0o644)
    done = stack.cli(v.HUMAN, "put", keep, "work/.keep")
    if done.returncode != 0:
        sys.exit("profile: put failed: " + done.stderr)
    done = stack.cli(v.HUMAN, "mount", stack.mount)
    if done.returncode != 0:
        sys.exit("profile: mount failed: " + done.stderr)
    plain = work + "/plain"
    os.makedirs(plain + "/work")
    os.chown(plain, v.HUMAN, v.HUMAN)
    os.chown(plain + "/work", v.HUMAN, v.HUMAN)
    runs = {}
    for name, root in (("plain", plain + "/work/d"), ("vault", stack.mount + "/work/d")):
        status, text = stack.pty_run([tools + "/python3", scripts + "/ops.py", root], v.HUMAN, [], timeout=900)
        line = next((l for l in text.replace("\r", "").split("\n") if l.startswith("RESULT ")), None)
        if status != 0 or line is None:
            v.say("profile: the %s run failed (status %s):\n%s" % (name, status, text[-1500:]))
            stack.stop()
            sys.exit(1)
        runs[name] = json.loads(line[7:])
    stack.stop()
    v.say("%-10s %14s %14s" % ("operation", "plain (ms)", "vault (ms)"))
    for key in runs["vault"]:
        v.say("%-10s %14.3f %14.3f" % (key, runs["plain"][key] * 1000, runs["vault"][key] * 1000))


if __name__ == "__main__":
    main()

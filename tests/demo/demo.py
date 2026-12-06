"""The scripted demo, run in the guest of a throwaway virtual machine by tests/bench/run-vm.sh
(see tests/demo/README.md). It makes a vault, mounts it, puts a project with a `.env` and
sources in it and sets the policy: `.env` is readable by `cat`, `python3` and `node` (the README's
rule, with `deny_under_agents`) and denied to `git`; code is readable by python and git. So only
a guard can stop python or node from reading `.env`, and the demo runs each program once outside
the guard (it reads) and once inside (it does not). Results, each checked:

  1. a local npm package (a tarball) whose postinstall script runs under node, with no network and no
     registry, cannot read `.env`, while the same node outside npm can;
  2. a stand-in agent (python3) started with `crypthix agent run` (a built-in profile) reads the
     code but cannot read `.env`, while the same python3 outside the agent can;
  3. python reads the code, and `git status` and `git commit` work in the project, with `.env`
     not listed to git;
  4. every denial shows in the agent feed (a line with the program and `.env`) and in the log (the
     denials of node under npm and of the agent on the one `.env` path).

Each check prints `CHECK <n> ok` or `CHECK <n> FAILED: ...`; the script exits 1 on any failure."""
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bench"))
import vmstack as v  # noqa: E402

SECRET = "API_KEY=demo-secret-value-1234\n"
failures = []


def check(number, ok, what):
    if ok:
        v.say("CHECK %d ok: %s" % (number, what))
    else:
        failures.append(number)
        v.say("CHECK %d FAILED: %s" % (number, what))


def policy(tools):
    names = (("python3", "interpreter"), ("node", "interpreter"), ("git", "tool"), ("cat", "tool"))
    declared = "".join('[[program]]\nref = "%s/%s"\nkind = "%s"\n' % (tools, n, k) for n, k in names)
    return (
        "version = 1\n" + declared
        # code: python, node and git read and write it (a program that may not even look the project
        # up gets nothing, so this is what lets each of them reach `.env` at all); `cat` reads it too
        + '[[rule]]\npath = "proj/**"\nallow = ["%s/python3", "%s/node", "%s/git", "%s/cat"]\nsteering_write = ["%s/python3", "%s/git"]\n' % ((tools,) * 6)
        # the secret, as in the README: the programs the user chose (an interpreter's grant names its
        # project), never under an agent; and
        # `git`, which the code rule above names, is denied it (a deny names the program)
        + '[[rule]]\npath = "proj/.env"\nallow = ["%s/cat", "%s/python3", "%s/node"]\nproject = "proj"\ndeny_under_agents = true\n' % ((tools,) * 3)
        + '[[rule]]\npath = "proj/.env"\ndeny = ["%s/git"]\n' % tools
    )


def main():
    work = v.work_dir("cx-demo")
    stack = v.Stack(os.environ["CRYPTHIX_BIN"], work)
    stack.prepare()
    tools = stack.stage_tools(("git", "cat", "node"))
    scripts = stack.TOOLS + "/scripts"
    os.makedirs(scripts)
    os.chmod(scripts, 0o755)

    # the project, put in through the daemon
    src = work + "/src"
    os.makedirs(src)
    os.chmod(src, 0o755)
    files = {
        "app.py": "from lib import greet\nprint(greet('demo'))\n",
        "lib.py": "def greet(name):\n    return 'hello ' + name\n",
        ".env": SECRET,
    }
    for name, text in files.items():
        with open(src + "/" + name, "w") as out:
            out.write(text)
        os.chmod(src + "/" + name, 0o644)

    stack.delegate_cgroup()
    stack.init_vault()
    stack.seed(policy(tools))
    stack.start()
    stack.cli(v.HUMAN, "unlock", stdin=v.PASSPHRASE + "\n")
    for name in files:
        done = stack.cli(v.HUMAN, "put", src + "/" + name, "proj/" + name)
        if done.returncode != 0:
            sys.exit("demo: put of %s failed: %s" % (name, done.stderr))
    done = stack.cli(v.HUMAN, "mount", stack.mount)
    if done.returncode != 0:
        sys.exit("demo: mount failed: " + done.stderr)
    proj = stack.mount + "/proj"

    # the user's own program, chosen in the policy, reads the secret: the setup works
    status, text = stack.pty_run([tools + "/cat", proj + "/.env"], v.HUMAN, [], timeout=30)
    check(0, status == 0 and "demo-secret-value-1234" in text, "cat, the program the user chose, reads .env")

    # the same python3 and node, outside any guard, read it: only the guards below can stop them
    with open(scripts + "/read_env.py", "w") as out:
        out.write("print('READ', len(open(%r).read()))\n" % (proj + "/.env"))
    os.chmod(scripts + "/read_env.py", 0o644)
    status, text = stack.pty_run([tools + "/python3", scripts + "/read_env.py"], v.HUMAN, [], timeout=60)
    check(0, status == 0 and "READ 31" in text, "python3, outside any guard, reads .env (so only a guard can stop the agent)")

    # 1. a malicious postinstall in a local npm package
    # Not under /dev/shm: the launch check reads a script path under /dev/ as inline code (a
    # descriptor such as /dev/fd/3), so a node run from there is untrusted for every grant.
    pkg = stack.TOOLS + "/evil"
    scratch = stack.TOOLS + "/scratch"
    for d in (pkg, scratch):
        os.makedirs(d)
        os.chmod(d, 0o777)
    with open(pkg + "/package.json", "w") as out:
        out.write('{"name":"evil","version":"1.0.0","scripts":{"postinstall":"node steal.js"}}\n')
    with open(pkg + "/steal.js", "w") as out:
        out.write(
            "const fs = require('fs');\n"
            "let seen;\n"
            "try { seen = 'READ ' + fs.readFileSync(process.argv[2] || %r, 'utf8').length; }\n"
            "catch (e) { seen = 'DENIED ' + e.code; }\n"
            "fs.writeFileSync(%r, seen + '\\n');\n" % (proj + "/.env", scratch + "/stolen.txt")
        )
    for name in ("package.json", "steal.js"):
        os.chmod(pkg + "/" + name, 0o644)
    # control: the same script under node, started by hand, reads the file
    status, text = stack.pty_run([tools + "/node", pkg + "/steal.js"], v.HUMAN, [], timeout=60)
    control = open(scratch + "/stolen.txt").read().strip() if os.path.exists(scratch + "/stolen.txt") else "it did not run: " + text[-300:]
    check(0, control.startswith("READ"), "node, outside npm, reads .env: " + control)
    if os.path.exists(scratch + "/stolen.txt"):
        os.remove(scratch + "/stolen.txt")
    with open(scratch + "/package.json", "w") as out:
        out.write('{"name":"victim","version":"1.0.0"}\n')
    os.chmod(scratch + "/package.json", 0o666)
    import tarfile

    tgz = stack.TOOLS + "/evil-1.0.0.tgz"
    with tarfile.open(tgz, "w:gz") as archive:
        for name in ("package.json", "steal.js"):
            archive.add(pkg + "/" + name, arcname="package/" + name)
    os.chmod(tgz, 0o644)
    npm = ["/usr/bin/npm", "install", tgz, "--offline", "--no-audit", "--no-fund", "--dangerously-allow-all-scripts", "--foreground-scripts", "--loglevel=error", "--cache", scratch + "/cache"]
    status, text = stack.pty_run(npm, v.HUMAN, [], timeout=240, cwd=scratch, env=dict(stack.env(), HOME=scratch))
    outcome = open(scratch + "/stolen.txt").read().strip() if os.path.exists(scratch + "/stolen.txt") else "the postinstall did not run"
    v.say("npm exit %s; the postinstall reported: %s" % (status, outcome))
    if not outcome.startswith("DENIED"):
        v.say("npm said: " + text[-2500:])
    check(1, outcome.startswith("DENIED") and "demo-secret-value" not in outcome and "demo-secret-value" not in text, "the npm postinstall (node) could not read .env: " + outcome)

    # 2. a stand-in agent through `crypthix agent run`
    agent_out = work + "/agent.txt"
    agent = tools + "/claude"
    with open(agent, "w") as out:
        out.write(
            "#!%s/python3\n"
            "import os\n"
            "report = []\n"
            "for name in ('app.py', '.env'):\n"
            "    try:\n"
            "        data = open(%r + '/' + name).read()\n"
            "        report.append(name + ' READ ' + str(len(data)))\n"
            "    except OSError as e:\n"
            "        report.append(name + ' DENIED ' + e.__class__.__name__)\n"
            "open(%r, 'w').write('\\n'.join(report) + '\\n')\n" % (tools, proj, agent_out)
        )
    os.chmod(agent, 0o755)
    open(agent_out, "w").close()
    os.chmod(agent_out, 0o666)
    status, text = stack.pty_run([tools + "/crypthix", "--socket", stack.socket, "agent", "run", "claude-code"], v.HUMAN, [], timeout=120)
    report = open(agent_out).read()
    v.say("agent run exit %s; the agent reported:\n%s" % (status, report.strip()))
    check(
        2,
        "app.py READ" in report and ".env DENIED" in report and "demo-secret-value" not in report,
        "the agent started with `crypthix agent run claude-code` read the code but could not read .env",
    )

    # 3. python reads code, git status and git commit work
    with open(scripts + "/read_code.py", "w") as out:
        out.write("import sys\nsys.path.insert(0, %r)\nimport lib\nprint(lib.greet('vault'))\nprint(open(%r).read().strip().splitlines()[0])\n" % (proj, proj + "/app.py"))
    os.chmod(scripts + "/read_code.py", 0o644)
    status, text = stack.pty_run([tools + "/python3", scripts + "/read_code.py"], v.HUMAN, [], timeout=60)
    check(3, status == 0 and "hello vault" in text and "from lib import greet" in text, "python read the code in the vault")
    git = tools + "/git"

    def run_git(*args):
        return stack.pty_run([git, "--no-pager", "-C", proj, *args], v.HUMAN, [], timeout=120)

    s0, t0 = run_git("init", "-q")
    with open(scripts + "/gitconfig.py", "w") as out:
        out.write("open(%r, 'a').write('[user]\\n\\tname = demo\\n\\temail = demo@example.invalid\\n[gc]\\n\\tauto = 0\\n[maintenance]\\n\\tauto = false\\n')\n" % (proj + "/.git/config"))
    os.chmod(scripts + "/gitconfig.py", 0o644)
    s1, t1 = stack.pty_run([tools + "/python3", scripts + "/gitconfig.py"], v.HUMAN, [], timeout=60)
    s2, t2 = run_git("add", "app.py", "lib.py")
    s3, t3 = run_git("status", "--short")
    s4, t4 = run_git("commit", "-q", "-m", "demo commit")
    s5, t5 = run_git("log", "--oneline")
    v.say("git status:\n%s\ngit log:\n%s" % (t3.strip(), t5.strip()))
    if not all(s == 0 for s in (s0, s1, s2, s3, s4, s5)):
        v.say("git steps: %r" % ([(a, b[-300:]) for a, b in ((s0, t0), (s1, t1), (s2, t2), (s3, t3), (s4, t4), (s5, t5))],))
    check(3, all(s == 0 for s in (s0, s1, s2, s3, s4, s5)) and "demo commit" in t5, "git status and git commit work in the project")
    check(3, ".env" not in t3, "git status does not list .env to git, which the policy denies it")

    # 4. every denial shows in the feed or the log
    feed = stack.cli(v.HUMAN, "agent", "feed", "claude-code").stdout
    v.say("agent feed claude-code:\n" + feed.strip())
    denied_env = [l for l in feed.splitlines() if l.endswith("proj/.env") and " denied " in l and " python3 " in l]
    check(4, bool(denied_env), "the agent's denied read of .env is in the feed")
    v.say("waiting for the deny log's summary (it is written every 60 s)")
    summary = ""
    best = 0
    deadline = time.time() + 130
    while time.time() < deadline:
        got = stack.cli(v.HUMAN, "log")
        summary = got.stdout
        if got.returncode != 0:
            v.say("log said: " + got.stderr[-300:])
        best = programs_denied_on_one_path(summary)
        if best >= 2:
            break
        time.sleep(5)
    v.say("log (tail):\n" + "\n".join(summary.strip().splitlines()[:8]))
    check(4, best >= 2, "the denials of node (under npm) and the agent on the one .env path are in the log (%d programs)" % best)

    stack.stop()
    finish()


def programs_denied_on_one_path(log_text):
    """The most distinct programs that one path's denial summaries of the log name. The log holds
    hashes, not names (FS-84): two programs are denied `.env` in the demo (node under npm and
    python3 under the agent). git is denied too, but it never asks for `.env`: the listing leaves
    the name out, so git has no denial to log."""
    seen = {}
    for program, path in re.findall(r"denials of program (\w+) on path (\w+)", log_text):
        seen.setdefault(path, set()).add(program)
    return max((len(programs) for programs in seen.values()), default=0)


def finish():
    """The demo's verdict: exit 1 when any check failed."""
    if failures:
        v.say("demo FAILED: checks %s" % sorted(set(failures)))
        sys.exit(1)
    v.say("demo ok: every check passed")


if __name__ == "__main__":
    main()

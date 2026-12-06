"""The CryptHix stack inside a throwaway virtual machine, for the benchmarks and the demo.

Runs only as root in the guest of `vng` (see run-vm.sh): it makes users by number, starts the
root helper and the daemon, makes a vault with the real command line, unlocks it and mounts it.
It never runs on a development host: it refuses to start unless the kernel's own command line
(which no process can change) is the one virtme-ng boots a guest with, and it is root on a tmpfs.
"""

import os
import pty
import re
import select
import shutil
import subprocess
import sys
import time

DAEMON = 1001
HUMAN = 1002
PASSPHRASE = "violet kettle sparrow mosaic lantern"
HELPER_RUN = "/run/crypthix-helper"


def say(text):
    print(text, flush=True)


def in_guest(cmdline):
    """Whether a kernel command line is that of a virtme-ng guest."""
    words = cmdline.split()
    return any(w.startswith("virtme_hostname=") for w in words) and any(
        w.startswith("virtme.exec=") for w in words
    )


DISK_MOUNT = "/run/cxdisk"
DISK_DEVICE = "/dev/vda"


def work_mount(work, mounts_file="/proc/mounts"):
    """The mount that holds `work` (the longest mount point that contains it): (source, type)."""
    best = None
    with open(mounts_file) as table:
        lines = table.read().splitlines()
    for line in lines:
        fields = line.split()
        if len(fields) < 3:
            continue
        point = fields[1].rstrip("/")
        if (work + "/").startswith(point + "/") and (best is None or len(point) > len(best[0])):
            best = (point, fields[0], fields[2])
    return best and best[1:]


def need_root_guest(cmdline_file="/proc/cmdline"):
    """Exits unless this is the root user of a virtme-ng guest. Nothing destructive runs before it."""
    with open(cmdline_file) as booted:
        if not in_guest(booted.read()):
            sys.exit("vmstack: runs only in the throwaway virtual machine of run-vm.sh, never on a host")
    if os.geteuid() != 0:
        sys.exit("vmstack: runs only as root in the throwaway virtual machine")


def need_guest(work, cmdline_file="/proc/cmdline", mounts_file="/proc/mounts"):
    need_root_guest(cmdline_file)
    held = work_mount(work, mounts_file)
    # The guest's memory, or the disk image the runner attached and formatted (a block device
    # with its own file system): never the guest's shared root, which is the host's files.
    if held is None or not (held[1] == "tmpfs" or (held[0] == DISK_DEVICE and held[1] == "ext4")):
        sys.exit("vmstack: the work folder must be on a tmpfs or on the disk of the guest")


def attach_disk(device, cmdline_file="/proc/cmdline"):
    """Formats the disk image the runner attached (a file on the host, shown to the guest as a
    block device) and mounts it. Returns the mount point. It checks first that this is the guest
    and that the device is the one virtual disk, still empty (the first MiB is zeros): an
    environment variable left on a host must never make it format a real device."""
    need_root_guest(cmdline_file)
    if device != DISK_DEVICE:
        sys.exit("vmstack: the only disk the guest may format is " + DISK_DEVICE)
    if not os.path.ismount(DISK_MOUNT):
        with open(device, "rb") as disk:
            if any(disk.read(1 << 20)):
                sys.exit("vmstack: " + device + " already holds data: not formatting it")
        os.makedirs(DISK_MOUNT, exist_ok=True)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-m", "0", device], check=True)
        subprocess.run(["mount", "-o", "noatime", device, DISK_MOUNT], check=True)
    return DISK_MOUNT


def work_dir(name):
    """A folder for one run: on the guest's disk when the runner attached one
    (CRYPTHIX_VM_DISK_DEV), else in the guest's memory (a 725 MiB tmpfs at 1.5 GB)."""
    device = os.environ.get("CRYPTHIX_VM_DISK_DEV")
    if device:
        return attach_disk(device) + "/" + name
    return "/dev/shm/" + name


CGROUP = "/sys/fs/cgroup/human"


def enter_human_cgroup():
    """Runs in a child before it drops root: puts it in the human's delegated control group,
    the way a login session's service manager would."""
    if os.path.isdir(CGROUP):
        with open(CGROUP + "/cgroup.procs", "w") as procs:
            procs.write(str(os.getpid()))


def as_user(uid):
    return {"user": uid, "group": uid, "extra_groups": []}


class Stack:
    TOOLS = "/usr/lib/cxdemo"

    def __init__(self, bin_dir, work):
        need_guest(work)
        self.work = work
        self.src_bin = bin_dir
        self.bin = self.TOOLS + "/bin"
        self.store = os.path.join(work, "store")
        self.run = os.path.join(work, "run")
        self.socket = os.path.join(self.run, "api.sock")
        self.mount = os.path.join(work, "home", "vault")
        self.home = os.path.join(work, "home")
        self.procs = []

    # -- files ------------------------------------------------------------------------------
    def prepare(self):
        shutil.rmtree(self.work, ignore_errors=True)
        self.mount_tools()
        for path in (self.work, self.run):
            os.makedirs(path, exist_ok=True)
            os.chmod(path, 0o755)
        for name, where in (
            ("crypthix", ""),
            ("crypthixd", ""),
            ("crypthix-helper", ""),
            ("seed_policy", "examples"),
        ):
            target = os.path.join(self.bin, name)
            shutil.copy(os.path.join(self.src_bin, where, name), target)
            os.chmod(target, 0o755)
        os.makedirs(self.store, mode=0o700)
        os.chown(self.store, DAEMON, DAEMON)
        os.chmod(self.run, 0o755)
        os.chown(self.run, DAEMON, DAEMON)
        os.makedirs(self.home)
        os.chown(self.home, HUMAN, HUMAN)
        os.chmod(self.home, 0o755)
        os.makedirs(self.mount)
        os.chown(self.mount, HUMAN, HUMAN)
        os.chmod(self.mount, 0o700)
        user_store = os.path.join(self.store, str(HUMAN))
        os.makedirs(user_store, mode=0o700)
        os.chown(user_store, DAEMON, DAEMON)

    def delegate_cgroup(self):
        """Gives the human a control group of their own, as a user session has: the command
        line makes the agent's scope inside it."""
        if not os.path.isdir("/sys/fs/cgroup/cgroup.controllers"):
            os.makedirs("/sys/fs/cgroup", exist_ok=True)
            subprocess.run(["mount", "-t", "cgroup2", "none", "/sys/fs/cgroup"], check=True)
        os.makedirs(CGROUP, exist_ok=True)
        for name in ("", "/cgroup.procs", "/cgroup.threads", "/cgroup.subtree_control"):
            os.chown(CGROUP + name, HUMAN, HUMAN)

    # -- the command line ------------------------------------------------------------------
    def env(self):
        return {
            "PATH": self.bin + ":/usr/bin:/bin",
            "LANG": "C",
        }

    def init_vault(self):
        """`crypthix init` as the daemon's user, retyping the recovery share as it asks."""
        store = os.path.join(self.store, str(HUMAN))
        out = self.pty_run(
            [os.path.join(self.bin, "crypthix"), "--store", store, "--direct", "init"],
            DAEMON,
            answers=[
                ("New passphrase: ", PASSPHRASE),
                ("Repeat passphrase: ", PASSPHRASE),
                ("Type the recovery share back to finish: ", None),
            ],
            timeout=180,
        )
        for name in os.listdir(store):
            path = os.path.join(store, name)
            for root, dirs, files in os.walk(path):
                for each in dirs + files:
                    full = os.path.join(root, each)
                    os.chown(full, DAEMON, DAEMON, follow_symlinks=False)
        return out

    def mount_tools(self):
        os.makedirs(self.TOOLS, exist_ok=True)
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=755,size=500m", "tmpfs", self.TOOLS], check=True)
        os.makedirs(self.bin)
        os.chmod(self.bin, 0o755)

    def stage_tools(self, names=("cat", "git", "node")):
        """Puts copies of programs on a tmpfs of the guest. The guest's own root is a shared
        host file system, which the policy does not trust to say what a program is (a rule never
        matches a program that lives there), so the programs the policy names must be on a file
        system the kernel keeps itself. Returns the folder of the copies' `bin`."""
        bin_dir = self.bin
        for name in names:
            shutil.copy("/usr/bin/" + name, bin_dir + "/" + name)
            os.chmod(bin_dir + "/" + name, 0o755)
        real = os.path.realpath("/usr/bin/python3")
        shutil.copy(real, bin_dir + "/python3")
        os.chmod(bin_dir + "/python3", 0o755)
        os.symlink("/usr/lib", self.TOOLS + "/lib")
        return bin_dir

    def seed(self, policy_text):
        """Writes a policy into the vault, offline, as the daemon's user (before the daemon
        runs): the mount refuses a lookup the policy would ask about, so with no policy no
        program reaches a prompt. See apps/crypthixd/examples/seed_policy.rs."""
        store = os.path.join(self.store, str(HUMAN))
        vault = os.path.join(store, os.listdir(store)[0])
        file = os.path.join(self.work, "policy.toml")
        with open(file, "w") as out:
            out.write(policy_text)
        os.chmod(file, 0o644)
        done = subprocess.run(
            [os.path.join(self.bin, "seed_policy"), vault, file],
            input=PASSPHRASE + "\n",
            capture_output=True,
            text=True,
            timeout=120,
            env=self.env(),
            **as_user(DAEMON),
        )
        if done.returncode != 0:
            sys.exit("vmstack: seeding the policy failed: " + done.stderr)

    def pty_run(self, argv, uid, answers, timeout=60, cwd=None, env=None):
        """Runs `argv` as `uid` on a terminal and answers its prompts in order. A prompt whose
        answer is None is answered with the recovery share it printed. Returns (status, text)."""
        pid, fd = pty.fork()
        if pid == 0:
            try:
                enter_human_cgroup()
                os.setgroups([])
                os.setgid(uid)
                os.setuid(uid)
                if cwd:
                    os.chdir(cwd)
                os.execve(argv[0], argv, env or self.env())
            finally:
                os._exit(127)
        text = ""
        pending = list(answers)
        deadline = time.time() + timeout
        status = None
        while time.time() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    break
                text += chunk.decode("utf-8", "replace")
                if pending and pending[0][0] in text.split("\n")[-1] + text[-200:]:
                    prompt, answer = pending.pop(0)
                    if answer is None:
                        answer = recovery_words(text)
                    os.write(fd, (answer + "\n").encode())
                    text += "\n"
        os.close(fd)
        if time.time() >= deadline:
            os.kill(pid, 9)
            text += "\n[killed on timeout]"
        _, status = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(status), text

    def cli(self, uid, *args, stdin=None, timeout=120, cwd=None):
        """Runs the installed command line without a terminal, in the human's control group,
        as `uid`; returns the CompletedProcess."""
        enter = (
            'echo $$ > %s/cgroup.procs 2>/dev/null; exec setpriv --reuid %d --regid %d --clear-groups "$@"'
            % (CGROUP, uid, uid)
        )
        return subprocess.run(
            ["sh", "-c", enter, "sh", os.path.join(self.bin, "crypthix"), "--socket", self.socket, *args],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=self.env(),
            cwd=cwd,
        )

    # -- the daemons ------------------------------------------------------------------------
    def start(self):
        os.makedirs(HELPER_RUN, exist_ok=True)
        os.chmod(HELPER_RUN, 0o755)
        helper = subprocess.Popen(
            [
                os.path.join(self.bin, "crypthix-helper"),
                "--store",
                self.store,
                "--socket",
                HELPER_RUN + "/helper.sock",
            ],
            stdin=subprocess.DEVNULL,
        )
        self.procs.append(helper)
        # CAP_DAC_READ_SEARCH besides the unit's CAP_SYS_PTRACE: the decider must read the
        # environment of the human's processes, files that are mode 0400 and the human's own, and
        # the kernel checks file permission before it asks about ptrace. Without it every program
        # reads as launched in an unreadable way and no rule matches (see the notes in docs).
        daemon = subprocess.Popen(
            [
                "setpriv",
                "--reuid", str(DAEMON), "--regid", str(DAEMON), "--clear-groups",
                "--inh-caps=+sys_ptrace,+dac_read_search", "--ambient-caps=+sys_ptrace,+dac_read_search",
                "--bounding-set=-all,+sys_ptrace,+dac_read_search", "--no-new-privs",
                os.path.join(self.bin, "crypthixd"),
                "--store-root", self.store,
                "--socket", self.socket,
            ],
            stdin=subprocess.DEVNULL,
        )
        self.procs.append(daemon)
        deadline = time.time() + 30
        while time.time() < deadline:
            if os.path.exists(self.socket) and os.path.exists(HELPER_RUN + "/helper.sock"):
                if self.cli(HUMAN, "status").returncode == 0:
                    return
            time.sleep(0.1)
        sys.exit("vmstack: the daemon did not come up")

    def unlock_and_mount(self):
        unlock = self.cli(HUMAN, "unlock", stdin=PASSPHRASE + "\n")
        if unlock.returncode != 0:
            sys.exit("vmstack: unlock failed: " + unlock.stderr)
        mount = self.cli(HUMAN, "mount", self.mount)
        if mount.returncode != 0:
            sys.exit("vmstack: mount failed: " + mount.stderr + mount.stdout)

    def stop(self):
        self.cli(HUMAN, "unmount", self.mount)
        for proc in reversed(self.procs):
            proc.terminate()
        for proc in self.procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        subprocess.run(["umount", "-l", self.mount], capture_output=True)


def recovery_words(text):
    """The recovery share an `init` printed: the lines after the fingerprint line."""
    lines = text.replace("\r", "").split("\n")
    start = next(i for i, line in enumerate(lines) if line.startswith("created:"))
    words = []
    for line in lines[start + 1:]:
        if line.startswith("Type the recovery share"):
            break
        if re.fullmatch(r"[a-z ]+", line.strip()) and line.strip():
            words.append(line.strip())
    return " ".join(words)

//! The rules the BPF programs apply, in Rust (the twin of `bpf/guard.bpf.c`). Each function is
//! one hook. A [`Task`] is what the program can read of a process in the kernel; [`Rules`] is
//! what the root helper put in the maps. Nothing here names a program: a process is the
//! daemon's by its control group, or by the device and inode of its executable together with
//! the daemon's user, and is protected by the mark its executable's inode gave it at `exec`.

use std::collections::{HashMap, HashSet};

use super::layout::{FileKey, KIND_DAEMON, KIND_NONE, MAX_PARENTS, PTRACE_MODE_ATTACH};

/// The answer of a hook.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Verdict {
    /// Let the call go on (the hook returns 0).
    Allow,
    /// Refuse it (the hook returns `-EPERM`).
    Deny,
}

/// A process as a hook sees it.
#[derive(Clone, Debug, Default)]
pub struct Task {
    /// The thread group's ID.
    pub tgid: u32,
    /// The real user.
    pub uid: u32,
    /// The ID of its control group.
    pub cgroup: u64,
    /// The device and inode of the executable it runs, if it has one (a kernel thread has none).
    pub exe: Option<FileKey>,
    /// The mark its task storage holds: set at `exec` from the executable, passed on at `fork`.
    pub mark: u8,
    /// Whether a tracer is attached.
    pub traced: bool,
    /// The thread groups of its parents, the nearest first; only the first [`MAX_PARENTS`] count.
    pub parents: Vec<u32>,
}

/// What the root helper put in the maps.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    /// The only user whose processes are the daemon's by their executable.
    pub daemon_uid: u32,
    /// The root helper's thread group: the one that may unmount a vault.
    pub helper_tgid: u32,
    /// The executables the guard knows and what each is.
    pub protected_exes: HashMap<FileKey, u8>,
    /// The control groups of the daemon's units.
    pub daemon_cgroups: HashSet<u64>,
    /// The `shards` folders of the vaults.
    pub shard_dirs: HashSet<FileKey>,
    /// The devices of the vault mounts.
    pub vault_devs: HashSet<u32>,
}

/// What an opened file is, as far as the shard rule cares.
#[derive(Clone, Copy, Debug)]
pub struct Opened {
    /// Whether it is a regular file.
    pub regular: bool,
    /// The folder two levels up (`shards/<2 hex>/<name>`), if there is one.
    pub grandparent: Option<FileKey>,
}

/// Whether `task` is one of the daemon's processes.
#[must_use]
pub fn is_daemon(rules: &Rules, task: &Task) -> bool {
    rules.daemon_cgroups.contains(&task.cgroup)
        || (task.uid == rules.daemon_uid
            && task
                .exe
                .is_some_and(|exe| rules.protected_exes.get(&exe) == Some(&KIND_DAEMON)))
}

/// What `task` is protected as: its mark, else what its executable is, else the daemon's
/// control group.
#[must_use]
pub fn kind(rules: &Rules, task: &Task) -> u8 {
    if task.mark != KIND_NONE {
        return task.mark;
    }
    if let Some(kind) = task.exe.and_then(|exe| rules.protected_exes.get(&exe)) {
        return *kind;
    }
    if rules.daemon_cgroups.contains(&task.cgroup) {
        return KIND_DAEMON;
    }
    KIND_NONE
}

/// `file_open`: only the daemon opens a shard or a pack.
#[must_use]
pub fn file_open(rules: &Rules, task: &Task, file: Opened) -> Verdict {
    let in_shards = file.regular
        && file
            .grandparent
            .is_some_and(|dir| rules.shard_dirs.contains(&dir));
    if in_shards && !is_daemon(rules, task) {
        return Verdict::Deny;
    }
    Verdict::Allow
}

/// `ptrace_access_check`: nobody attaches to a protected process.
#[must_use]
pub fn ptrace_access(rules: &Rules, current: &Task, target: &Task, mode: u32) -> Verdict {
    // The kernel never asks about one's own thread group; the rule is for the others.
    if mode & PTRACE_MODE_ATTACH == 0
        || current.tgid == target.tgid
        || kind(rules, target) == KIND_NONE
    {
        return Verdict::Allow;
    }
    Verdict::Deny
}

/// `ptrace_traceme`: a protected process may not ask its parent to trace it.
#[must_use]
pub fn ptrace_traceme(rules: &Rules, child: &Task) -> Verdict {
    if kind(rules, child) == KIND_NONE {
        Verdict::Allow
    } else {
        Verdict::Deny
    }
}

/// `bprm_check_security`: a protected image is not started under a tracer.
#[must_use]
pub fn exec_check(rules: &Rules, task: &Task, image: FileKey) -> Verdict {
    if task.traced && rules.protected_exes.contains_key(&image) {
        Verdict::Deny
    } else {
        Verdict::Allow
    }
}

/// `bprm_committed_creds`: the mark an `exec` of `image` gives the task.
#[must_use]
pub fn exec_mark(rules: &Rules, image: FileKey) -> u8 {
    rules
        .protected_exes
        .get(&image)
        .copied()
        .unwrap_or(KIND_NONE)
}

/// `sb_umount`: only the helper takes a vault mount down.
#[must_use]
pub fn umount(rules: &Rules, current: &Task, dev: u32) -> Verdict {
    if rules.vault_devs.contains(&dev) && current.tgid != rules.helper_tgid {
        Verdict::Deny
    } else {
        Verdict::Allow
    }
}

/// Whether `sig` makes the kernel write a core dump.
#[must_use]
pub fn dumps_core(sig: i32) -> bool {
    matches!(sig, 3..=8 | 11 | 24 | 25 | 31)
}

/// `task_kill`: a signal that dumps core is not sent to a protected process by one that is
/// neither the same process nor one of its ancestors (M-22).
#[must_use]
pub fn task_kill(rules: &Rules, sender: &Task, target: &Task, sig: i32) -> Verdict {
    if !dumps_core(sig)
        || kind(rules, target) == KIND_NONE
        || sender.tgid == target.tgid
        || target
            .parents
            .iter()
            .take(MAX_PARENTS as usize)
            .any(|parent| *parent == sender.tgid)
    {
        return Verdict::Allow;
    }
    Verdict::Deny
}

#[cfg(test)]
mod tests {
    use super::super::layout::KIND_ALLOWED;
    use super::*;

    const DAEMON_UID: u32 = 990;
    const HUMAN: u32 = 1000;
    const DAEMON_EXE: FileKey = FileKey { dev: 7, ino: 100 };
    const NODE_EXE: FileKey = FileKey { dev: 7, ino: 200 };
    const SHARDS: FileKey = FileKey { dev: 7, ino: 300 };
    const VAULT_DEV: u32 = 55;

    fn rules() -> Rules {
        Rules {
            daemon_uid: DAEMON_UID,
            helper_tgid: 10,
            protected_exes: HashMap::from([(DAEMON_EXE, KIND_DAEMON), (NODE_EXE, KIND_ALLOWED)]),
            daemon_cgroups: HashSet::from([4242]),
            shard_dirs: HashSet::from([SHARDS]),
            vault_devs: HashSet::from([VAULT_DEV]),
        }
    }

    fn task(tgid: u32, uid: u32, exe: FileKey) -> Task {
        Task {
            tgid,
            uid,
            exe: Some(exe),
            ..Task::default()
        }
    }

    fn daemon() -> Task {
        task(500, DAEMON_UID, DAEMON_EXE)
    }

    fn marked_node() -> Task {
        Task {
            mark: KIND_ALLOWED,
            ..task(600, HUMAN, NODE_EXE)
        }
    }

    fn attacker() -> Task {
        task(700, HUMAN, FileKey { dev: 7, ino: 999 })
    }

    const SHARD: Opened = Opened {
        regular: true,
        grandparent: Some(SHARDS),
    };

    #[test]
    fn the_daemon_is_told_by_its_group_or_by_its_executable_with_its_user() {
        let r = rules();
        assert!(is_daemon(&r, &daemon()));
        // The right executable under another user is not the daemon (a copy someone runs).
        assert!(!is_daemon(&r, &task(1, HUMAN, DAEMON_EXE)));
        // Another executable of the daemon's user is not either.
        assert!(!is_daemon(&r, &task(1, DAEMON_UID, NODE_EXE)));
        // A process in the daemon's group is, whatever it runs.
        let grouped = Task {
            cgroup: 4242,
            ..attacker()
        };
        assert!(is_daemon(&r, &grouped));
        // An allowed program's executable alone is not the daemon.
        assert!(!is_daemon(&r, &task(1, DAEMON_UID, NODE_EXE)));
        // A kernel thread has no executable.
        assert!(!is_daemon(&r, &Task::default()));
    }

    #[test]
    fn a_shard_opens_for_the_daemon_and_for_nobody_else() {
        let r = rules();
        assert_eq!(file_open(&r, &daemon(), SHARD), Verdict::Allow);
        assert_eq!(file_open(&r, &attacker(), SHARD), Verdict::Deny);
        // Root is not the daemon.
        assert_eq!(file_open(&r, &task(1, 0, NODE_EXE), SHARD), Verdict::Deny);
        // A kernel thread with no executable is refused as well.
        assert_eq!(file_open(&r, &Task::default(), SHARD), Verdict::Deny);
        // The same name in another folder, a folder, and a file with no such grandparent: free.
        let other = Opened {
            grandparent: Some(FileKey { dev: 7, ino: 301 }),
            ..SHARD
        };
        assert_eq!(file_open(&r, &attacker(), other), Verdict::Allow);
        let dir = Opened {
            regular: false,
            ..SHARD
        };
        assert_eq!(file_open(&r, &attacker(), dir), Verdict::Allow);
        let none = Opened {
            grandparent: None,
            ..SHARD
        };
        assert_eq!(file_open(&r, &attacker(), none), Verdict::Allow);
        // The same inode on another device is another folder.
        let elsewhere = Opened {
            grandparent: Some(FileKey { dev: 8, ino: 300 }),
            ..SHARD
        };
        assert_eq!(file_open(&r, &attacker(), elsewhere), Verdict::Allow);
    }

    #[test]
    fn a_name_never_decides_who_the_daemon_is() {
        // Same shape as the daemon in every way a name could show, other file: refused.
        let imposter = Task {
            exe: Some(FileKey { dev: 7, ino: 101 }),
            ..daemon()
        };
        assert_eq!(file_open(&rules(), &imposter, SHARD), Verdict::Deny);
    }

    #[test]
    fn attaching_to_a_protected_process_is_refused_whoever_asks() {
        let r = rules();
        for target in [daemon(), marked_node()] {
            for current in [
                attacker(),
                task(501, DAEMON_UID, DAEMON_EXE),
                task(1, 0, NODE_EXE),
            ] {
                assert_eq!(
                    ptrace_access(&r, &current, &target, PTRACE_MODE_ATTACH | 0x10),
                    Verdict::Deny,
                    "{:?} -> {:?}",
                    current.tgid,
                    target.tgid
                );
            }
        }
    }

    #[test]
    fn reading_a_protected_process_stays_open_so_the_resolver_and_ps_work() {
        let r = rules();
        // PTRACE_MODE_READ (1) with the FSCREDS bit (8): /proc/<pid>/exe and environ.
        assert_eq!(
            ptrace_access(&r, &attacker(), &marked_node(), 0x9),
            Verdict::Allow
        );
        assert_eq!(
            ptrace_access(&r, &daemon(), &marked_node(), 0x9),
            Verdict::Allow
        );
    }

    #[test]
    fn an_unprotected_process_and_ones_own_group_are_left_alone() {
        let r = rules();
        let ordinary = attacker();
        assert_eq!(
            ptrace_access(&r, &task(1, HUMAN, NODE_EXE), &ordinary, PTRACE_MODE_ATTACH),
            Verdict::Allow
        );
        let same = Task {
            tgid: 600,
            ..attacker()
        };
        assert_eq!(
            ptrace_access(&r, &same, &marked_node(), PTRACE_MODE_ATTACH),
            Verdict::Allow
        );
    }

    #[test]
    fn a_process_the_daemons_group_holds_is_protected_without_a_mark() {
        let r = rules();
        let grouped = Task {
            tgid: 800,
            cgroup: 4242,
            ..attacker()
        };
        assert_eq!(kind(&r, &grouped), KIND_DAEMON);
        assert_eq!(
            ptrace_access(&r, &attacker(), &grouped, PTRACE_MODE_ATTACH),
            Verdict::Deny
        );
        // A process started before the programs were loaded has no mark but its executable.
        assert_eq!(kind(&r, &task(1, HUMAN, NODE_EXE)), KIND_ALLOWED);
        assert_eq!(kind(&r, &attacker()), KIND_NONE);
        // The mark outlives a change of executable table: it is what the task was marked as.
        let kept = Task {
            mark: KIND_DAEMON,
            ..attacker()
        };
        assert_eq!(kind(&r, &kept), KIND_DAEMON);
    }

    #[test]
    fn a_protected_process_may_not_ask_to_be_traced_and_is_not_started_under_a_tracer() {
        let r = rules();
        assert_eq!(ptrace_traceme(&r, &marked_node()), Verdict::Deny);
        assert_eq!(ptrace_traceme(&r, &attacker()), Verdict::Allow);
        let traced = Task {
            traced: true,
            ..attacker()
        };
        assert_eq!(exec_check(&r, &traced, NODE_EXE), Verdict::Deny);
        assert_eq!(exec_check(&r, &traced, DAEMON_EXE), Verdict::Deny);
        assert_eq!(exec_check(&r, &attacker(), NODE_EXE), Verdict::Allow);
        // A debugger on an ordinary program is none of the guard's business.
        assert_eq!(
            exec_check(&r, &traced, FileKey { dev: 7, ino: 5 }),
            Verdict::Allow
        );
    }

    #[test]
    fn exec_marks_by_the_inode_of_the_image() {
        let r = rules();
        assert_eq!(exec_mark(&r, DAEMON_EXE), KIND_DAEMON);
        assert_eq!(exec_mark(&r, NODE_EXE), KIND_ALLOWED);
        assert_eq!(exec_mark(&r, FileKey { dev: 8, ino: 200 }), KIND_NONE);
    }

    #[test]
    fn only_the_helper_takes_a_vault_mount_down() {
        let r = rules();
        let helper = task(10, 0, FileKey { dev: 7, ino: 1 });
        assert_eq!(umount(&r, &helper, VAULT_DEV), Verdict::Allow);
        assert_eq!(umount(&r, &attacker(), VAULT_DEV), Verdict::Deny);
        // Root and the daemon are not the helper.
        assert_eq!(umount(&r, &task(1, 0, NODE_EXE), VAULT_DEV), Verdict::Deny);
        assert_eq!(umount(&r, &daemon(), VAULT_DEV), Verdict::Deny);
        // Every other mount is not ours to judge.
        assert_eq!(umount(&r, &attacker(), VAULT_DEV + 1), Verdict::Allow);
    }

    #[test]
    fn the_signals_that_dump_core_are_exactly_the_kernels() {
        for sig in [3, 4, 5, 6, 7, 8, 11, 24, 25, 31] {
            assert!(dumps_core(sig), "{sig}");
        }
        // The C program tests the same signals with a bit mask.
        for sig in 0..32 {
            assert_eq!(
                dumps_core(sig),
                (super::super::layout::CORE_SIGNALS >> sig) & 1 == 1,
                "{sig}"
            );
        }
        for sig in [
            0, 1, 2, 9, 10, 12, 13, 14, 15, 17, 18, 19, 20, 26, 27, 28, 29, 30, 32, 64, -1,
        ] {
            assert!(!dumps_core(sig), "{sig}");
        }
    }

    #[test]
    fn a_crash_signal_to_a_protected_process_needs_the_sender_to_be_it_or_its_parent() {
        let r = rules();
        let mut target = marked_node();
        target.parents = vec![650, 640, 1];
        assert_eq!(task_kill(&r, &attacker(), &target, 11), Verdict::Deny);
        assert_eq!(task_kill(&r, &attacker(), &target, 6), Verdict::Deny);
        // The same process, and an ancestor within the first 16, may.
        assert_eq!(
            task_kill(&r, &task(600, HUMAN, NODE_EXE), &target, 6),
            Verdict::Allow
        );
        assert_eq!(
            task_kill(&r, &task(640, HUMAN, NODE_EXE), &target, 11),
            Verdict::Allow
        );
        // Signals that do not dump core are not ours (SIGTERM, SIGKILL, SIGUSR1).
        assert_eq!(task_kill(&r, &attacker(), &target, 15), Verdict::Allow);
        assert_eq!(task_kill(&r, &attacker(), &target, 9), Verdict::Allow);
        // An unprotected target is not ours.
        assert_eq!(task_kill(&r, &attacker(), &attacker(), 11), Verdict::Allow);
        // The daemon itself is protected the same way.
        assert_eq!(task_kill(&r, &attacker(), &daemon(), 3), Verdict::Deny);
        // The 16th ancestor is one, the 17th is not: the program's loop ends there.
        let chain: Vec<u32> = (0..17).map(|n| 700 + n).collect();
        target.parents = chain.clone();
        assert_eq!(
            task_kill(&r, &task(chain[15], HUMAN, NODE_EXE), &target, 11),
            Verdict::Allow
        );
        assert_eq!(
            task_kill(&r, &task(chain[16], HUMAN, NODE_EXE), &target, 11),
            Verdict::Deny
        );
        target.parents = vec![650, 640, 1];
        // A parent that is not in the recorded chain is not an ancestor.
        assert_eq!(
            task_kill(&r, &task(651, HUMAN, NODE_EXE), &target, 11),
            Verdict::Deny
        );
    }
}

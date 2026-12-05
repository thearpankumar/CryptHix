//! The cache of resolved callers (M-3, T-03, T-63).
//!
//! A caller that was resolved is kept with the descriptors the resolution held: the pidfd, the
//! process's `/proc` directory and its `stat`, `status` and `cgroup` files. A later request for
//! the same ID is answered from the kept identity only after each process of the chain is read
//! again through those descriptors and shows exactly what it showed when it was resolved. The
//! pidfd settles that the process is the same one (a PID cannot be reused while the pidfd is
//! held, and the entry never outlives the process); the rest settles that it is the same
//! program in the same state, since an `exec` keeps the PID and the start time.

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::identity::{
    ExeHash, ExeStat, MAX_STAT_LEN, MAX_STATUS_LEN, ProcStat, ProcStatus, ProcessIdentity,
};

use rustix::fs::{self, Mode, OFlags};

use super::{Held, read_at};

/// The most processes the cache holds descriptors for.
pub(super) const MAX_LIVE_PROCS: usize = 128;
/// The longest an entry is answered from the cache.
pub(super) const MAX_LIVE_AGE: Duration = Duration::from_secs(30);

/// How often a process is read in full: its control group, command line and environment, and for
/// the caller its namespaces, and for a parent also its start, image, executable, user and
/// tracer. At every request the caller's start time, parent, image layout, executable file,
/// user and tracer are read, which is what an `exec`, a PID reuse, an injection through
/// `ptrace` or a change of user shows; a parent is only checked to be running. What a full read
/// would see sooner is a change that only makes the process more restricted than it was cached
/// as, or one that needs a privilege (R-85 residual).
pub(super) const FULL_RECHECK: Duration = Duration::from_millis(250);

/// One held process: what the resolution read of it, with the descriptors it was read through
/// and the `/proc` files kept open, so that a check is a few reads and no open.
struct Live {
    held: Held,
    stat: File,
    status: File,
    cgroup: Option<File>,
    environ: Option<File>,
    cmdline: Option<File>,
    last_full: Instant,
    epoch: u64,
    used: u64,
}

/// Whether `file`, read from its start, holds exactly `expected` (`None`: the file was not
/// readable and is not kept).
fn same_bytes(file: Option<&File>, expected: Option<&[u8]>) -> bool {
    match (file, expected) {
        (None, None) => true,
        (Some(file), Some(expected)) => {
            // One byte more than was read: a longer file is a change.
            let mut buf = vec![0_u8; expected.len() + 1];
            file.read_at(&mut buf, 0)
                .is_ok_and(|n| n == expected.len() && buf[..n] == *expected)
        }
        _ => false,
    }
}

impl Live {
    fn open(held: Held, epoch: u64, used: u64) -> Option<Self> {
        let open = |name: &str| {
            fs::openat(
                &held.target.dir,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()
            .map(File::from)
        };
        Some(Self {
            stat: open("stat")?,
            status: open("status")?,
            cgroup: open("cgroup").filter(|_| held.cgroup_raw.is_some()),
            environ: open("environ").filter(|_| held.environ.is_some()),
            cmdline: open("cmdline").filter(|_| held.cmdline.is_some()),
            held,
            last_full: Instant::now(),
            epoch,
            used,
        })
    }

    fn running(&self) -> bool {
        self.held.target.ensure_running().is_ok()
    }

    /// Same start time, parent and image layout, and not a zombie.
    fn stat_same(&self, scratch: &mut [u8]) -> bool {
        let held = &self.held;
        self.stat
            .read_at(&mut scratch[..=MAX_STAT_LEN], 0)
            .ok()
            .filter(|n| *n <= MAX_STAT_LEN)
            .and_then(|n| ProcStat::parse(&scratch[..n]).ok())
            .is_some_and(|now| {
                now.start_ticks == held.stat.start_ticks
                    && now.ppid == held.stat.ppid
                    && now.exec_layout == held.stat.exec_layout
                    && now.state != b'Z'
                    && now.state != b'X'
            })
    }

    /// Same users and tracer.
    fn user_same(&self, scratch: &mut [u8]) -> bool {
        let held = &self.held;
        self.status
            .read_at(&mut scratch[..=MAX_STATUS_LEN], 0)
            .ok()
            .filter(|n| *n <= MAX_STATUS_LEN)
            .and_then(|n| ProcStatus::parse(&scratch[..n]).ok())
            .is_some_and(|now| {
                now.tracer_pid == held.status.tracer_pid && now.uids == held.status.uids
            })
    }

    /// Same executable file.
    fn exe_same(&self) -> bool {
        let held = &self.held;
        fs::statat(&held.target.dir, "exe", fs::AtFlags::empty())
            .is_ok_and(|exe| (exe.st_dev, exe.st_ino) == (held.exe.dev, held.exe.ino))
    }

    /// Same control group, command line and environment, and for the caller namespaces.
    fn rest_same(&self, namespaces: bool) -> bool {
        let held = &self.held;
        same_bytes(self.cgroup.as_ref(), held.cgroup_raw.as_deref())
            && same_bytes(self.environ.as_ref(), held.environ.as_deref())
            && same_bytes(self.cmdline.as_ref(), held.cmdline.as_deref())
            && (!namespaces || held.target.namespaces() == held.namespaces)
    }

    /// The check of a hit: the caller each time, a parent only running; every
    /// [`FULL_RECHECK`] everything for both.
    fn unchanged(&self, scratch: &mut [u8], caller: bool, due: bool) -> bool {
        if !caller && !due {
            return self.running();
        }
        self.running()
            && self.stat_same(scratch)
            && self.user_same(scratch)
            && self.exe_same()
            && (!due || self.rest_same(caller))
            // Gone while it was read: the answer is not trusted.
            && self.running()
    }
}

struct Entry {
    identity: Arc<ProcessIdentity>,
    /// The caller and each parent, with the epoch of the held process the entry was made from.
    chain: Vec<(u32, u64)>,
    /// For a request named by a thread's ID, the thread's `/proc` directory and the group it
    /// was in.
    thread: Option<(OwnedFd, u32)>,
    created: Instant,
}

/// The cache.
pub(super) struct LiveCache {
    procs: HashMap<u32, Live>,
    entries: HashMap<u32, Entry>,
    max_procs: usize,
    max_age: Duration,
    full_recheck: Duration,
    epoch: u64,
    clock: u64,
    scratch: Vec<u8>,
}

impl std::fmt::Debug for LiveCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveCache")
            .field("procs", &self.procs.len())
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl Default for LiveCache {
    fn default() -> Self {
        Self::with_limits(MAX_LIVE_PROCS, MAX_LIVE_AGE)
    }
}

impl LiveCache {
    pub(super) fn with_limits(max_procs: usize, max_age: Duration) -> Self {
        Self {
            procs: HashMap::new(),
            entries: HashMap::new(),
            max_procs,
            max_age,
            full_recheck: FULL_RECHECK,
            epoch: 0,
            clock: 0,
            scratch: vec![0; MAX_STATUS_LEN + 1],
        }
    }

    pub(super) fn set_full_recheck(&mut self, every: Duration) {
        self.full_recheck = every;
    }

    pub(super) fn procs(&self) -> usize {
        self.procs.len()
    }

    pub(super) fn clear(&mut self) {
        self.procs.clear();
        self.entries.clear();
    }

    /// The hash of the executable of the process `pid`, if the process held under that PID is
    /// still running and is the one, with the same image and file, that was hashed.
    pub(super) fn known_hash(&self, pid: u32, stat: &ProcStat, exe: &ExeStat) -> Option<ExeHash> {
        let live = self.procs.get(&pid)?;
        let held = &live.held;
        let same = held.stat.start_ticks == stat.start_ticks
            && held.stat.exec_layout == stat.exec_layout
            && held.exe_stat == *exe
            && held.target.ensure_running().is_ok();
        same.then_some(held.program.hash)
    }

    /// The identity kept for `id`, if every process of its chain is unchanged and the entry is
    /// not too old. An entry that fails is dropped with the process that failed.
    pub(super) fn hit(&mut self, id: u32) -> Option<Arc<ProcessIdentity>> {
        let entry = self.entries.get(&id)?;
        if entry.created.elapsed() >= self.max_age {
            self.entries.remove(&id);
            return None;
        }
        let mut failed = None;
        for (index, (pid, epoch)) in entry.chain.iter().enumerate() {
            let scratch = &mut self.scratch;
            let full_recheck = self.full_recheck;
            let good = self.procs.get_mut(pid).is_some_and(|live| {
                if live.epoch != *epoch {
                    return false;
                }
                let due = live.last_full.elapsed() >= full_recheck;
                let ok = live.unchanged(scratch, index == 0, due);
                if ok && due {
                    live.last_full = Instant::now();
                }
                ok
            });
            if !good {
                failed = Some(*pid);
                break;
            }
        }
        let thread_ok = entry.thread.as_ref().is_none_or(|(dir, tgid)| {
            read_at(dir, "status", MAX_STATUS_LEN)
                .ok()
                .and_then(|text| ProcStatus::parse(&text).ok())
                .is_some_and(|s| s.tgid == *tgid)
        });
        if let Some(pid) = failed {
            self.procs.remove(&pid);
        }
        if failed.is_some() || !thread_ok {
            self.entries.remove(&id);
            return None;
        }
        self.clock += 1;
        let entry = self.entries.get(&id)?;
        for (pid, _) in &entry.chain {
            if let Some(live) = self.procs.get_mut(pid) {
                live.used = self.clock;
            }
        }
        Some(entry.identity.clone())
    }

    /// Keeps the processes `held` (the caller first) and the identity made from them.
    pub(super) fn insert(
        &mut self,
        id: u32,
        identity: &Arc<ProcessIdentity>,
        held: Vec<Held>,
        thread: Option<OwnedFd>,
    ) {
        // A chain that ends unread or cut is kept too: the processes held are checked, and the
        // parent beyond them that could not be held was unknown when the identity was made, so
        // the identity already says so (`ancestry`) and stays within the age bound.
        if held.len() > self.max_procs {
            return;
        }
        self.clock += 1;
        let mut chain = Vec::with_capacity(held.len());
        for link in held {
            let pid = link.target.pid;
            // The same state as the process already held: its entries stay good.
            let kept = self.procs.get_mut(&pid).filter(|live| {
                live.held.stat.start_ticks == link.stat.start_ticks
                    && live.held.stat.exec_layout == link.stat.exec_layout
                    && live.held.exe_stat == link.exe_stat
                    && live.held.cgroup_raw == link.cgroup_raw
                    && live.held.environ == link.environ
                    && live.held.cmdline == link.cmdline
                    && live.held.status.uids == link.status.uids
                    && live.held.status.tracer_pid == link.status.tracer_pid
                    && live.held.stat.ppid == link.stat.ppid
                    && live.held.target.ensure_running().is_ok()
            });
            if let Some(live) = kept {
                live.used = self.clock;
                chain.push((pid, live.epoch));
                continue;
            }
            self.epoch += 1;
            let Some(live) = Live::open(link, self.epoch, self.clock) else {
                return;
            };
            chain.push((pid, self.epoch));
            self.procs.insert(pid, live);
        }
        let thread = thread.map(|dir| (dir, identity.pid));
        self.entries.insert(
            id,
            Entry {
                identity: identity.clone(),
                chain,
                thread,
                created: Instant::now(),
            },
        );
        self.trim();
    }

    /// Keeps the cache within its bounds: entries whose processes are gone or replaced go, then
    /// the processes least recently used, with the entries that depend on them.
    fn trim(&mut self) {
        let procs = &self.procs;
        self.entries.retain(|_, entry| {
            entry
                .chain
                .iter()
                .all(|(pid, epoch)| procs.get(pid).is_some_and(|l| l.epoch == *epoch))
        });
        while self.procs.len() > self.max_procs {
            let Some(oldest) = self
                .procs
                .iter()
                .min_by_key(|(_, live)| live.used)
                .map(|(pid, _)| *pid)
            else {
                return;
            };
            self.procs.remove(&oldest);
            let procs = &self.procs;
            self.entries
                .retain(|_, entry| entry.chain.iter().all(|(pid, _)| procs.contains_key(pid)));
        }
    }
}

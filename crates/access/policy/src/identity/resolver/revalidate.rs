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
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::identity::{
    ExeHash, ExeStat, MAX_CGROUP_LEN, MAX_STATUS_LEN, ProcStat, ProcStatus, ProcessIdentity,
};

use super::{Held, Resolver, read_at};

/// The most processes the cache holds descriptors for.
pub(super) const MAX_LIVE_PROCS: usize = 128;
/// The longest an entry is answered from the cache.
pub(super) const MAX_LIVE_AGE: Duration = Duration::from_secs(30);

/// One held process: what the resolution read of it, with the descriptors it was read through.
struct Live {
    held: Held,
    epoch: u64,
    used: u64,
}

impl Live {
    /// Whether the process is the one held and unchanged: the checks the resolution makes at
    /// its end ([`Resolver::recheck`]), the control group, and for the caller its namespaces.
    fn unchanged(&self, namespaces: bool) -> bool {
        let held = &self.held;
        Resolver::recheck(held).is_ok()
            && read_at(&held.target.dir, "cgroup", MAX_CGROUP_LEN).ok() == held.cgroup_raw
            && (!namespaces || held.target.namespaces() == held.namespaces)
            // Gone while it was read: the answer is not trusted.
            && held.target.ensure_running().is_ok()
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
    epoch: u64,
    clock: u64,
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
            epoch: 0,
            clock: 0,
        }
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
            let good = self
                .procs
                .get(pid)
                .is_some_and(|live| live.epoch == *epoch && live.unchanged(index == 0));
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
            chain.push((pid, self.epoch));
            self.procs.insert(
                pid,
                Live {
                    held: link,
                    epoch: self.epoch,
                    used: self.clock,
                },
            );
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

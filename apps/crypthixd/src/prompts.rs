//! What the decider keeps for first-use prompts and the deny log (A3, A4): one prompt queue and
//! one deny aggregator for the whole decider, shared by every mount it answers.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use std::sync::Mutex;

use crypthix_guard::{Guard, Status as GuardStatus, Subject, Touch};
use crypthix_log::{DenySummary, TaintSet};
use crypthix_policy::agent::{Feed, FeedEntry};
use crypthix_policy::denylog::{Denial, DenyAggregator};
use crypthix_policy::prompts::PromptQueue;
use crypthix_policy::rules::NormalPath;
use crypthix_policy::taint::{Changed, DEFAULT_PROJECT_DEPTH, Marked, TaintBook};

/// What the decider keeps of the agent trees of one user: the feed the user reads, and the
/// projects that hold their unreviewed changes (U1, M-24).
struct AgentState {
    feed: Feed,
    taint: TaintBook,
    // The set the log does not hold yet; the key holder takes it and writes it.
    unsaved: Option<TaintSet>,
    // Counts every write of an agent tree that was allowed, so that a review can tell that the
    // tree wrote while the review waited for presence.
    writes: u64,
}

/// The decider's prompts and denials.
pub struct PromptState {
    /// The pending prompts and the answers they got.
    pub queue: PromptQueue,
    denials: DenyAggregator,
    agent: Mutex<AgentState>,
    guard: Mutex<Guard>,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    wall: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for PromptState {
    fn default() -> Self {
        Self::new()
    }
}

impl PromptState {
    /// An empty state; its clocks start now.
    #[must_use]
    pub fn new() -> Self {
        let started = Instant::now();
        Self::with_clocks(
            Box::new(move || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
            Box::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
            }),
        )
    }

    /// A state that reads time, in milliseconds, from `clock`, and the denials' windows from the
    /// same clock in whole seconds (tests move it by hand).
    #[must_use]
    pub fn with_clock(clock: Box<dyn Fn() -> u64 + Send + Sync>) -> Self {
        let shared = std::sync::Arc::new(clock);
        let again = std::sync::Arc::clone(&shared);
        Self::with_clocks(Box::new(move || shared()), Box::new(move || again() / 1000))
    }

    /// A state whose queue runs on `clock` (milliseconds since it was made) and whose denials
    /// are stamped by `wall` (Unix seconds, as the log's summaries say).
    #[must_use]
    pub fn with_clocks(
        clock: Box<dyn Fn() -> u64 + Send + Sync>,
        wall: Box<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            queue: PromptQueue::new(),
            denials: DenyAggregator::new(),
            agent: Mutex::new(AgentState {
                feed: Feed::new(),
                taint: TaintBook::new(DEFAULT_PROJECT_DEPTH),
                unsaved: None,
                writes: 0,
            }),
            guard: Mutex::new(Guard::new()),
            clock,
            wall,
        }
    }

    fn agent(&self) -> std::sync::MutexGuard<'_, AgentState> {
        self.agent.lock().expect("the agent state is not poisoned")
    }

    /// Feeds an access of the agent `name`; for a write that was allowed, `written` is its path
    /// and the project of it is marked as holding an unreviewed change (M-24).
    pub fn agent_access(&self, name: &str, entry: FeedEntry, written: Option<&NormalPath>) {
        let mut state = self.agent();
        state.feed.record(name, entry);
        if let Some(path) = written {
            state.writes += 1;
            if state.taint.mark(path) == Marked::NewProject {
                state.unsaved = Some(state.taint.set());
            }
        }
    }

    /// The changes of the projects related to `path`, if a secret read there meets unreviewed
    /// changes of an agent tree.
    #[must_use]
    pub fn tainted_changes(&self, path: &NormalPath) -> Option<Changed> {
        let state = self.agent();
        state
            .taint
            .is_tainted(path)
            .then(|| state.taint.changed(path))
    }

    /// The last `limit` accesses of `agent`, oldest first.
    #[must_use]
    pub fn agent_feed(&self, agent: &str, limit: usize) -> Vec<FeedEntry> {
        self.agent().feed.entries(agent, limit)
    }

    /// The agents that have accesses in the feed.
    #[must_use]
    pub fn agent_names(&self) -> Vec<String> {
        self.agent().feed.names()
    }

    /// The tainted projects the log does not hold yet, once.
    #[must_use]
    pub fn take_unsaved_taint(&self) -> Option<TaintSet> {
        self.agent().unsaved.take()
    }

    /// Takes in the tainted projects the log holds (after a restart or a new unlock). What this
    /// state holds and the log does not (a write that was not logged yet, when the vault was
    /// locked meanwhile) stays tainted and goes to the log with the next flush: a restore only
    /// ever adds taint (M-24).
    pub fn restore_taint(&self, set: &TaintSet) {
        let mut state = self.agent();
        state.taint.merge(set);
        state.unsaved = if state.taint.is_held_by(set) {
            None
        } else {
            Some(state.taint.set())
        };
    }

    /// How many writes of an agent tree were allowed so far: a review notes it when it checks
    /// who asks and clears the taint only if it has not moved.
    #[must_use]
    pub fn agent_writes(&self) -> u64 {
        self.agent().writes
    }

    /// Forgets every taint: the user reviewed the agent's changes with presence. A tree that
    /// wrote after `writes` (the count the review saw when it began) changed what the user did
    /// not see, so nothing is cleared and the set is queued for the log again, which now holds
    /// the review's empty set; returns whether the taint was cleared.
    pub fn clear_taint_seen(&self, writes: u64) -> bool {
        let mut state = self.agent();
        if state.writes != writes {
            state.unsaved = Some(state.taint.set());
            return false;
        }
        state.taint.clear();
        state.unsaved = None;
        true
    }

    /// The queue's clock: milliseconds since this state was made.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    /// The wall clock in Unix seconds.
    #[must_use]
    pub fn wall_seconds(&self) -> u64 {
        (self.wall)()
    }

    /// One touch of a path by a program, for the guard (A6). An alert is counted as a summary
    /// for the log, by hashes only, and the aggregator bounds it again.
    pub fn guard_touch(&self, subject: Subject, hash: &[u8; 32], touch: Touch) {
        let now = (self.wall)();
        let Ok(mut guard) = self.guard.lock() else {
            return;
        };
        let Some(alert) = guard.touch(subject, hash, touch, now) else {
            return;
        };
        drop(guard);
        let tree: Vec<[u8; 32]> = alert.crossing.subject.tree.into_iter().collect();
        self.deny(&Denial {
            program: alert.crossing.subject.program,
            path: *hash,
            operation: alert.crossing.signal.code().unwrap_or(0),
            tree: &tree,
        });
    }

    /// Replaces the canaries the guard watches.
    pub fn guard_set(&self, hashes: &[[u8; 32]]) {
        if let Ok(mut guard) = self.guard.lock() {
            guard.set_canaries(hashes);
        }
    }

    /// What the guard counts.
    #[must_use]
    pub fn guard_status(&self) -> GuardStatus {
        self.guard
            .lock()
            .map_or_else(|_| GuardStatus::default(), |guard| guard.status())
    }

    /// Records a denial for the log. The aggregator bounds what this keeps.
    pub fn deny(&self, denial: &Denial<'_>) {
        self.denials.record(denial, (self.wall)());
    }

    /// The summaries of the windows that are over, ready to be written to the log.
    #[must_use]
    ///
    /// Denials that overran the closed list come last, as one summary of no program and no path
    /// that holds their number, so the log shows that a storm lost some.
    pub fn take_summaries(&self) -> Vec<DenySummary> {
        self.take_summaries_at((self.wall)())
    }

    /// As [`take_summaries`](Self::take_summaries) for the windows that are over at `seconds`.
    #[must_use]
    pub fn take_summaries_at(&self, seconds: u64) -> Vec<DenySummary> {
        let mut out = self.denials.drain(seconds);
        let lost = self.denials.take_lost();
        if lost > 0 {
            out.push(DenySummary {
                program: [0; 32],
                path: [0; 32],
                operation: 0,
                count: lost,
                since: seconds,
                until: seconds,
                tree: Vec::new(),
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypthix_policy::denylog::Denial;

    fn denial(path: u8) -> Denial<'static> {
        Denial {
            program: [1; 32],
            path: [path; 32],
            operation: 5,
            tree: &[],
        }
    }

    #[test]
    fn a_summary_is_stamped_in_unix_seconds_and_a_storm_leaves_its_lost_count() {
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        let wall = std::sync::Arc::new(AtomicU64::new(1_800_000_000));
        let clock = std::sync::Arc::clone(&wall);
        let state = PromptState::with_clocks(Box::new(|| 5), Box::new(move || clock.load(SeqCst)));
        state.deny(&denial(1));
        wall.store(1_800_000_061, SeqCst);
        let first = state.take_summaries();
        assert_eq!((first.len(), first[0].since), (1, 1_800_000_000));
        // Enough windows, each full of keys, to overrun the closed list.
        let windows = crypthix_policy::denylog::MAX_READY / 32 + 4;
        for w in 0..windows {
            wall.store(
                1_800_001_000 + 60 * u64::try_from(w).expect("small"),
                SeqCst,
            );
            for k in 0..40_u8 {
                state.deny(&denial(k));
            }
        }
        wall.store(1_900_000_000, SeqCst);
        let out = state.take_summaries();
        let lost = out.last().expect("a summary of the lost");
        assert!(lost.program == [0; 32] && lost.path == [0; 32] && lost.count > 0);
        assert!(
            state.take_summaries().is_empty(),
            "the lost count is taken once"
        );
    }
}

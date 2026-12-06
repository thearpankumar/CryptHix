//! What the decider keeps for first-use prompts and the deny log (A3, A4): one prompt queue and
//! one deny aggregator for the whole decider, shared by every mount it answers.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use std::sync::Mutex;

use crypthix_guard::ledger::Split;
use crypthix_guard::playbook::{Action, Config as PlaybookConfig, Gate, Op, Playbook};
use crypthix_guard::{Guard, Status as GuardStatus, Subject, Touch};
use crypthix_log::{
    DenySummary, OP_RESPONSE_FREEZE_TREE, OP_RESPONSE_FREEZE_VAULT, OP_RESPONSE_REVOKE,
    OP_RESPONSE_ROTATE, OP_RESPONSE_THROTTLE, TaintSet,
};
use crypthix_policy::agent::{Feed, FeedEntry, ScopeRegistry};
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

/// Seconds between two readings of the counters that the API shows: the length of the window
/// in which the log sums up the alerts of a program.
pub const STATUS_SECONDS: u64 = crypthix_policy::denylog::WINDOW_SECS;

/// The decider's prompts and denials.
pub struct PromptState {
    /// The pending prompts and the answers they got.
    pub queue: PromptQueue,
    /// The launcher scopes the installed command line registered.
    pub scopes: ScopeRegistry,
    denials: DenyAggregator,
    /// The guard's alerts in an aggregator of their own, so a flood of distinct denials cannot
    /// push a canary alert into the anonymous summary (T-162).
    alerts: DenyAggregator,
    agent: Mutex<AgentState>,
    /// What leak-path control told this unlock, and what it still shows (A9).
    pub leaks: crate::leak_notice::LeakNotices,
    guard: Mutex<Guard>,
    /// The response playbook: what is frozen and throttled, in memory like the scores (A8).
    playbook: Mutex<Playbook>,
    /// The playbook's actions as summaries, in an aggregator of their own so a flood of alerts
    /// cannot hide a freeze (M-31).
    responses: DenyAggregator,
    pause: Box<dyn Fn(u64) + Send + Sync>,
    /// The counters the API shows and when they were read (see [`PromptState::guard_status_shown`]).
    shown: Mutex<(u64, GuardStatus)>,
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
            scopes: ScopeRegistry::new(),
            denials: DenyAggregator::new(),
            alerts: DenyAggregator::new(),
            leaks: crate::leak_notice::LeakNotices::new(),
            agent: Mutex::new(AgentState {
                feed: Feed::new(),
                taint: TaintBook::new(DEFAULT_PROJECT_DEPTH),
                unsaved: None,
                writes: 0,
            }),
            guard: Mutex::new(Guard::new()),
            playbook: Mutex::new(Playbook::new(PlaybookConfig::default())),
            responses: DenyAggregator::new(),
            pause: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
            shown: Mutex::new((0, GuardStatus::default())),
            clock,
            wall,
        }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, Guard> {
        self.guard.lock().expect("the guard is not poisoned")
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
        // Poison is a bug: the guard fails loudly rather than run on a half-updated board.
        let alert = self.guard().touch(subject, hash, touch, now);
        self.record_alert(alert, hash, now);
    }

    /// A change that was allowed and made: the path's hash is credited to the program and to its
    /// tree, for a rollback to tell who changed what (U3). A refused touch is never passed here.
    pub fn guard_changed(&self, subject: Subject, hash: &[u8; 32]) {
        let now = (self.wall)();
        self.guard().changed(subject, hash, now);
    }

    /// What the mount saw in a write of a program: blocks that look encrypted and a format
    /// that was replaced, for the guard's baselines (A7).
    pub fn guard_data(
        &self,
        subject: Subject,
        hash: &[u8; 32],
        stats: crypthix_guard::entropy::BlockStats,
        format_changed: bool,
    ) {
        let now = (self.wall)();
        let alert = self.guard().data(subject, stats, format_changed, now);
        self.record_alert(alert, hash, now);
    }

    /// What the kernel's telemetry counted for a program and its tree (O6, M-155), joined to its
    /// behaviour by the identity the daemon read from the process itself.
    pub fn guard_telemetry(
        &self,
        subject: Subject,
        counts: crypthix_guard::ProcessCounts,
        hash: &[u8; 32],
    ) {
        let now = (self.wall)();
        let alert = self.guard().telemetry(subject, counts, now);
        self.record_alert(alert, hash, now);
    }

    /// A signal that something else raised for a program joins its score (A7, M-6): a denial, a
    /// write to a steering file, a lockfile or a manifest. It is not counted twice: the log's
    /// summary of it keeps its own code and this only adds the points.
    pub fn guard_signal(&self, subject: Subject, hash: &[u8; 32], signal: crypthix_guard::Signal) {
        let now = (self.wall)();
        let alert = self.guard().signal(subject, signal, now);
        self.record_alert(alert, hash, now);
    }

    /// Replaces the wait of a throttled program (tests do not sleep).
    #[must_use]
    pub fn with_pause(mut self, pause: Box<dyn Fn(u64) + Send + Sync>) -> Self {
        self.pause = pause;
        self
    }

    /// What the playbook says of a request of `subject`: a freeze refuses, a throttle waits
    /// (here, outside every lock) and then lets the policy decide. Only the mount's requests
    /// come here, never the key holder's own work or a user's unlock (A8, M-30).
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the playbook, which is a bug.
    #[must_use]
    pub fn response_gate(&self, subject: &Subject, op: Op, protected: bool) -> bool {
        let now = (self.wall)();
        let gate = self
            .playbook
            .lock()
            .expect("the playbook is not poisoned")
            .gate(subject.tree, subject.program, op, protected, now);
        match gate {
            Gate::Pass => true,
            Gate::Delay(ms) => {
                (self.pause)(ms);
                true
            }
            Gate::Deny => false,
        }
    }

    /// What the playbook holds against each scope now: the vault, then each tree, with its level
    /// and the seconds left of its cooldown. Hashes and numbers only (A8).
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the playbook, which is a bug.
    #[must_use]
    pub fn playbook_status(&self) -> Vec<crypthix_guard::playbook::ScopeStatus> {
        let now = (self.wall)();
        self.playbook
            .lock()
            .expect("the playbook is not poisoned")
            .status(now)
    }

    /// Lifts the freeze of one tree (`Some`) or of the vault and every tree (`None`), after the
    /// key holder saw presence and logged it (W29). False when nothing was frozen there.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the playbook, which is a bug.
    pub fn unfreeze(&self, scope: Option<[u8; 32]>) -> bool {
        let now = (self.wall)();
        let mut playbook = self.playbook.lock().expect("the playbook is not poisoned");
        match scope {
            Some(key) => playbook.unfreeze_tree(&key, now),
            None => playbook.unfreeze_vault(now),
        }
    }

    /// Whether this tree (or program) is frozen on its own, whatever the vault is.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the playbook, which is a bug.
    #[must_use]
    pub fn identity_frozen_alone(&self, tree: Option<[u8; 32]>, program: [u8; 32]) -> bool {
        self.playbook
            .lock()
            .expect("the playbook is not poisoned")
            .is_frozen_alone(tree, program)
    }

    /// The numbers of the ladder in force.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the playbook, which is a bug.
    #[must_use]
    pub fn playbook_config(&self) -> PlaybookConfig {
        self.playbook
            .lock()
            .expect("the playbook is not poisoned")
            .config()
            .to_owned()
    }

    /// Puts the accepted `guard.toml` numbers in force; what is frozen stays frozen.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the playbook, which is a bug.
    pub fn reconfigure(&self, config: PlaybookConfig) {
        self.playbook
            .lock()
            .expect("the playbook is not poisoned")
            .reconfigure(config);
    }

    /// Lets the playbook act on an alert: what it decides is applied at once in memory and
    /// counted as a summary for the log, where the key holder pins the snapshot of a freeze in
    /// the same commit (FS-87).
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the playbook, which is a bug.
    pub fn respond_to(&self, alert: &crypthix_guard::Alert, hash: &[u8; 32]) {
        let now = (self.wall)();
        let actions = self
            .playbook
            .lock()
            .expect("the playbook is not poisoned")
            .on_alert(alert, now);
        let subject = alert.crossing.subject;
        if actions.contains(&Action::Rotate) {
            // The key holder runs the rotation on its one thread, so none overlaps another; the
            // playbook's own gap between two rotations is what bounds them (M-30).
            self.playbook
                .lock()
                .expect("the playbook is not poisoned")
                .rotation_done();
        }
        for action in actions {
            let (operation, program) = match action {
                Action::Throttle { key, .. } => (OP_RESPONSE_THROTTLE, key),
                Action::FreezeTree { key } => (OP_RESPONSE_FREEZE_TREE, key),
                Action::FreezeVault => (OP_RESPONSE_FREEZE_VAULT, subject.program),
                Action::Rotate => (OP_RESPONSE_ROTATE, subject.program),
                // The summary asks the key holder to withdraw the program's approvals; it logs
                // the revocation only when it applied it, so no entry says what did not happen.
                Action::Revoke { program } => (OP_RESPONSE_REVOKE, program),
            };
            self.responses.record(
                &Denial {
                    program,
                    path: *hash,
                    operation,
                    tree: &[],
                },
                now,
            );
        }
    }

    fn record_alert(&self, alert: Option<crypthix_guard::Alert>, hash: &[u8; 32], now: u64) {
        let Some(alert) = alert else {
            return;
        };
        self.respond_to(&alert, hash);
        let tree: Vec<[u8; 32]> = alert.crossing.subject.tree.into_iter().collect();
        self.alerts.record(
            &Denial {
                program: alert.crossing.subject.program,
                path: *hash,
                operation: alert.crossing.signal.alert_code(),
                tree: &tree,
            },
            now,
        );
    }

    /// Replaces the canaries the guard watches.
    pub fn guard_set(&self, hashes: &[[u8; 32]]) {
        self.guard().set_canaries(hashes);
    }

    /// Tells the guard when learning began and who has an exception.
    pub fn guard_state(&self, started: u64, exceptions: &[[u8; 32]]) {
        let mut guard = self.guard();
        guard.set_learning((started > 0).then_some(started));
        guard.set_exceptions(exceptions);
    }

    /// The path hashes `who` changed, the ones the others changed, and whether the ledger
    /// dropped any at a bound (U3).
    #[must_use]
    pub fn guard_touched(&self, who: &[u8; 32], since: u64) -> Split {
        self.guard().touched(who, since)
    }

    /// The learning state: when it began (0 if never told), whether it runs now, the second it
    /// ends and the number of exceptions.
    #[must_use]
    pub fn guard_learning(&self) -> (u64, bool, u64, u32) {
        let now = (self.wall)();
        let guard = self.guard();
        let started = guard.learning_started().unwrap_or(0);
        let ends = if started == 0 {
            0
        } else {
            started.saturating_add(crypthix_guard::LEARNING_SECONDS)
        };
        (
            started,
            guard.learning(now),
            ends,
            u32::try_from(guard.exceptions()).unwrap_or(u32::MAX),
        )
    }

    /// What the guard counts.
    #[must_use]
    pub fn guard_status(&self) -> GuardStatus {
        self.guard().status()
    }

    /// The counters as the API shows them to any admitted process: read from the guard at most
    /// once in [`STATUS_SECONDS`], the delay with which the log shows an alert, so that a touch
    /// of a path and a look at the counters cannot be told apart from a look at the log (T-23,
    /// R-96). The number of canaries is not a count of touches and is always current.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the counters, which is a bug.
    pub fn guard_status_shown(&self) -> GuardStatus {
        let now = (self.wall)();
        let live = self.guard_status();
        let mut shown = self.shown.lock().expect("the counters are not poisoned");
        if shown.0 == 0 || now >= shown.0.saturating_add(STATUS_SECONDS) {
            *shown = (now.max(1), live);
        }
        GuardStatus {
            canaries: live.canaries,
            ..shown.1
        }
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
        let mut out = self.alerts.drain(seconds);
        out.extend(self.responses.drain(seconds));
        out.extend(self.denials.drain(seconds));
        // Alerts the guard's own aggregator dropped are counted too, so a flood leaves a trace.
        let lost = self
            .denials
            .take_lost()
            .saturating_add(self.alerts.take_lost())
            .saturating_add(self.responses.take_lost());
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
    fn the_counters_the_api_shows_lag_one_window_so_a_touch_and_a_look_do_not_tell_a_canary() {
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        let wall = std::sync::Arc::new(AtomicU64::new(1_800_000_000));
        let clock = std::sync::Arc::clone(&wall);
        let state = PromptState::with_clocks(Box::new(|| 5), Box::new(move || clock.load(SeqCst)));
        let canary = Guard::hash_of(b"app/.env");
        state.guard_set(&[canary]);
        let who = Subject {
            program: [1; 32],
            device: 1,
            inode: 1,
            start_ticks: 1,
            tree: None,
        };
        let first = state.guard_status_shown();
        assert_eq!((first.canaries, first.alerts, first.programs), (1, 0, 0));
        // A touch of a canary and a touch of a real file: the counters show neither.
        state.guard_touch(who, &canary, Touch::Read);
        state.guard_touch(who, &Guard::hash_of(b"app/main.rs"), Touch::Read);
        assert_eq!(
            state.guard_status().alerts,
            1,
            "the guard itself counted it"
        );
        wall.store(1_800_000_000 + STATUS_SECONDS - 1, SeqCst);
        assert_eq!(
            state.guard_status_shown(),
            first,
            "a second short of the window"
        );
        wall.store(1_800_000_000 + STATUS_SECONDS, SeqCst);
        assert_eq!(state.guard_status_shown().alerts, 1, "after the window");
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

    #[test]
    fn alerts_that_overran_the_alert_aggregator_leave_a_count_in_the_log() {
        let wall = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1_800_000_000));
        let clock = std::sync::Arc::clone(&wall);
        let state = PromptState::with_clocks(
            Box::new(|| 5),
            Box::new(move || clock.load(std::sync::atomic::Ordering::SeqCst)),
        );
        let windows = crypthix_policy::denylog::MAX_READY / 32 + 4;
        for w in 0..windows {
            let at = 1_800_001_000 + 60 * u64::try_from(w).expect("small");
            wall.store(at, std::sync::atomic::Ordering::SeqCst);
            for k in 0..40_u8 {
                state.alerts.record(
                    &Denial {
                        program: [1; 32],
                        path: [k; 32],
                        operation: 13,
                        tree: &[],
                    },
                    at,
                );
            }
        }
        let out = state.take_summaries_at(1_900_000_000);
        let lost = out.last().expect("a summary of the lost alerts");
        assert!(lost.program == [0; 32] && lost.path == [0; 32] && lost.count > 0);
        assert_eq!(
            state.take_summaries_at(1_900_000_100).len(),
            0,
            "the lost count is taken once"
        );
    }

    #[test]
    fn a_flood_of_distinct_denials_does_not_hide_a_canary_alert() {
        use crypthix_log::OP_SIGNAL_CANARY_READ;
        let state = PromptState::with_clocks(Box::new(|| 5), Box::new(|| 1_800_000_000));
        let canary = [200; 32];
        state.guard_set(&[canary]);
        // More distinct keys and programs than one window keeps (32 keys, 16 programs): the
        // denials fall into the anonymous summary, the alert must not.
        for program in 0..40_u8 {
            for path in 0..40_u8 {
                state.deny(&Denial {
                    program: [program + 1; 32],
                    path: [path; 32],
                    operation: 1,
                    tree: &[],
                });
            }
        }
        let who = Subject {
            program: [99; 32],
            device: 1,
            inode: 1,
            start_ticks: 1,
            tree: None,
        };
        state.guard_touch(who, &canary, Touch::Read);
        let out = state.take_summaries_at(1_900_000_000);
        let alerts: Vec<&DenySummary> = out
            .iter()
            .filter(|s| s.operation == OP_SIGNAL_CANARY_READ)
            .collect();
        assert_eq!(alerts.len(), 1, "the alert is its own summary");
        assert_eq!(
            (alerts[0].program, alerts[0].path, alerts[0].count),
            ([99; 32], canary, 1)
        );
        assert!(
            out.iter()
                .any(|s| s.program == [0; 32] && s.path == [0; 32]),
            "the denials did overflow into the anonymous summary"
        );
    }

    fn canary_alert(program: u8) -> crypthix_guard::Alert {
        crypthix_guard::Alert {
            crossing: crypthix_guard::Crossing {
                subject: Subject {
                    program: [program; 32],
                    device: 1,
                    inode: 1,
                    start_ticks: 1,
                    tree: None,
                },
                signal: crypthix_guard::Signal::CanaryRead,
                score: 1000,
                immediate: true,
            },
            at: 0,
            suppressed: 0,
            learning: false,
            context: false,
        }
    }

    #[test]
    fn an_unfreeze_lifts_one_tree_or_the_vault_and_the_status_shows_it_without_a_path() {
        let state = PromptState::with_clocks(Box::new(|| 5), Box::new(|| 1_800_000_000));
        assert_eq!(state.playbook_status().len(), 0);
        state.respond_to(&canary_alert(1), &[9; 32]);
        state.respond_to(&canary_alert(2), &[9; 32]);
        let shown = state.playbook_status();
        assert_eq!(shown.len(), 2);
        assert!(
            !state.unfreeze(Some([7; 32])),
            "nothing frozen under that hash"
        );
        assert!(state.unfreeze(Some([1; 32])));
        assert_eq!(state.playbook_status().len(), 2, "one frozen, one quiet");
        assert!(state.unfreeze(None));
        assert!(
            state
                .playbook_status()
                .iter()
                .all(|s| s.level == crypthix_guard::playbook::Level::Alert),
            "only quiet periods are left"
        );
        assert!(!state.unfreeze(None), "nothing is frozen now");
    }

    #[test]
    fn an_emergency_revoke_is_counted_as_a_summary_for_the_key_holder_to_apply() {
        let state = PromptState::with_clocks(Box::new(|| 5), Box::new(|| 1_800_000_000));
        for n in 1..=3 {
            state.respond_to(&canary_alert(n), &[9; 32]);
        }
        let mut behaviour = canary_alert(4);
        behaviour.crossing.signal = crypthix_guard::Signal::MassWrites;
        behaviour.crossing.score = 500;
        behaviour.crossing.immediate = false;
        state.respond_to(&behaviour, &[9; 32]);
        let operations: Vec<u8> = state
            .take_summaries_at(u64::MAX / 2)
            .iter()
            .map(|s| s.operation)
            .collect();
        assert!(
            operations.contains(&crypthix_log::OP_RESPONSE_REVOKE),
            "{operations:?}"
        );
    }

    #[test]
    fn a_new_configuration_changes_the_ladder_and_keeps_what_is_frozen() {
        let state = PromptState::with_clocks(Box::new(|| 5), Box::new(|| 1_800_000_000));
        state.respond_to(&canary_alert(1), &[9; 32]);
        state.reconfigure(PlaybookConfig {
            freeze_score: 400,
            ..PlaybookConfig::default()
        });
        assert!(state.identity_frozen_alone(None, [1; 32]));
        assert_eq!(state.playbook_status().len(), 1);
    }
}

//! One vault's guard: the canaries, the scores and the alert bound in one place, fed one touch
//! at a time (A6).

use crate::alert::{Alert, AlertLimiter};
use crate::behaviour::{Behaviour, Identity, Observation};
use crate::canary::CanaryKind;
use crate::entropy::BlockStats;
use crate::ledger::{Ledger, Split};
use crate::registry::{CanaryRegistry, path_hash};
use crate::score::{Scoreboard, Subject};
use crate::signal::Signal;

/// What a program did to a path, as far as the guard cares.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Touch {
    /// A lookup, a listing or an attribute read: it scores nothing, so a program that walks the
    /// tree (an indexer, `find`, `ls`) is not told apart from one that does not (M-23).
    Look,
    /// An open or a read of the contents.
    Read,
    /// A write to the file.
    Write,
    /// A new file, directory or link at the path.
    Create,
    /// A removal.
    Remove,
    /// A rename from or to the path.
    Rename,
}

/// The seconds of learning mode from the first unlock (W7).
pub const LEARNING_SECONDS: u64 = 7 * 24 * 3600;
/// The most programs with an exception.
pub const MAX_EXCEPTIONS: usize = 32;
/// The share of its points that a behaviour signal of a program with an exception keeps.
pub const EXCEPTION_PERCENT: u32 = 25;
/// The share of its points that a count over a hard ceiling keeps for a program with an
/// exception: never nothing, and not so much that a build tool at a high but plausible rate
/// alerts in its first minutes. A program without an exception keeps 200 percent.
pub const EXCEPTION_HARD_PERCENT: u32 = 40;
/// Seconds between two passes that forget the baselines of programs not seen for 30 days (M-49).
const PRUNE_SECONDS: u64 = 3600;

/// What the guard counts, for `crypthix guard status`.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Status {
    /// Canaries watched.
    pub canaries: u32,
    /// Alerts let through.
    pub alerts: u64,
    /// Alerts the rate bound held back.
    pub suppressed: u64,
    /// Programs with a score.
    pub programs: u32,
}

/// Opens, renames, removals and spawns the telemetry counted for one program's tree in an interval.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct ProcessCounts {
    /// Files opened.
    pub opens: u32,
    /// Renames.
    pub renames: u32,
    /// Removals.
    pub removals: u32,
    /// Processes started and programs run (forks and execs) by the program's own processes.
    pub spawns: u32,
}

/// The guard of one vault.
#[derive(Default, Debug)]
pub struct Guard {
    registry: CanaryRegistry,
    board: Scoreboard,
    // What the telemetry scored: apart from `board`, so a count anyone can make adds nothing to
    // a score that the playbook reads (M-155, T-75).
    context: Scoreboard,
    // And its own alert bound, so a flood of context cannot use up the tokens of a behaviour
    // alert.
    context_limiter: AlertLimiter,
    limiter: AlertLimiter,
    behaviour: Behaviour,
    raised: u64,
    held_back: u64,
    learning_started: Option<u64>,
    exceptions: Vec<[u8; 32]>,
    pruned: u64,
    ledger: Ledger,
}

impl Guard {
    /// A guard that watches nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the canaries with the ones whose path hashes are given.
    pub fn set_canaries(&mut self, hashes: &[[u8; 32]]) {
        let mut registry = CanaryRegistry::new();
        for hash in hashes {
            registry.insert_hash(*hash, CanaryKind::Document);
        }
        self.registry = registry;
    }

    /// Sets when learning mode began (Unix seconds), as the log holds it; `None` when no start is
    /// recorded yet, which is learning mode too (W7).
    pub fn set_learning(&mut self, started: Option<u64>) {
        self.learning_started = started;
    }

    /// Replaces the programs with an exception (by the hash of their content): at most
    /// [`MAX_EXCEPTIONS`], the rest are ignored.
    pub fn set_exceptions(&mut self, programs: &[[u8; 32]]) {
        self.exceptions = programs.iter().copied().take(MAX_EXCEPTIONS).collect();
    }

    /// Whether learning mode is on at `now`.
    #[must_use]
    pub fn learning(&self, now: u64) -> bool {
        self.learning_started
            .is_none_or(|started| now < started.saturating_add(LEARNING_SECONDS))
    }

    /// When learning mode began, if it is recorded.
    #[must_use]
    pub fn learning_started(&self) -> Option<u64> {
        self.learning_started
    }

    /// How many programs have an exception.
    #[must_use]
    pub fn exceptions(&self) -> usize {
        self.exceptions.len()
    }

    /// The hash of `path` as every touch is looked up by.
    #[must_use]
    pub fn hash_of(path: &[u8]) -> [u8; 32] {
        path_hash(path)
    }

    /// One touch of the path whose hash is `hash`. Every touch costs the same lookup; a read or a
    /// change of a canary scores at once, and every touch of any path counts for the program's
    /// behaviour (A7). No program is excused from a canary: not an indexer, not an agent.
    pub fn touch(
        &mut self,
        subject: Subject,
        hash: &[u8; 32],
        touch: Touch,
        now: u64,
    ) -> Option<Alert> {
        let hit = self.registry.contains_hash(hash);
        let canary = match (hit, touch) {
            (true, Touch::Read) => Some(Signal::CanaryRead),
            (true, Touch::Write | Touch::Create | Touch::Remove | Touch::Rename) => {
                Some(Signal::CanaryChanged)
            }
            _ => None,
        };
        let first = canary.and_then(|signal| self.score(subject, signal, 100, now));
        let seen = match touch {
            Touch::Look => None,
            Touch::Read => Some(Observation::Read),
            Touch::Write | Touch::Create => Some(Observation::Write),
            Touch::Remove => Some(Observation::Remove),
            Touch::Rename => Some(Observation::Rename),
        };
        let second = seen.and_then(|what| self.behave(subject, what, now));
        first.or(second)
    }

    /// What a write held, as the mount saw it: blocks judged, high-entropy blocks and a format
    /// change (A7).
    pub fn data(
        &mut self,
        subject: Subject,
        stats: BlockStats,
        magic_changed: bool,
        now: u64,
    ) -> Option<Alert> {
        let what = Observation::Data {
            high: stats.high,
            magic_changed,
        };
        self.behave(subject, what, now)
    }

    /// What the kernel's telemetry counted for the program and its tree in an interval (O6,
    /// M-155): opens, renames and removals anywhere on the machine. It joins the program's
    /// behaviour by the same identity, with floors of its own far above the vault's, but it is
    /// context and not evidence: it is scored on a board of its own, at its plain weight (never
    /// the double of a hard ceiling), for the program alone and not its tree, and the alert it
    /// makes is marked as context, which the playbook never escalates. Any process of the
    /// machine can make these counts, so they must not freeze, throttle or rotate anything
    /// (T-75). Nothing here ever changes a verdict.
    pub fn telemetry(
        &mut self,
        subject: Subject,
        counts: ProcessCounts,
        now: u64,
    ) -> Option<Alert> {
        let id = Identity {
            program: subject.program,
            device: subject.device,
            inode: subject.inode,
        };
        let excused = self.exceptions.contains(&subject.program);
        let own = Subject {
            tree: None,
            ..subject
        };
        let mut crossing = None;
        for raised in self.behaviour.observe(
            id,
            Observation::Process {
                opens: counts.opens,
                renames: counts.renames,
                removals: counts.removals,
                spawns: counts.spawns,
            },
            now,
        ) {
            let percent = if excused { EXCEPTION_PERCENT } else { 100 };
            let added = self.context.add_weighted(own, raised.signal, percent, now);
            crossing = crossing.or(added);
        }
        let learning = self.learning(now);
        let admitted = self.context_limiter.admit(crossing?, learning, now);
        let counter = if admitted.is_some() {
            &mut self.raised
        } else {
            &mut self.held_back
        };
        *counter = counter.saturating_add(1);
        admitted.map(|alert| Alert {
            context: true,
            ..alert
        })
    }

    /// A signal that something else raised for `subject` (an agent tree's write to a steering
    /// file, a lockfile or a manifest, a denial): it joins the score here and is not raised twice.
    pub fn signal(&mut self, subject: Subject, signal: Signal, now: u64) -> Option<Alert> {
        self.score(subject, signal, 100, now)
    }

    fn behave(&mut self, subject: Subject, what: Observation, now: u64) -> Option<Alert> {
        let id = Identity {
            program: subject.program,
            device: subject.device,
            inode: subject.inode,
        };
        let excepted = self.exceptions.contains(&subject.program);
        if now >= self.pruned.saturating_add(PRUNE_SECONDS) {
            self.pruned = now;
            self.behaviour.prune(now);
        }
        let mut alert = None;
        for raised in self.behaviour.observe(id, what, now) {
            // An exception lowers the weight of a count over the limit its baseline allows and
            // of one over the hard ceiling, which keeps a share of its own; it never touches a
            // canary, which is scored in `touch` at full weight (T-23).
            let excused = excepted && raised.signal.excusable();
            let percent = match (raised.hard, excused) {
                (true, true) => EXCEPTION_HARD_PERCENT,
                (true, false) => 200,
                (false, true) => EXCEPTION_PERCENT,
                (false, false) => 100,
            };
            alert = alert.or(self.score(subject, raised.signal, percent, now));
        }
        alert
    }

    /// Adds `signal` at `percent` of its points for the program and, if it is in a tree, for the
    /// tree, and lets a crossing through the rate bound.
    fn score(&mut self, subject: Subject, signal: Signal, percent: u32, now: u64) -> Option<Alert> {
        let own = self.board.add_weighted(subject, signal, percent, now);
        // The tree's own score adds the same points, so programs that each stay under the
        // threshold but belong to one agent still cross it together (U1).
        let tree = subject.tree.and_then(|name| {
            let pseudo = Subject {
                program: name,
                device: 0,
                inode: 0,
                start_ticks: 0,
                tree: None,
            };
            self.board.add_weighted(pseudo, signal, percent, now)
        });
        let crossing = own.or(tree)?;
        let learning = self.learning(now);
        let admitted = self.limiter.admit(crossing, learning, now);
        let counter = if admitted.is_some() {
            &mut self.raised
        } else {
            &mut self.held_back
        };
        *counter = counter.saturating_add(1);
        admitted
    }

    /// Records that `subject` changed the path with hash `hash`: the change was allowed and is
    /// made, so a rollback knows who to credit it to (U3, M-49). A touch the policy refused is
    /// not a change and is never recorded here.
    pub fn changed(&mut self, subject: Subject, hash: &[u8; 32], now: u64) {
        self.ledger.record(subject.program, subject.tree, hash, now);
    }

    /// The path hashes `who` (a program or a tree) changed and the ones all others changed, at or
    /// after `since` (Unix seconds), with what the ledger's bounds dropped (U3).
    #[must_use]
    pub fn touched(&self, who: &[u8; 32], since: u64) -> Split {
        self.ledger.split(who, since)
    }

    /// What the guard counts.
    #[must_use]
    pub fn status(&self) -> Status {
        Status {
            canaries: u32::try_from(self.registry.len()).unwrap_or(u32::MAX),
            alerts: self.raised,
            suppressed: self.held_back,
            programs: u32::try_from(self.board.len()).unwrap_or(u32::MAX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who(n: u8) -> Subject {
        Subject {
            program: [n; 32],
            device: 1,
            inode: u64::from(n),
            start_ticks: 5,
            tree: None,
        }
    }

    fn watching() -> (Guard, [u8; 32]) {
        let mut guard = Guard::new();
        let hash = Guard::hash_of(b"proj/.env");
        guard.set_canaries(&[hash]);
        (guard, hash)
    }

    #[test]
    fn a_read_or_a_change_of_a_canary_alerts_at_once() {
        for (touch, signal) in [
            (Touch::Read, Signal::CanaryRead),
            (Touch::Write, Signal::CanaryChanged),
        ] {
            let (mut guard, hash) = watching();
            let alert = guard.touch(who(1), &hash, touch, 100).expect("an alert");
            assert_eq!(alert.crossing.signal, signal);
            assert!(alert.crossing.immediate);
            assert_eq!(guard.status().alerts, 1);
        }
    }

    #[test]
    fn a_change_that_was_made_enters_the_ledger_and_the_tree_is_credited() {
        let (mut guard, _) = watching();
        let mut subject = who(1);
        subject.tree = Some([9; 32]);
        let edited = Guard::hash_of(b"proj/a.txt");
        let read = Guard::hash_of(b"proj/b.txt");
        // A touch alone, a read and a look are no change, whatever the kind of the touch.
        guard.touch(subject, &edited, Touch::Write, 100);
        guard.touch(subject, &read, Touch::Read, 100);
        assert_eq!(guard.touched(&[1; 32], 0).own, Vec::<[u8; 32]>::new());
        guard.changed(subject, &edited, 100);
        assert_eq!(guard.touched(&[1; 32], 0).own, vec![edited]);
        assert_eq!(guard.touched(&[9; 32], 0).own, vec![edited]);
        assert_eq!(guard.touched(&[2; 32], 0).others, vec![edited]);
    }

    #[test]
    fn looking_scores_nothing_and_other_paths_score_nothing() {
        let (mut guard, hash) = watching();
        assert!(guard.touch(who(1), &hash, Touch::Look, 100).is_none());
        let other = Guard::hash_of(b"proj/main.rs");
        assert!(guard.touch(who(1), &other, Touch::Read, 100).is_none());
        assert!(guard.touch(who(1), &other, Touch::Write, 100).is_none());
        assert_eq!(
            guard.status(),
            Status {
                canaries: 1,
                ..Status::default()
            }
        );
    }

    #[test]
    fn an_indexer_is_not_excused() {
        // The guard has no list of programs to skip: a program that reads every file reads the
        // canary too, and the same score follows.
        let (mut guard, hash) = watching();
        assert!(guard.touch(who(9), &hash, Touch::Read, 100).is_some());
    }

    #[test]
    fn a_flood_is_counted_and_bounded() {
        let (mut guard, hash) = watching();
        let mut alerts = 0;
        for n in 0..=255_u8 {
            if guard.touch(who(n), &hash, Touch::Read, 100).is_some() {
                alerts += 1;
            }
        }
        let status = guard.status();
        assert_eq!(alerts, crate::alert::BURST, "the burst, and no more");
        assert_eq!(status.alerts, u64::from(crate::alert::BURST));
        assert_eq!(status.alerts + status.suppressed, 256);
    }

    #[test]
    fn the_guard_watches_exactly_its_cap_and_not_one_more() {
        use crate::registry::MAX_WATCHED;
        let hashes: Vec<[u8; 32]> = (0..=MAX_WATCHED)
            .map(|n| Guard::hash_of(format!("d/{n}").as_bytes()))
            .collect();
        let mut guard = Guard::new();
        guard.set_canaries(&hashes[..MAX_WATCHED]);
        assert_eq!(guard.status().canaries as usize, MAX_WATCHED);
        guard.set_canaries(&hashes);
        assert_eq!(guard.status().canaries as usize, MAX_WATCHED, "one above");
        assert!(guard.touch(who(1), &hashes[0], Touch::Read, 100).is_some());
        assert!(
            guard
                .touch(who(2), &hashes[MAX_WATCHED], Touch::Read, 100)
                .is_none(),
            "the canary past the cap is not watched"
        );
    }

    #[test]
    fn a_new_set_replaces_the_old_one() {
        let (mut guard, hash) = watching();
        guard.set_canaries(&[]);
        assert!(guard.touch(who(1), &hash, Touch::Read, 100).is_none());
        assert_eq!(guard.status().canaries, 0);
    }

    fn ransom_window(guard: &mut Guard, subject: Subject, now: u64) -> Option<Alert> {
        let mut last = None;
        let stats = BlockStats { blocks: 1, high: 1 };
        for n in 0..70 {
            last = guard
                .touch(
                    subject,
                    &Guard::hash_of(format!("f{n}").as_bytes()),
                    Touch::Rename,
                    now,
                )
                .or(last);
            last = guard
                .touch(
                    subject,
                    &Guard::hash_of(format!("g{n}").as_bytes()),
                    Touch::Remove,
                    now,
                )
                .or(last);
            last = guard.data(subject, stats, n % 10 == 0, now).or(last);
        }
        last
    }

    #[test]
    fn a_window_of_renames_removals_and_noise_alerts_from_the_sum_of_signals() {
        let mut guard = Guard::new();
        guard.set_learning(Some(0));
        let alert = ransom_window(&mut guard, who(1), 100 * 86_400).expect("an alert");
        assert!(
            !alert.crossing.immediate,
            "a behaviour signal alone is not level 3"
        );
        assert!(alert.crossing.score >= 100);
        // One signal alone is nothing.
        let mut calm = Guard::new();
        calm.set_learning(Some(0));
        for n in 0..40 {
            let hash = Guard::hash_of(format!("r{n}").as_bytes());
            assert!(
                calm.touch(who(2), &hash, Touch::Remove, 100 * 86_400)
                    .is_none()
            );
        }
    }

    #[test]
    fn learning_mode_marks_behaviour_alerts_and_never_a_canary_alert() {
        let start = 1_000_000;
        let mut guard = Guard::new();
        guard.set_learning(Some(start));
        let canary = Guard::hash_of(b"proj/.env");
        guard.set_canaries(&[canary]);
        assert!(guard.learning(start + LEARNING_SECONDS - 1));
        assert!(
            !guard.learning(start + LEARNING_SECONDS),
            "exactly seven days"
        );
        let behaviour = ransom_window(&mut guard, who(1), start + 10).expect("alert");
        assert!(
            behaviour.learning && !behaviour.escalates(),
            "alert only while learning"
        );
        let read = guard
            .touch(who(2), &canary, Touch::Read, start + 10)
            .expect("alert");
        assert!(
            !read.learning && read.escalates(),
            "a canary still acts in learning mode"
        );
        let later =
            ransom_window(&mut guard, who(3), start + LEARNING_SECONDS + 10).expect("alert");
        assert!(!later.learning && later.escalates());
    }

    #[test]
    fn the_signals_of_an_agent_tree_alert_at_once_in_learning_mode() {
        let mut guard = Guard::new();
        guard.set_learning(Some(100));
        let tree = Some([7; 32]);
        let mut alert = None;
        for _ in 0..3 {
            alert = guard
                .signal(Subject { tree, ..who(1) }, Signal::SteeringWrite, 200)
                .or(alert);
        }
        let alert = alert.expect("three steering writes cross the score");
        assert!(guard.learning(200));
        assert!(!alert.learning && alert.escalates(), "M-117: never marked");
    }

    #[test]
    fn no_recorded_start_is_learning_mode() {
        let guard = Guard::new();
        assert!(guard.learning(10_000_000_000));
        assert_eq!(guard.learning_started(), None);
    }

    #[test]
    fn an_exception_lowers_the_weight_and_never_excuses_a_canary() {
        let mut guard = Guard::new();
        guard.set_learning(Some(0));
        let canary = Guard::hash_of(b"proj/.env");
        guard.set_canaries(&[canary]);
        guard.set_exceptions(&[who(1).program]);
        assert!(
            ransom_window(&mut guard, who(1), 100 * 86_400).is_none(),
            "a noisy tool with an exception"
        );
        assert!(
            ransom_window(&mut guard, who(2), 100 * 86_400).is_some(),
            "the same window without"
        );
        let read = guard
            .touch(who(1), &canary, Touch::Read, 100 * 86_400)
            .expect("alert");
        assert!(
            read.crossing.score >= 200,
            "full weight for a canary: {}",
            read.crossing.score
        );
        // A tool with an exception that goes over every hard ceiling for long enough still
        // alerts: the exception lowers a weight and does not silence the ceiling.
        let storm = |guard: &mut Guard, minutes: u64| {
            let mut got = None;
            for minute in 0..minutes {
                let now = 100 * 86_400 + minute * 60;
                for n in 0..3000_u32 {
                    let h = Guard::hash_of(&n.to_be_bytes());
                    got = guard.touch(who(1), &h, Touch::Remove, now).or(got);
                    got = guard
                        .data(who(1), BlockStats { blocks: 1, high: 1 }, true, now)
                        .or(got);
                }
            }
            got
        };
        let mut hard = Guard::new();
        hard.set_learning(Some(0));
        hard.set_exceptions(&[who(1).program]);
        assert!(storm(&mut hard, 20).is_some(), "not silenced");
        let mut plain = Guard::new();
        plain.set_learning(Some(0));
        assert!(storm(&mut plain, 1).is_some(), "at once without");
    }

    #[test]
    fn a_build_tool_with_an_exception_stays_quiet_at_a_high_but_plausible_rate() {
        // 5,000 reads and 2,500 writes a minute for three minutes: over every soft limit and the
        // reads' and writes' hard ceilings, as a build of a large project can be.
        let run = |excepted: bool| {
            let mut guard = Guard::new();
            guard.set_learning(Some(0));
            if excepted {
                guard.set_exceptions(&[who(1).program]);
            }
            let hash = Guard::hash_of(b"proj/src/lib.rs");
            let mut got = None;
            for minute in 0..3_u64 {
                let now = 100 * 86_400 + minute * 60;
                for _ in 0..5000 {
                    got = guard.touch(who(1), &hash, Touch::Read, now).or(got);
                }
                for _ in 0..2500 {
                    got = guard.touch(who(1), &hash, Touch::Write, now).or(got);
                }
            }
            got
        };
        assert!(run(true).is_none(), "the tool with an exception is quiet");
        assert!(run(false).is_some(), "the same rate without one alerts");
    }

    #[test]
    fn baselines_unseen_for_thirty_days_are_forgotten_by_the_guard_itself() {
        use crate::behaviour::{RETENTION_SECONDS, WINDOW_SECONDS};
        let mut guard = Guard::new();
        let hash = Guard::hash_of(b"f");
        guard.touch(who(1), &hash, Touch::Read, 1000);
        assert_eq!(guard.behaviour.len(), 1);
        let later = 1000 + RETENTION_SECONDS + PRUNE_SECONDS + WINDOW_SECONDS;
        guard.touch(who(2), &hash, Touch::Read, later);
        assert_eq!(
            guard.behaviour.len(),
            1,
            "only the program just seen is left"
        );
    }

    #[test]
    fn exceptions_are_bounded() {
        let mut guard = Guard::new();
        let all: Vec<[u8; 32]> = (0..=u8::try_from(MAX_EXCEPTIONS).expect("32"))
            .map(|n| [n + 1; 32])
            .collect();
        guard.set_exceptions(&all[..MAX_EXCEPTIONS]);
        assert_eq!(guard.exceptions(), MAX_EXCEPTIONS);
        guard.set_exceptions(&all);
        assert_eq!(guard.exceptions(), MAX_EXCEPTIONS, "one above");
        guard.set_exceptions(&[]);
        assert_eq!(guard.exceptions(), 0);
    }

    #[test]
    fn programs_of_one_agent_tree_add_up_and_the_tree_is_named() {
        let mut guard = Guard::new();
        guard.set_learning(Some(0));
        let tree = Some([7; 32]);
        let mut alert = None;
        for n in 1..=12_u8 {
            let member = Subject { tree, ..who(n) };
            alert = guard
                .signal(member, Signal::LockfileWrite, 100 * 86_400)
                .or(alert);
        }
        let alert = alert.expect("twelve programs of one tree together cross the score");
        assert_eq!(
            alert.crossing.subject.program, [7; 32],
            "the alert names the tree"
        );
        // Twelve unrelated programs do not.
        let mut other = Guard::new();
        assert!((1..=12_u8).all(|n| {
            other
                .signal(who(n), Signal::LockfileWrite, 100 * 86_400)
                .is_none()
        }));
    }

    #[test]
    fn telemetry_under_the_floors_scores_nothing_and_a_flood_alerts_by_program_identity() {
        let mut guard = Guard::new();
        let quiet = ProcessCounts {
            opens: 20_000,
            renames: 100,
            removals: 100,
            spawns: 100,
        };
        assert!(guard.telemetry(who(1), quiet, 100).is_none());
        assert_eq!(
            guard.status().programs,
            0,
            "a build's counts leave no score"
        );
        let flood = ProcessCounts {
            opens: 700_000,
            renames: 40_000,
            removals: 40_000,
            spawns: 0,
        };
        let alert = guard.telemetry(who(2), flood, 100).expect("a flood alerts");
        assert_eq!(alert.crossing.subject, who(2));
        assert!(
            !alert.crossing.immediate,
            "telemetry is context, not level 3"
        );
        // Another program with the same counts is another score: the identity is the file.
        assert!(guard.telemetry(who(3), flood, 101).is_some());
    }

    /// Any process can make these counts, so they never escalate and never add to the score
    /// that the vault's own behaviour reads (T-75, M-155).
    #[test]
    fn a_telemetry_flood_is_context_that_never_escalates_and_adds_to_no_other_score() {
        let mut guard = Guard::new();
        let flood = ProcessCounts {
            opens: 700_000,
            renames: 40_000,
            removals: 40_000,
            spawns: 0,
        };
        let mut seen = 0;
        for minute in 0..10 {
            if let Some(alert) = guard.telemetry(who(7), flood, 100 + minute * 60) {
                seen += 1;
                assert!(alert.context && !alert.escalates(), "context only");
            }
        }
        assert!(seen >= 1, "the flood is still told");
        // The score that the playbook reads has nothing of it.
        assert_eq!(guard.board.score(&who(7), 700), 0);
        assert!(guard.board.is_empty());
    }

    #[test]
    fn telemetry_in_learning_mode_is_marked() {
        let mut guard = Guard::new();
        guard.set_learning(Some(50));
        let flood = ProcessCounts {
            opens: 700_000,
            renames: 40_000,
            removals: 40_000,
            spawns: 0,
        };
        let alert = guard.telemetry(who(2), flood, 100).expect("alert");
        assert!(alert.learning && !alert.escalates());
    }

    /// The forks and execs of a program reach its context score by its identity (O6, M-155):
    /// a build under the floor leaves nothing, a program past it alerts once the flood lasts,
    /// as context that never escalates, and the same count by another file is another score.
    #[test]
    fn spawns_are_context_by_program_identity_under_a_floor_and_a_cap() {
        use crate::behaviour::Metric;
        let (floor, _, ceiling) = Metric::ProcSpawns.limits();
        assert!(
            ceiling < 4_096,
            "the helper reads 4,096 events a pass: a higher ceiling is never reached"
        );
        let mut guard = Guard::new();
        let under = ProcessCounts {
            spawns: floor,
            ..ProcessCounts::default()
        };
        assert!(guard.telemetry(who(1), under, 100).is_none());
        assert_eq!(guard.status().programs, 0, "a busy build leaves no score");
        let over = ProcessCounts {
            spawns: ceiling + 1,
            ..ProcessCounts::default()
        };
        let alerts: Vec<_> = (0..12)
            .filter_map(|minute| guard.telemetry(who(2), over, 100 + minute * 60))
            .collect();
        assert!(!alerts.is_empty(), "a fork flood that lasts alerts");
        for alert in &alerts {
            assert!(alert.context && !alert.escalates(), "context only");
            assert_eq!(alert.crossing.signal, Signal::MassSpawns);
            assert_eq!(alert.crossing.subject, who(2), "by the program's identity");
        }
        // The same count by another file is its own score and starts from nothing.
        assert!(guard.telemetry(who(3), over, 100).is_none());
    }
}

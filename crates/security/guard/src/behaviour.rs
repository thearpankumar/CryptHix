//! Per-program behaviour baselines (A7): how many reads, writes, renames, removals and
//! high-entropy blocks a program makes in a minute, what is normal for it, and when a minute is
//! far outside that (T-48, T-23).
//!
//! A program is its executable's device, inode and content hash, never its name or a process
//! (M-2). The numbers are kept in memory only and are bounded: at most [`MAX_IDENTITIES`]
//! programs, each forgotten after [`RETENTION_SECONDS`] without a touch (M-49). Nothing here is
//! written anywhere, so a baseline is never in plaintext on disk; a restart starts them again.
//!
//! A baseline can only raise a limit so far. Each window adds to it at most what its own value
//! allows to grow (so a program that ramps up is not learned at once), the limit never goes below
//! the metric's floor, and a hard ceiling for each metric holds whatever the baseline says: a
//! slow attacker cannot train it away (T-23).

use std::collections::HashMap;

use crate::signal::Signal;

/// Seconds in one window.
pub const WINDOW_SECONDS: u64 = 60;
/// The most programs whose baseline is kept.
pub const MAX_IDENTITIES: usize = 16_384;
/// How many of the least recently seen programs go at once when the table is full.
pub const EVICT_BATCH: usize = MAX_IDENTITIES / 16;
/// Seconds without a touch after which a program's baseline is dropped (30 days, M-49).
pub const RETENTION_SECONDS: u64 = 30 * 24 * 3600;
/// Windows with activity after which a baseline counts as settled and may raise a limit.
pub const SETTLE_WINDOWS: u32 = 5;
/// How many times a settled baseline is multiplied for the limit.
pub const MULTIPLE: u32 = 4;

/// A program by its executable's file and content.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Identity {
    /// Hash of the executable's content.
    pub program: [u8; 32],
    /// Device of the executable's file.
    pub device: u64,
    /// Inode of the executable's file.
    pub inode: u64,
}

/// What a program did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Observation {
    /// A read request.
    Read,
    /// A write request (a count only: what it held is [`Observation::Data`]).
    Write,
    /// What a write held: how many blocks were high-entropy, and whether it changed the file's
    /// first bytes from a known format to high-entropy data. It adds to no write count, so a
    /// write is counted once.
    Data {
        /// High-entropy blocks.
        high: u32,
        /// A format change.
        magic_changed: bool,
    },
    /// A rename.
    Rename,
    /// A removal.
    Remove,
    /// What the kernel's telemetry counted for a program and its tree in an interval (O6,
    /// M-155): opens, renames and removals anywhere on the machine, not only in the vault.
    Process {
        /// Files opened.
        opens: u32,
        /// Renames.
        renames: u32,
        /// Removals.
        removals: u32,
        /// Processes started and programs run by the program's own processes (forks and
        /// execs).
        spawns: u32,
    },
}

/// A metric that has a limit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Metric {
    /// Read requests.
    Reads,
    /// Write requests.
    Writes,
    /// Renames.
    Renames,
    /// Removals.
    Removals,
    /// High-entropy blocks written.
    HighBlocks,
    /// Files whose format changed.
    FormatChanges,
    /// Files opened by a program and its tree anywhere on the machine, as the kernel's telemetry
    /// counts them (O6, M-155): context for the guard, with floors far above the vault's own.
    ProcOpens,
    /// Renames by a program and its tree anywhere on the machine (O6).
    ProcRenames,
    /// Removals by a program and its tree anywhere on the machine (O6).
    ProcRemovals,
    /// Processes started and programs run (forks and execs) by a program's own processes (O6).
    ProcSpawns,
}

impl Metric {
    /// Every metric.
    pub const ALL: [Self; 10] = [
        Self::Reads,
        Self::Writes,
        Self::Renames,
        Self::Removals,
        Self::HighBlocks,
        Self::FormatChanges,
        Self::ProcOpens,
        Self::ProcRenames,
        Self::ProcRemovals,
        Self::ProcSpawns,
    ];

    /// The limit a window may reach with no baseline, the multiple of a settled baseline that is
    /// allowed (0: none, the floor is the limit) and the hard ceiling no baseline can raise.
    #[must_use]
    pub const fn limits(self) -> (u32, u32, u32) {
        match self {
            Self::Reads => (300, MULTIPLE, 3000),
            Self::Writes => (200, MULTIPLE, 2000),
            Self::Renames | Self::Removals => (30, MULTIPLE, 300),
            Self::HighBlocks => (64, MULTIPLE, 2048),
            Self::FormatChanges => (3, 0, 50),
            Self::ProcOpens => (30_000, MULTIPLE, 600_000),
            Self::ProcRenames | Self::ProcRemovals => (3_000, MULTIPLE, 30_000),
            // The helper reads at most 4,096 events a pass, so a count cannot pass that: the
            // ceiling is the cap, and a build that starts a process for each file stays under
            // the floor.
            Self::ProcSpawns => (2_000, MULTIPLE, 4_000),
        }
    }

    /// The signal a window over the limit raises.
    #[must_use]
    pub const fn signal(self) -> Signal {
        match self {
            Self::Reads | Self::ProcOpens => Signal::MassReads,
            Self::Writes => Signal::MassWrites,
            Self::Renames | Self::ProcRenames => Signal::MassRenames,
            Self::Removals | Self::ProcRemovals => Signal::MassDeletes,
            Self::ProcSpawns => Signal::MassSpawns,
            Self::HighBlocks => Signal::EntropyRewrite,
            Self::FormatChanges => Signal::MagicChange,
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// A window that went over a limit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Raised {
    /// The signal.
    pub signal: Signal,
    /// Whether the count is over the hard ceiling, not only over the limit.
    pub hard: bool,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    window: u64,
    current: [u32; Metric::ALL.len()],
    base: [u32; Metric::ALL.len()],
    settled: u32,
    raised: u16,
    hard: u16,
    last_seen: u64,
}

impl Entry {
    fn new(window: u64, now: u64) -> Self {
        Self {
            window,
            current: [0; Metric::ALL.len()],
            base: [0; Metric::ALL.len()],
            settled: 0,
            raised: 0,
            hard: 0,
            last_seen: now,
        }
    }

    /// Closes the windows before `window`: the baseline takes a bounded share of each.
    fn roll(&mut self, window: u64) {
        // A clock that went back stays in the window it was in, so nothing is raised twice.
        if window <= self.window {
            return;
        }
        let gap = window - self.window;
        let active = self.current.iter().any(|c| *c > 0);
        for step in 0..gap.min(16) {
            for metric in Metric::ALL {
                let i = metric.index();
                let (floor, _, _) = metric.limits();
                let taken = if step == 0 { self.current[i] } else { 0 };
                // At most what the baseline allows to grow: a ramp is not learned at once.
                let bound = self.base[i].saturating_mul(2).saturating_add(floor / 4);
                let share = taken.min(bound);
                // Three parts old, one part new; a quiet window rounds down so a program that
                // stopped reaches zero.
                let sum = self.base[i].saturating_mul(3).saturating_add(share);
                self.base[i] = if share == 0 { sum / 4 } else { sum.div_ceil(4) };
            }
        }
        if active {
            self.settled = self.settled.saturating_add(1);
        }
        self.current = [0; Metric::ALL.len()];
        self.raised = 0;
        self.hard = 0;
        self.window = window;
    }

    fn add(&mut self, metric: Metric, add: u32) -> Vec<Raised> {
        let i = metric.index();
        self.current[i] = self.current[i].saturating_add(add);
        let (floor, multiple, hard) = metric.limits();
        let learned = if self.settled >= SETTLE_WINDOWS {
            self.base[i].saturating_mul(multiple)
        } else {
            0
        };
        let limit = floor.max(learned).min(hard);
        let bit = 1_u16 << i;
        let mut out = Vec::new();
        if self.current[i] > limit && self.raised & bit == 0 {
            self.raised |= bit;
            out.push(Raised {
                signal: metric.signal(),
                hard: false,
            });
        }
        if self.current[i] > hard && self.hard & bit == 0 {
            self.hard |= bit;
            out.push(Raised {
                signal: metric.signal(),
                hard: true,
            });
        }
        out
    }
}

/// The baselines of one vault's programs.
#[derive(Default, Debug)]
pub struct Behaviour {
    entries: HashMap<Identity, Entry>,
}

impl Behaviour {
    /// No program known.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Counts one thing `id` did at `now` (Unix seconds) and says which limits the window is now
    /// over; each limit is raised once for a window (once more when the hard ceiling is passed).
    pub fn observe(&mut self, id: Identity, what: Observation, now: u64) -> Vec<Raised> {
        if self.entries.len() >= MAX_IDENTITIES && !self.entries.contains_key(&id) {
            self.evict();
        }
        let entry = self
            .entries
            .entry(id)
            .or_insert_with(|| Entry::new(now / WINDOW_SECONDS, now));
        entry.roll(now / WINDOW_SECONDS);
        entry.last_seen = entry.last_seen.max(now);
        // The count each metric gains, in the order of `Metric::ALL`.
        let adds: [u32; Metric::ALL.len()] = match what {
            Observation::Read => [1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            Observation::Write => [0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            Observation::Data {
                high,
                magic_changed,
            } => [0, 0, 0, 0, high, u32::from(magic_changed), 0, 0, 0, 0],
            Observation::Rename => [0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            Observation::Remove => [0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            Observation::Process {
                opens,
                renames,
                removals,
                spawns,
            } => [0, 0, 0, 0, 0, 0, opens, renames, removals, spawns],
        };
        let mut out = Vec::new();
        for (metric, add) in Metric::ALL.into_iter().zip(adds) {
            if add > 0 {
                out.extend(entry.add(metric, add));
            }
        }
        out
    }

    /// Drops the [`EVICT_BATCH`] programs touched longest ago, in one pass over the table, so a
    /// flood of new programs at the cap costs one scan for every batch and not one for each.
    fn evict(&mut self) {
        let mut seen: Vec<(u64, Identity)> = self
            .entries
            .iter()
            .map(|(id, e)| (e.last_seen, *id))
            .collect();
        let take = EVICT_BATCH.min(seen.len());
        if take == 0 {
            return;
        }
        seen.select_nth_unstable_by_key(take - 1, |(at, _)| *at);
        for (_, id) in &seen[..take] {
            self.entries.remove(id);
        }
    }

    /// Drops the programs not touched for [`RETENTION_SECONDS`] (M-49).
    pub fn prune(&mut self, now: u64) {
        self.entries
            .retain(|_, e| now < e.last_seen.saturating_add(RETENTION_SECONDS));
    }

    /// How many programs are kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The baseline of `metric` for `id`: windows per minute, or `None` for an unknown program.
    #[must_use]
    pub fn baseline(&self, id: &Identity, metric: Metric) -> Option<u32> {
        self.entries.get(id).map(|e| e.base[metric.index()])
    }

    /// Whether the baseline of `id` has settled.
    #[must_use]
    pub fn settled(&self, id: &Identity) -> bool {
        self.entries
            .get(id)
            .is_some_and(|e| e.settled >= SETTLE_WINDOWS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Identity {
        Identity {
            program: [n; 32],
            device: 1,
            inode: u64::from(n),
        }
    }

    const W: u64 = WINDOW_SECONDS;

    fn reads(b: &mut Behaviour, who: Identity, count: u32, at: u64) -> Vec<Raised> {
        let mut out = Vec::new();
        for _ in 0..count {
            out.extend(b.observe(who, Observation::Read, at));
        }
        out
    }

    fn write(high: u32) -> Observation {
        Observation::Data {
            high,
            magic_changed: false,
        }
    }

    #[test]
    fn reads_at_the_floor_are_quiet_and_one_more_raises_once_per_window() {
        let (floor, _, _) = Metric::Reads.limits();
        let mut b = Behaviour::new();
        assert!(
            reads(&mut b, id(1), floor, 1000).is_empty(),
            "exactly the floor"
        );
        let over = reads(&mut b, id(1), 50, 1000);
        assert_eq!(
            over,
            vec![Raised {
                signal: Signal::MassReads,
                hard: false
            }],
            "once"
        );
        // The next window is a new chance.
        let next = reads(&mut b, id(1), floor + 1, 1000 + W);
        assert_eq!(next.len(), 1);
    }

    #[test]
    fn a_program_whose_normal_is_high_settles_and_a_stranger_at_that_rate_does_not() {
        let mut b = Behaviour::new();
        let mut raised_in_window = Vec::new();
        for n in 0..40_u64 {
            raised_in_window.push(reads(&mut b, id(1), 900, 1000 + n * W).len());
        }
        assert!(b.settled(&id(1)));
        assert!(
            raised_in_window[30..].iter().all(|r| *r == 0),
            "a settled build tool is quiet at its own rate: {raised_in_window:?}"
        );
        assert_eq!(
            reads(&mut b, id(2), 900, 1000 + 40 * W).len(),
            1,
            "a stranger is not"
        );
        // The same program at 5 times its normal is over its limit again.
        assert_eq!(
            reads(&mut b, id(1), 4500, 1000 + 41 * W).len(),
            2,
            "limit and hard ceiling"
        );
    }

    #[test]
    fn the_hard_ceiling_holds_whatever_the_baseline_is() {
        let (_, _, hard) = Metric::Reads.limits();
        let mut b = Behaviour::new();
        // A ramp that tries to teach the baseline: always just under four times its own value.
        let mut count = 100_u32;
        let mut first_hard = None;
        for n in 0..200_u64 {
            let raised = reads(&mut b, id(1), count, 1000 + n * W);
            if raised.iter().any(|r| r.hard) {
                first_hard = Some(count);
                break;
            }
            let base = b.baseline(&id(1), Metric::Reads).unwrap_or(0);
            count = (count + 1).max(base * 3 + base / 2).min(hard + 500);
        }
        assert!(
            first_hard.is_some_and(|c| c > hard),
            "the ramp is stopped at the ceiling"
        );
        assert!(
            b.baseline(&id(1), Metric::Reads).unwrap_or(0) < hard,
            "the baseline did not follow the ramp past the ceiling"
        );
    }

    #[test]
    fn a_baseline_grows_by_a_bounded_step_for_each_window() {
        let mut b = Behaviour::new();
        reads(&mut b, id(1), 10, 1000);
        reads(&mut b, id(1), 1, 1000 + W); // closes the first window
        let first = b.baseline(&id(1), Metric::Reads).expect("known");
        assert!(first <= 10);
        reads(&mut b, id(1), 3000, 1000 + W);
        reads(&mut b, id(1), 1, 1000 + 2 * W);
        let second = b.baseline(&id(1), Metric::Reads).expect("known");
        let (floor, _, _) = Metric::Reads.limits();
        assert!(
            second <= first * 2 + floor,
            "a window of 3000 reads moved the baseline from {first} to {second}"
        );
    }

    #[test]
    fn writes_renames_removals_and_entropy_each_have_their_own_limit() {
        let mut b = Behaviour::new();
        for _ in 0..=Metric::Renames.limits().0 {
            assert!(b.observe(id(1), Observation::Rename, 5000).len() <= 1);
        }
        let got: Vec<Signal> = (0..=Metric::Removals.limits().0)
            .flat_map(|_| b.observe(id(2), Observation::Remove, 5000))
            .map(|r| r.signal)
            .collect();
        assert_eq!(got, [Signal::MassDeletes]);
        let got: Vec<Signal> = (0..=Metric::Writes.limits().0)
            .flat_map(|_| b.observe(id(3), Observation::Write, 5000))
            .map(|r| r.signal)
            .collect();
        assert_eq!(got, [Signal::MassWrites]);
        // High-entropy blocks: 64 are fine, the 65th is over, in as many writes as it takes.
        let mut seen = Vec::new();
        for _ in 0..65 {
            seen.extend(b.observe(id(4), write(1), 5000));
        }
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].signal, Signal::EntropyRewrite);
    }

    #[test]
    fn a_few_high_entropy_blocks_among_many_plain_ones_do_not_raise() {
        let mut b = Behaviour::new();
        let raised: usize = (0..10)
            .map(|_| b.observe(id(1), write(1), 5000).len())
            .sum();
        assert_eq!(raised, 0, "ten writes with one random block each");
    }

    #[test]
    fn format_changes_raise_from_the_third_file() {
        let change = Observation::Data {
            high: 0,
            magic_changed: true,
        };
        let mut b = Behaviour::new();
        assert!(b.observe(id(1), change, 5000).is_empty(), "the first file");
        assert!(b.observe(id(1), change, 5000).is_empty(), "the second file");
        assert!(
            b.observe(id(1), change, 5000).is_empty(),
            "the floor is three"
        );
        let fourth = b.observe(id(1), change, 5000);
        assert_eq!(
            fourth.iter().map(|r| r.signal).collect::<Vec<_>>(),
            [Signal::MagicChange]
        );
    }

    #[test]
    fn a_program_is_its_file_and_content_not_its_process() {
        let mut b = Behaviour::new();
        reads(&mut b, id(1), 300, 1000);
        // Another process of the same program, later in the same window: the same count.
        assert_eq!(reads(&mut b, id(1), 1, 1000).len(), 1);
        let copy = Identity { inode: 99, ..id(1) };
        assert!(
            reads(&mut b, copy, 1, 1000).is_empty(),
            "a copy is another program"
        );
    }

    #[test]
    fn the_number_of_programs_is_bounded_and_the_least_recent_goes_first() {
        let mut b = Behaviour::new();
        for n in 0..MAX_IDENTITIES as u64 {
            b.observe(Identity { inode: n, ..id(1) }, Observation::Read, 1000 + n);
        }
        assert_eq!(b.len(), MAX_IDENTITIES, "exactly the cap");
        b.observe(
            Identity {
                inode: 999_999,
                ..id(1)
            },
            Observation::Read,
            1000 + MAX_IDENTITIES as u64,
        );
        assert_eq!(
            b.len(),
            MAX_IDENTITIES - EVICT_BATCH + 1,
            "one more evicts a batch of the oldest and adds itself"
        );
        let last_gone = u64::try_from(EVICT_BATCH).expect("small") - 1;
        for gone in [0, last_gone] {
            assert!(
                b.baseline(
                    &Identity {
                        inode: gone,
                        ..id(1)
                    },
                    Metric::Reads
                )
                .is_none(),
                "oldest gone: {gone}"
            );
        }
        assert!(
            b.baseline(
                &Identity {
                    inode: last_gone + 1,
                    ..id(1)
                },
                Metric::Reads
            )
            .is_some(),
            "the next oldest stays"
        );
    }

    #[test]
    fn a_baseline_is_forgotten_after_the_retention() {
        let mut b = Behaviour::new();
        b.observe(id(1), Observation::Read, 1000);
        b.observe(id(2), Observation::Read, 1000 + RETENTION_SECONDS);
        b.prune(1000 + RETENTION_SECONDS - 1);
        assert_eq!(b.len(), 2, "one second short of the retention");
        b.prune(1000 + RETENTION_SECONDS);
        assert_eq!(b.len(), 1);
        assert!(b.baseline(&id(1), Metric::Reads).is_none());
    }

    #[test]
    fn a_clock_that_goes_back_neither_panics_nor_re_arms_a_window() {
        let mut b = Behaviour::new();
        let (floor, _, _) = Metric::Reads.limits();
        assert_eq!(reads(&mut b, id(1), floor + 1, 100_000).len(), 1);
        assert!(
            reads(&mut b, id(1), 10, 5).is_empty(),
            "same window, already raised"
        );
    }

    fn none() -> Vec<Raised> {
        Vec::new()
    }

    fn proc(opens: u32, renames: u32, removals: u32) -> Observation {
        Observation::Process {
            opens,
            renames,
            removals,
            spawns: 0,
        }
    }

    /// The forks and execs of the telemetry are a metric of their own, with a floor a build
    /// stays under and a ceiling that one pass of the helper can reach (O6).
    #[test]
    fn spawns_are_a_metric_of_their_own() {
        let mut b = Behaviour::new();
        let (floor, _, hard) = Metric::ProcSpawns.limits();
        let spawn = |n| Observation::Process {
            opens: 0,
            renames: 0,
            removals: 0,
            spawns: n,
        };
        assert_eq!(b.observe(id(6), spawn(floor), 100), none(), "at the floor");
        assert_eq!(
            b.observe(id(6), spawn(1), 100),
            [Raised {
                signal: Signal::MassSpawns,
                hard: false
            }]
        );
        assert!(b.observe(id(6), spawn(hard), 101).iter().any(|r| r.hard));
        // Not the vault's own counts: none of the other metrics moved.
        assert_eq!(b.baseline(&id(6), Metric::Reads), Some(0));
    }

    /// What the machine's telemetry counts has floors far above the vault's own: a build that
    /// opens thousands of files a minute raises nothing, and a program past the floor raises the
    /// signal of its kind once for the window (O6, M-155).
    #[test]
    fn process_counts_raise_their_signal_once_past_a_high_floor() {
        let mut b = Behaviour::new();
        let (floor, _, hard) = Metric::ProcOpens.limits();
        assert!(floor >= 10_000, "a build opens thousands of files: {floor}");
        assert_eq!(
            b.observe(id(1), proc(floor, 0, 0), 100),
            none(),
            "at the floor"
        );
        let raised = b.observe(id(1), proc(1, 0, 0), 100);
        assert_eq!(
            raised,
            [Raised {
                signal: Signal::MassReads,
                hard: false
            }]
        );
        assert_eq!(
            b.observe(id(1), proc(1, 0, 0), 101),
            none(),
            "once for a window"
        );
        let hard_raise = b.observe(id(1), proc(hard, 0, 0), 102);
        assert!(
            hard_raise.iter().any(|r| r.hard),
            "the ceiling raises again"
        );
    }

    #[test]
    fn renames_and_removals_of_the_telemetry_are_metrics_of_their_own() {
        let mut b = Behaviour::new();
        let (floor, _, _) = Metric::ProcRenames.limits();
        let raised = b.observe(id(2), proc(0, floor + 1, floor + 1), 100);
        let signals: Vec<Signal> = raised.iter().map(|r| r.signal).collect();
        assert!(signals.contains(&Signal::MassRenames) && signals.contains(&Signal::MassDeletes));
        // The vault's own count of renames is not the machine's: 31 renames through the mount
        // raise at the vault's floor of 30, and the telemetry's floor is not touched by them.
        let mut vault = Behaviour::new();
        for _ in 0..31 {
            vault.observe(id(3), Observation::Rename, 100);
        }
        assert_eq!(vault.observe(id(3), proc(0, 1, 0), 100), none());
    }

    #[test]
    fn a_program_is_still_its_file_for_the_telemetry_and_not_a_name() {
        let mut b = Behaviour::new();
        let (floor, _, _) = Metric::ProcOpens.limits();
        b.observe(id(4), proc(floor, 0, 0), 100);
        // The same count by another program (another hash) starts its own window.
        assert_eq!(b.observe(id(5), proc(floor, 0, 0), 100), none());
        assert_eq!(b.len(), 2);
    }
}

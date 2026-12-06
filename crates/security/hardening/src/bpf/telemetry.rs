//! Process context for the guard (O6, M-155): what the telemetry programs write to the ring
//! buffer and the rate table, and the bounded model the root helper keeps of it.
//!
//! The kernel side counts, for each process, its opens, renames and removals, and writes one
//! event to a ring buffer for each exec, fork and exit. Nothing here names a program by its
//! name: a program is its executable's device and inode (the hash is added by the daemon, which
//! reads the file). Everything is bounded: the ring has a fixed size and counts what it could
//! not take, the table of processes, the number of programs in a snapshot and the number of
//! events read in one tick have caps, and each cap that cuts something counts what it cut.

use std::collections::HashMap;

use super::layout::FileKey;

/// The size of `struct tele_event` in `bpf/guard.h`.
pub const EVENT_SIZE: usize = 56;
/// The size of `struct tele_rates` in `bpf/guard.h`.
pub const RATES_SIZE: usize = 48;
/// An exec event: the process starts a new program; the counts are those of the old image.
pub const EVENT_EXEC: u32 = 1;
/// A fork event: a new process (never a thread) of `ptgid`.
pub const EVENT_FORK: u32 = 2;
/// An exit event: the counts are the process's last.
pub const EVENT_EXIT: u32 = 3;
/// The most processes the model follows; the least recently seen go first and are counted.
pub const MAX_PROCESSES: usize = 4096;
/// The most events one tick reads: the CPU bound of the reader. The rest stay in the ring.
pub const MAX_EVENTS_PER_TICK: usize = 4096;
/// The most programs one snapshot names; the rest are folded into `folded`.
pub const MAX_PROGRAMS: usize = 64;
/// The most ancestors that are credited with a process's counts.
pub const MAX_DEPTH: usize = 16;

/// Opens, renames and removals.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Counts {
    /// Files opened.
    pub opens: u32,
    /// Renames.
    pub renames: u32,
    /// Removals.
    pub unlinks: u32,
}

impl Counts {
    /// What was added since `before`: a counter that went down was reset by an exec and starts
    /// again from zero, so the whole of it is new.
    #[must_use]
    pub const fn since(self, before: Self) -> Self {
        const fn step(now: u32, before: u32) -> u32 {
            if now >= before { now - before } else { now }
        }
        Self {
            opens: step(self.opens, before.opens),
            renames: step(self.renames, before.renames),
            unlinks: step(self.unlinks, before.unlinks),
        }
    }

    fn add(&mut self, other: Self) {
        self.opens = self.opens.saturating_add(other.opens);
        self.renames = self.renames.saturating_add(other.renames);
        self.unlinks = self.unlinks.saturating_add(other.unlinks);
    }

    /// The sum of the three.
    #[must_use]
    pub const fn total(self) -> u64 {
        self.opens as u64 + self.renames as u64 + self.unlinks as u64
    }
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let mut four = [0_u8; 4];
    four.copy_from_slice(&bytes[at..at + 4]);
    u32::from_ne_bytes(four)
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut eight = [0_u8; 8];
    eight.copy_from_slice(&bytes[at..at + 8]);
    u64::from_ne_bytes(eight)
}

/// Why bytes are not an event or a rate entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadRecord;

/// One record of the ring buffer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Event {
    /// [`EVENT_EXEC`], [`EVENT_FORK`] or [`EVENT_EXIT`].
    pub kind: u32,
    /// The process (thread group) the event is about.
    pub tgid: u32,
    /// Its parent.
    pub ptgid: u32,
    /// Its start time in nanoseconds since boot.
    pub start_ns: u64,
    /// Its executable.
    pub exe: FileKey,
    /// Its counts: the old image's at an exec, the last at an exit, zero at a fork.
    pub counts: Counts,
}

impl Event {
    /// Reads the bytes of `struct tele_event` (native order), checked: exactly the size, a known
    /// kind, no process 0.
    ///
    /// # Errors
    ///
    /// [`BadRecord`] for anything else.
    pub fn parse(bytes: &[u8]) -> Result<Self, BadRecord> {
        if bytes.len() != EVENT_SIZE {
            return Err(BadRecord);
        }
        let kind = u32_at(bytes, 0);
        let tgid = u32_at(bytes, 4);
        if !(EVENT_EXEC..=EVENT_EXIT).contains(&kind) || tgid == 0 {
            return Err(BadRecord);
        }
        Ok(Self {
            kind,
            tgid,
            ptgid: u32_at(bytes, 8),
            start_ns: u64_at(bytes, 16),
            exe: FileKey {
                dev: u32_at(bytes, 24),
                ino: u64_at(bytes, 32),
            },
            counts: Counts {
                opens: u32_at(bytes, 40),
                renames: u32_at(bytes, 44),
                unlinks: u32_at(bytes, 48),
            },
        })
    }
}

/// One entry of the rate table: the cumulative counts of a live process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rate {
    /// The process.
    pub tgid: u32,
    /// Its parent when the entry was made.
    pub ptgid: u32,
    /// Its start time.
    pub start_ns: u64,
    /// Its executable when the entry was made.
    pub exe: FileKey,
    /// Counts since the entry was made.
    pub counts: Counts,
}

impl Rate {
    /// Reads `struct tele_rates` with its key.
    ///
    /// # Errors
    ///
    /// [`BadRecord`] for a wrong size or process 0.
    pub fn parse(tgid: u32, bytes: &[u8]) -> Result<Self, BadRecord> {
        if bytes.len() != RATES_SIZE || tgid == 0 {
            return Err(BadRecord);
        }
        Ok(Self {
            tgid,
            ptgid: u32_at(bytes, 0),
            start_ns: u64_at(bytes, 8),
            exe: FileKey {
                dev: u32_at(bytes, 16),
                ino: u64_at(bytes, 24),
            },
            counts: Counts {
                opens: u32_at(bytes, 32),
                renames: u32_at(bytes, 36),
                unlinks: u32_at(bytes, 40),
            },
        })
    }
}

/// What one program did in a tick, by its executable's file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProgramRates {
    /// The executable's file.
    pub exe: FileKey,
    /// A live process of it, so the daemon can read the file and hash it.
    pub pid: u32,
    /// That process's start time (nanoseconds since boot).
    pub start_ns: u64,
    /// What its own processes did.
    pub own: Counts,
    /// What its own processes and their descendants did.
    pub tree: Counts,
    /// Processes its own processes started (forks) and programs they ran (execs).
    pub spawns: u32,
}

/// What a tick found.
#[derive(Clone, PartialEq, Eq, Default, Debug)]
pub struct Snapshot {
    /// The busiest programs, at most [`MAX_PROGRAMS`], by their tree's total.
    pub programs: Vec<ProgramRates>,
    /// Programs left out of `programs` by the cap.
    pub folded: u64,
    /// Events the ring buffer could not take since the last tick (never silent, M-155).
    pub new_drops: u64,
    /// Events dropped since the programs were loaded.
    pub total_drops: u64,
    /// Processes forgotten by the cap on the table since the last tick.
    pub evicted: u64,
    /// 1 when the per-tick cap was reached, so events may wait in the ring for the next tick (the
    /// ring is not counted: taking an item consumes it), else 0.
    pub deferred: u64,
}

/// The entry of `exe` in the table, made if it is new, and pointing at its newest process.
fn program_of(
    table: &mut HashMap<FileKey, ProgramRates>,
    exe: FileKey,
    tgid: u32,
    start_ns: u64,
) -> &mut ProgramRates {
    let slot = table.entry(exe).or_insert(ProgramRates {
        exe,
        pid: tgid,
        start_ns,
        own: Counts::default(),
        tree: Counts::default(),
        spawns: 0,
    });
    if start_ns > slot.start_ns {
        slot.pid = tgid;
        slot.start_ns = start_ns;
    }
    slot
}

#[derive(Clone, Copy, Debug)]
struct Proc {
    ptgid: u32,
    start_ns: u64,
    exe: FileKey,
    last: Counts,
    seen: u64,
}

/// What a process added: to whom, under which program, and how much.
struct Gain {
    tgid: u32,
    ptgid: u32,
    start_ns: u64,
    exe: FileKey,
    delta: Counts,
}

/// The helper's model of the processes: the last counts of each, the parent links, the program
/// of each, and the drop counter.
#[derive(Default, Debug)]
pub struct Tracker {
    procs: HashMap<(u32, u64), Proc>,
    drops: u64,
    tick: u64,
}

impl Tracker {
    /// An empty model.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many processes are followed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.procs.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }

    /// One tick: the events read from the ring (at most [`MAX_EVENTS_PER_TICK`] are used, the
    /// caller says how many it left in `left_in_ring`), the rate table as it is, and the drop
    /// counter's total. Returns what changed since the tick before.
    pub fn tick(
        &mut self,
        events: &[Event],
        rates: &[Rate],
        drops_total: u64,
        left_in_ring: u64,
    ) -> Snapshot {
        self.tick = self.tick.wrapping_add(1);
        let mut gains: Vec<Gain> = Vec::new();
        let mut spawned: HashMap<u32, u32> = HashMap::new();
        // The rows of the table come first: the loader reads them before the ring, so a row
        // never shows more than the events that follow it explain, and an event only adds to
        // what a row already told.
        for rate in rates {
            let known = self.procs.get(&(rate.tgid, rate.start_ns)).copied();
            // A new program in the same process starts at zero.
            let before = known
                .filter(|p| p.exe == rate.exe)
                .map_or_default(|p| p.last);
            let delta = rate.counts.since(before);
            if delta.total() > 0 {
                gains.push(Gain {
                    tgid: rate.tgid,
                    ptgid: rate.ptgid,
                    start_ns: rate.start_ns,
                    exe: rate.exe,
                    delta,
                });
            }
            self.remember(rate.tgid, rate.ptgid, rate.start_ns, rate.exe, rate.counts);
        }
        for event in events.iter().take(MAX_EVENTS_PER_TICK) {
            let key = (event.tgid, event.start_ns);
            let known = self.procs.get(&key).copied();
            if event.kind == EVENT_FORK {
                *spawned.entry(event.ptgid).or_default() += 1;
                // A row that was seen first already holds the child's counts: not reset to zero.
                if known.is_none() {
                    self.remember(
                        event.tgid,
                        event.ptgid,
                        event.start_ns,
                        event.exe,
                        Counts::default(),
                    );
                }
                continue;
            }
            if event.kind == EVENT_EXIT {
                // The last counts are those of the program the process ended as.
                let exe = known.map_or(event.exe, |p| p.exe);
                let delta = event.counts.since(known.map_or_default(|p| p.last));
                gains.push(Gain {
                    tgid: event.tgid,
                    ptgid: event.ptgid,
                    start_ns: event.start_ns,
                    exe,
                    delta,
                });
                self.procs.remove(&key);
                continue;
            }
            // An exec: the counts are those of the image that ends, which only an earlier row
            // names. With no row, or a row already under the new program (it was seen before
            // its event), the old image's program is unknown: its counts are not credited to
            // the new one, which loses at most one tick of them and never credits the wrong program.
            if let Some(old) = known.filter(|p| p.exe != event.exe) {
                gains.push(Gain {
                    tgid: event.tgid,
                    ptgid: event.ptgid,
                    start_ns: event.start_ns,
                    exe: old.exe,
                    delta: event.counts.since(old.last),
                });
                // The new image counts from zero, under the program it now runs.
                self.remember(
                    event.tgid,
                    event.ptgid,
                    event.start_ns,
                    event.exe,
                    Counts::default(),
                );
            } else if known.is_none() {
                self.remember(
                    event.tgid,
                    event.ptgid,
                    event.start_ns,
                    event.exe,
                    Counts::default(),
                );
            }
            spawned
                .entry(event.tgid)
                .and_modify(|n| *n += 1)
                .or_insert(1);
        }
        let evicted = self.evict();
        let mut snapshot = self.summarise(&gains, &spawned);
        snapshot.new_drops = if drops_total >= self.drops {
            drops_total - self.drops
        } else {
            drops_total
        };
        snapshot.total_drops = drops_total;
        snapshot.evicted = evicted;
        let over = events.len().saturating_sub(MAX_EVENTS_PER_TICK);
        snapshot.deferred = left_in_ring.saturating_add(u64::try_from(over).unwrap_or(u64::MAX));
        self.drops = drops_total;
        snapshot
    }

    fn remember(&mut self, tgid: u32, ptgid: u32, start_ns: u64, exe: FileKey, last: Counts) {
        let seen = self.tick;
        self.procs.insert(
            (tgid, start_ns),
            Proc {
                ptgid,
                start_ns,
                exe,
                last,
                seen,
            },
        );
    }

    fn evict(&mut self) -> u64 {
        let over = self.procs.len().saturating_sub(MAX_PROCESSES);
        if over == 0 {
            return 0;
        }
        // One pass: the `over` least recently seen go together, not one scan for each.
        let mut ages: Vec<(u64, u64, u32)> = self
            .procs
            .iter()
            .map(|(key, p)| (p.seen, key.1, key.0))
            .collect();
        ages.select_nth_unstable(over - 1);
        for (_, start, tgid) in ages.iter().take(over) {
            self.procs.remove(&(*tgid, *start));
        }
        u64::try_from(over).unwrap_or(u64::MAX)
    }

    fn summarise(&self, gains: &[Gain], spawned: &HashMap<u32, u32>) -> Snapshot {
        // The newest process of each number, to follow a parent link.
        let mut newest: HashMap<u32, &Proc> = HashMap::new();
        for ((tgid, _), proc) in &self.procs {
            if newest
                .get(tgid)
                .is_none_or(|have| have.start_ns < proc.start_ns)
            {
                newest.insert(*tgid, proc);
            }
        }
        let mut by_program: HashMap<FileKey, ProgramRates> = HashMap::new();
        for gain in gains {
            let own = program_of(&mut by_program, gain.exe, gain.tgid, gain.start_ns);
            own.own.add(gain.delta);
            own.tree.add(gain.delta);
            // Each ancestor program is credited once, whatever its depth.
            let mut credited = vec![gain.exe];
            let mut up = gain.ptgid;
            for _ in 0..MAX_DEPTH {
                let Some(parent) = newest.get(&up).filter(|_| up != 0) else {
                    break;
                };
                if !credited.contains(&parent.exe) {
                    credited.push(parent.exe);
                    program_of(&mut by_program, parent.exe, up, parent.start_ns)
                        .tree
                        .add(gain.delta);
                }
                up = parent.ptgid;
            }
        }
        for (tgid, count) in spawned {
            if let Some(proc) = newest.get(tgid) {
                program_of(&mut by_program, proc.exe, *tgid, proc.start_ns).spawns += *count;
            }
        }
        let mut programs: Vec<ProgramRates> = by_program.into_values().collect();
        programs.sort_by_key(|p| (std::cmp::Reverse(p.tree.total()), p.exe.dev, p.exe.ino));
        let folded = u64::try_from(programs.len().saturating_sub(MAX_PROGRAMS)).unwrap_or(0);
        programs.truncate(MAX_PROGRAMS);
        Snapshot {
            programs,
            folded,
            ..Snapshot::default()
        }
    }
}

/// The size of an entry of [`Snapshot::to_bytes`].
pub const WIRE_ENTRY: usize = 56;
/// The size of the header of [`Snapshot::to_bytes`].
pub const WIRE_HEADER: usize = 40;

impl Snapshot {
    /// The bytes the helper sends: a header of `new_drops`, `total_drops`, `folded`, `deferred`
    /// (u64 big-endian each), the number of entries and `evicted` (u32 each, the second one held at
    /// `u32::MAX`), then 56 bytes for each program, whose last four bytes are zero.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(WIRE_HEADER + self.programs.len() * WIRE_ENTRY);
        for number in [self.new_drops, self.total_drops, self.folded, self.deferred] {
            out.extend_from_slice(&number.to_be_bytes());
        }
        let count = u32::try_from(self.programs.len().min(MAX_PROGRAMS)).unwrap_or(0);
        out.extend_from_slice(&count.to_be_bytes());
        let evicted = u32::try_from(self.evicted).unwrap_or(u32::MAX);
        out.extend_from_slice(&evicted.to_be_bytes());
        for p in self.programs.iter().take(MAX_PROGRAMS) {
            out.extend_from_slice(&p.exe.dev.to_be_bytes());
            out.extend_from_slice(&p.pid.to_be_bytes());
            out.extend_from_slice(&p.exe.ino.to_be_bytes());
            out.extend_from_slice(&p.start_ns.to_be_bytes());
            for n in [p.own.opens, p.own.renames, p.own.unlinks, p.spawns] {
                out.extend_from_slice(&n.to_be_bytes());
            }
            for n in [p.tree.opens, p.tree.renames, p.tree.unlinks, 0] {
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
        out
    }

    /// Reads [`to_bytes`](Self::to_bytes), checked: the count against the length and the cap.
    ///
    /// # Errors
    ///
    /// [`BadRecord`] for any other length, a count over [`MAX_PROGRAMS`] or a padding word that is
    /// not zero.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BadRecord> {
        let be64 = |at: usize| {
            let mut eight = [0_u8; 8];
            eight.copy_from_slice(&bytes[at..at + 8]);
            u64::from_be_bytes(eight)
        };
        let be32 = |at: usize| {
            let mut four = [0_u8; 4];
            four.copy_from_slice(&bytes[at..at + 4]);
            u32::from_be_bytes(four)
        };
        if bytes.len() < WIRE_HEADER {
            return Err(BadRecord);
        }
        let count = usize::try_from(be32(32)).map_err(|_| BadRecord)?;
        if count > MAX_PROGRAMS || bytes.len() != WIRE_HEADER + count * WIRE_ENTRY {
            return Err(BadRecord);
        }
        // The one padding word of an entry is zero: two byte strings are never one snapshot.
        if (0..count).any(|i| be32(WIRE_HEADER + i * WIRE_ENTRY + 52) != 0) {
            return Err(BadRecord);
        }
        let programs = (0..count)
            .map(|i| {
                let at = WIRE_HEADER + i * WIRE_ENTRY;
                ProgramRates {
                    exe: FileKey {
                        dev: be32(at),
                        ino: be64(at + 8),
                    },
                    pid: be32(at + 4),
                    start_ns: be64(at + 16),
                    own: Counts {
                        opens: be32(at + 24),
                        renames: be32(at + 28),
                        unlinks: be32(at + 32),
                    },
                    spawns: be32(at + 36),
                    tree: Counts {
                        opens: be32(at + 40),
                        renames: be32(at + 44),
                        unlinks: be32(at + 48),
                    },
                }
            })
            .collect();
        Ok(Self {
            programs,
            folded: be64(16),
            new_drops: be64(0),
            total_drops: be64(8),
            evicted: u64::from(be32(36)),
            deferred: be64(24),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exe(n: u64) -> FileKey {
        FileKey { dev: 7, ino: n }
    }

    fn rate(tgid: u32, ptgid: u32, ino: u64, opens: u32) -> Rate {
        Rate {
            tgid,
            ptgid,
            start_ns: u64::from(tgid) * 10,
            exe: exe(ino),
            counts: Counts {
                opens,
                renames: 0,
                unlinks: 0,
            },
        }
    }

    fn event_bytes(kind: u32, tgid: u32, opens: u32) -> Vec<u8> {
        let mut b = vec![0_u8; EVENT_SIZE];
        b[0..4].copy_from_slice(&kind.to_ne_bytes());
        b[4..8].copy_from_slice(&tgid.to_ne_bytes());
        b[8..12].copy_from_slice(&1_u32.to_ne_bytes());
        b[16..24].copy_from_slice(&99_u64.to_ne_bytes());
        b[24..28].copy_from_slice(&7_u32.to_ne_bytes());
        b[32..40].copy_from_slice(&5_u64.to_ne_bytes());
        b[40..44].copy_from_slice(&opens.to_ne_bytes());
        b[44..48].copy_from_slice(&2_u32.to_ne_bytes());
        b[48..52].copy_from_slice(&3_u32.to_ne_bytes());
        b
    }

    fn event_of(kind: u32, r: &Rate, ino: u64, opens: u32) -> Event {
        Event {
            kind,
            tgid: r.tgid,
            ptgid: r.ptgid,
            start_ns: r.start_ns,
            exe: exe(ino),
            counts: Counts {
                opens,
                renames: 0,
                unlinks: 0,
            },
        }
    }

    fn opens_of(snap: &Snapshot, ino: u64) -> u32 {
        snap.programs
            .iter()
            .find(|p| p.exe == exe(ino))
            .map_or(0, |p| p.own.opens)
    }

    #[test]
    fn a_row_seen_one_tick_before_its_fork_event_is_not_counted_twice() {
        let mut tracker = Tracker::new();
        let child = rate(50, 10, 2, 8);
        let first = tracker.tick(&[], &[child], 0, 0);
        assert_eq!(opens_of(&first, 2), 8);
        // The fork event arrives a tick late and the row now shows 11.
        let fork = event_of(EVENT_FORK, &child, 2, 0);
        let more = rate(50, 10, 2, 11);
        let second = tracker.tick(&[fork], &[more], 0, 0);
        assert_eq!(
            opens_of(&second, 2),
            3,
            "only the new opens, not all 11 again"
        );
    }

    #[test]
    fn a_row_seen_one_tick_before_its_exec_event_does_not_credit_the_old_image_to_the_new() {
        let mut tracker = Tracker::new();
        // The process ran program 1, then exec'd program 2: its row under 2 is seen first.
        let old = rate(60, 10, 1, 40);
        tracker.tick(&[], &[old], 0, 0);
        let after = rate(60, 10, 2, 3);
        let first = tracker.tick(&[], &[after], 0, 0);
        assert_eq!(opens_of(&first, 2), 3);
        // The exec event arrives later and holds the old image's counts (40 plus a few more).
        let exec = event_of(EVENT_EXEC, &after, 2, 45);
        let second = tracker.tick(&[exec], &[rate(60, 10, 2, 5)], 0, 0);
        assert_eq!(
            opens_of(&second, 2),
            2,
            "program 2 gets only its own two new opens"
        );
        assert_eq!(
            opens_of(&second, 1),
            0,
            "nothing is invented for the old image"
        );
    }

    #[test]
    fn an_exec_after_its_row_credits_the_old_image_to_the_old_program() {
        let mut tracker = Tracker::new();
        let old = rate(61, 10, 1, 40);
        tracker.tick(&[], &[old], 0, 0);
        let exec = event_of(EVENT_EXEC, &old, 2, 45);
        let snap = tracker.tick(&[exec], &[], 0, 0);
        assert_eq!(opens_of(&snap, 1), 5);
        assert_eq!(opens_of(&snap, 2), 0);
    }

    /// A fork event for a process the tracker already knows (the ring can hold one more than
    /// once) must not start its counts again: the exit would then credit the whole count.
    #[test]
    fn a_second_fork_event_of_a_known_process_keeps_what_it_counted() {
        let mut tracker = Tracker::new();
        let old = rate(61, 10, 1, 40);
        tracker.tick(&[], &[old], 0, 0);
        tracker.tick(&[event_of(EVENT_FORK, &old, 1, 0)], &[], 0, 0);
        let snap = tracker.tick(&[event_of(EVENT_EXIT, &old, 1, 45)], &[], 0, 0);
        assert_eq!(opens_of(&snap, 1), 5, "45 now, 40 already counted");
    }

    #[test]
    fn a_storm_of_new_processes_evicts_the_oldest_in_one_pass_and_counts_them() {
        let mut tracker = Tracker::new();
        let first: Vec<Rate> = (0..u32::try_from(MAX_PROCESSES).expect("small"))
            .map(|n| rate(1000 + n, 1, 1, 1))
            .collect();
        tracker.tick(&[], &first, 0, 0);
        let storm: Vec<Rate> = (0..u32::try_from(MAX_EVENTS_PER_TICK).expect("small"))
            .map(|n| rate(100_000 + n, 1, 1, 1))
            .collect();
        let started = std::time::Instant::now();
        let snap = tracker.tick(&[], &storm, 0, 0);
        assert_eq!(tracker.len(), MAX_PROCESSES);
        assert_eq!(
            snap.evicted,
            u64::try_from(MAX_EVENTS_PER_TICK).expect("small")
        );
        // The ones that go are the ones seen first, and the storm's own stay.
        let kept = |r: &Rate| tracker.procs.contains_key(&(r.tgid, r.start_ns));
        assert!(!first.iter().any(kept), "the oldest went");
        assert!(storm.iter().all(kept), "the newest stayed");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "one pass, not a scan for each process"
        );
    }

    #[test]
    fn evicted_travels_and_a_padding_word_that_is_not_zero_is_refused() {
        let mut tracker = Tracker::new();
        let mut snap = tracker.tick(&[], &[rate(10, 1, 1, 5)], 0, 0);
        snap.evicted = 77;
        let bytes = snap.to_bytes();
        assert_eq!(Snapshot::from_bytes(&bytes).expect("reads").evicted, 77);
        let mut bad = bytes;
        let last = bad.len() - 1;
        bad[last] = 1;
        assert!(Snapshot::from_bytes(&bad).is_err(), "padding is zero");
    }

    #[test]
    fn an_event_is_read_field_by_field_and_a_wrong_one_is_refused() {
        let event = Event::parse(&event_bytes(EVENT_EXIT, 42, 9)).expect("parses");
        assert_eq!(event.kind, EVENT_EXIT);
        assert_eq!((event.tgid, event.ptgid, event.start_ns), (42, 1, 99));
        assert_eq!(event.exe, FileKey { dev: 7, ino: 5 });
        assert_eq!(
            event.counts,
            Counts {
                opens: 9,
                renames: 2,
                unlinks: 3
            }
        );
        // The length at its value and one off, an unknown kind, and process 0.
        assert!(Event::parse(&event_bytes(EVENT_EXIT, 42, 9)[..EVENT_SIZE - 1]).is_err());
        let mut long = event_bytes(EVENT_EXIT, 42, 9);
        long.push(0);
        assert!(Event::parse(&long).is_err());
        assert!(Event::parse(&event_bytes(0, 42, 9)).is_err());
        assert!(Event::parse(&event_bytes(4, 42, 9)).is_err());
        assert!(Event::parse(&event_bytes(EVENT_FORK, 0, 9)).is_err());
    }

    #[test]
    fn counts_are_the_difference_and_a_reset_counts_from_zero() {
        let c = |opens| Counts {
            opens,
            renames: 0,
            unlinks: 0,
        };
        assert_eq!(c(25).since(c(10)), c(15));
        assert_eq!(c(3).since(c(10)), c(3), "an exec reset the counter");
        assert_eq!(c(10).since(c(10)), c(0));
    }

    #[test]
    fn a_tick_reports_what_was_added_and_the_next_tick_only_the_rest() {
        let mut tracker = Tracker::new();
        let first = tracker.tick(&[], &[rate(10, 1, 100, 10)], 0, 0);
        assert_eq!(first.programs[0].own.opens, 10);
        let second = tracker.tick(&[], &[rate(10, 1, 100, 25)], 0, 0);
        assert_eq!(second.programs[0].own.opens, 15);
        let third = tracker.tick(&[], &[rate(10, 1, 100, 25)], 0, 0);
        assert!(third.programs.is_empty(), "nothing new, nothing reported");
    }

    #[test]
    fn a_program_is_its_executable_file_and_a_tree_adds_up_its_descendants() {
        let mut tracker = Tracker::new();
        // make (inode 1) starts cc (inode 2) twice; cc opens many files, make a few.
        let rates = [
            rate(10, 1, 1, 5),
            rate(11, 10, 2, 100),
            rate(12, 10, 2, 50),
            // Another process of the same file as cc, elsewhere: the same program.
            rate(20, 1, 2, 7),
        ];
        let snap = tracker.tick(&[], &rates, 0, 0);
        let program = |ino| {
            snap.programs
                .iter()
                .find(|p| p.exe == exe(ino))
                .expect("there")
        };
        assert_eq!(program(2).own.opens, 157, "one program, three processes");
        assert_eq!(program(1).own.opens, 5);
        assert_eq!(
            program(1).tree.opens,
            5 + 100 + 50,
            "make's tree includes cc"
        );
        assert_eq!(program(2).tree.opens, 157);
        // Another inode is another program, whatever else is the same.
        let other = tracker.tick(&[], &[rate(30, 1, 3, 4)], 0, 0);
        assert_eq!(other.programs[0].exe, exe(3));
    }

    #[test]
    fn a_reused_process_number_is_another_process() {
        let mut tracker = Tracker::new();
        tracker.tick(&[], &[rate(10, 1, 1, 1000)], 0, 0);
        let mut again = rate(10, 1, 2, 4);
        again.start_ns = 777;
        let snap = tracker.tick(&[], &[again], 0, 0);
        assert_eq!(
            snap.programs[0].own.opens, 4,
            "no difference against the dead one"
        );
    }

    #[test]
    fn an_exit_event_adds_the_last_counts_and_forgets_the_process() {
        let mut tracker = Tracker::new();
        tracker.tick(&[], &[rate(42, 1, 5, 10)], 0, 0);
        let mut exit = Event::parse(&event_bytes(EVENT_EXIT, 42, 30)).expect("parses");
        exit.start_ns = 420;
        let snap = tracker.tick(&[exit], &[], 0, 0);
        assert_eq!(snap.programs[0].own.opens, 20);
        assert!(tracker.is_empty());
    }

    #[test]
    fn forks_are_counted_for_the_parent_program() {
        let mut tracker = Tracker::new();
        tracker.tick(&[], &[rate(1, 0, 9, 1)], 0, 0);
        let mut fork = Event::parse(&event_bytes(EVENT_FORK, 50, 0)).expect("parses");
        fork.ptgid = 1;
        fork.start_ns = 500;
        let snap = tracker.tick(&[fork, fork], &[rate(1, 0, 9, 1)], 0, 0);
        let parent = snap
            .programs
            .iter()
            .find(|p| p.exe == exe(9))
            .expect("parent");
        assert_eq!(parent.spawns, 2);
    }

    #[test]
    fn drops_are_counted_reported_and_never_silent() {
        let mut tracker = Tracker::new();
        assert_eq!(tracker.tick(&[], &[], 0, 0).new_drops, 0);
        let snap = tracker.tick(&[], &[], 7, 0);
        assert_eq!((snap.new_drops, snap.total_drops), (7, 7));
        let snap = tracker.tick(&[], &[], 10, 0);
        assert_eq!((snap.new_drops, snap.total_drops), (3, 10));
        let snap = tracker.tick(&[], &[], 2, 0);
        assert_eq!(
            snap.new_drops, 2,
            "a counter that restarted counts from zero"
        );
        assert_eq!(tracker.tick(&[], &[], 2, 0).new_drops, 0);
    }

    #[test]
    fn the_table_the_programs_and_the_events_each_have_a_cap_that_counts_what_it_cuts() {
        let mut tracker = Tracker::new();
        let many: Vec<Rate> = (0..MAX_PROCESSES + 5)
            .map(|n| {
                rate(
                    u32::try_from(n).expect("small") + 100,
                    1,
                    u64::try_from(n).expect("small"),
                    1,
                )
            })
            .collect();
        let snap = tracker.tick(&[], &many, 0, 0);
        assert_eq!(tracker.len(), MAX_PROCESSES);
        assert_eq!(snap.evicted, 5);
        assert_eq!(snap.programs.len(), MAX_PROGRAMS);
        assert_eq!(
            snap.folded,
            u64::try_from(MAX_PROCESSES + 5 - MAX_PROGRAMS).expect("small"),
            "every program over the cap is counted"
        );
        let fork = Event::parse(&event_bytes(EVENT_FORK, 50, 0)).expect("parses");
        let events = vec![fork; MAX_EVENTS_PER_TICK + 3];
        let snap = Tracker::new().tick(&events, &[], 0, 4);
        assert_eq!(
            snap.deferred, 7,
            "three over the cap and four left in the ring"
        );
    }

    #[test]
    fn a_chain_deeper_than_the_bound_credits_only_the_ancestors_within_it() {
        let mut tracker = Tracker::new();
        let chain: Vec<Rate> = (0..20_u32)
            .map(|n| {
                rate(
                    100 + n,
                    if n == 0 { 1 } else { 99 + n },
                    u64::from(n) + 1000,
                    u32::from(n == 19),
                )
            })
            .collect();
        let snap = tracker.tick(&[], &chain, 0, 0);
        let credited = snap.programs.iter().filter(|p| p.tree.opens > 0).count();
        assert_eq!(credited, 1 + MAX_DEPTH);
    }

    #[test]
    fn a_snapshot_travels_as_bytes_and_a_wrong_length_or_count_is_refused() {
        let mut tracker = Tracker::new();
        let mut snap = tracker.tick(&[], &[rate(10, 1, 1, 5), rate(11, 10, 2, 9)], 4, 0);
        snap.new_drops = 3;
        snap.deferred = 2;
        let bytes = snap.to_bytes();
        let back = Snapshot::from_bytes(&bytes).expect("reads");
        assert_eq!(back.programs, snap.programs);
        assert_eq!((back.new_drops, back.total_drops, back.deferred), (3, 4, 2));
        assert!(Snapshot::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(Snapshot::from_bytes(&long).is_err());
        let mut many = bytes;
        many[32..36].copy_from_slice(
            &u32::try_from(MAX_PROGRAMS + 1)
                .expect("small")
                .to_be_bytes(),
        );
        assert!(Snapshot::from_bytes(&many).is_err());
        assert!(Snapshot::from_bytes(&[0; WIRE_HEADER - 1]).is_err());
    }
}

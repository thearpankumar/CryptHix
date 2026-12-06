//! Who changed which path (U3, M-49): a bounded, memory-only record of the path hashes each
//! program and each agent tree wrote, created, removed or renamed. The genome log holds no
//! paths (FS-84), so a rollback that must keep what other programs changed asks for this. It is
//! lost when the decider restarts and holds hashes only, never a path. Each path keeps the
//! time of its last change, so a rollback asks for what changed since its clean point and not for
//! everything an identity ever wrote.
//!
//! Only a change the policy allowed is recorded, so a program that is refused cannot shield a
//! path by trying to write it. Every bound that drops something says so: a path past the bound
//! of one identity sets that identity's flag, and an identity that makes room for another or
//! expires leaves the time of its last change behind (`lost_until`).

use std::collections::{BTreeMap, BTreeSet};

/// The most identities (programs and trees) the ledger follows; the least recently active one
/// makes room.
pub const MAX_IDENTITIES: usize = 64;
/// The most path hashes kept for one identity (256 KiB of hashes).
pub const MAX_PATHS: usize = 8192;
/// How long an identity that changed nothing stays in the ledger: 30 days.
pub const RETENTION_SECONDS: u64 = 30 * 24 * 3600;

#[derive(Default, Debug)]
struct Paths {
    last: u64,
    /// Each path with the time of its last change.
    set: BTreeMap<[u8; 32], u64>,
    dropped: bool,
}

/// The path hashes each identity changed.
#[derive(Default, Debug)]
pub struct Ledger {
    by: BTreeMap<[u8; 32], Paths>,
    /// The latest change of an identity that was forgotten (evicted or expired), Unix seconds,
    /// or 0 when none was.
    lost_until: u64,
}

/// What the ledger knows of who changed what, for one identity against all the others.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Split {
    /// The hashes the asked identity changed, sorted.
    pub own: Vec<[u8; 32]>,
    /// The hashes every other identity changed, each once, sorted.
    pub others: Vec<[u8; 32]>,
    /// Whether any path was dropped at the bound of one identity, so the sets may be short.
    pub dropped: bool,
    /// The latest change made by an identity the ledger forgot (0 if it forgot none): a change
    /// since a clean point at or before that time may be missing from the sets.
    pub lost_until: u64,
}

impl Ledger {
    /// Credits the change of `path` to `program` and to `tree` when there is one.
    pub fn record(&mut self, program: [u8; 32], tree: Option<[u8; 32]>, path: &[u8; 32], now: u64) {
        let mut lost = self.lost_until;
        self.by.retain(|_, p| {
            let kept = now.saturating_sub(p.last) <= RETENTION_SECONDS;
            if !kept {
                lost = lost.max(p.last);
            }
            kept
        });
        self.lost_until = lost;
        for who in std::iter::once(program).chain(tree) {
            if !self.by.contains_key(&who) && self.by.len() >= MAX_IDENTITIES {
                let oldest = self.by.iter().min_by_key(|(_, p)| p.last).map(|(k, _)| *k);
                if let Some(oldest) = oldest
                    && let Some(gone) = self.by.remove(&oldest)
                {
                    self.lost_until = self.lost_until.max(gone.last);
                }
            }
            let entry = self.by.entry(who).or_default();
            entry.last = now;
            if entry.set.len() >= MAX_PATHS && !entry.set.contains_key(path) {
                entry.dropped = true;
            } else {
                entry.set.insert(*path, now);
            }
        }
    }

    /// The hashes `who` changed and the hashes every other identity changed, at or after the
    /// time `since` (Unix seconds), with what the bounds dropped.
    #[must_use]
    pub fn split(&self, who: &[u8; 32], since: u64) -> Split {
        let after = |paths: &Paths| -> Vec<[u8; 32]> {
            paths
                .set
                .iter()
                .filter(|(_, at)| **at >= since)
                .map(|(hash, _)| *hash)
                .collect()
        };
        let own: Vec<[u8; 32]> = self.by.get(who).map_or_else(Vec::new, after);
        let mut others = BTreeSet::new();
        let mut dropped = self.by.get(who).is_some_and(|p| p.dropped);
        for (key, paths) in &self.by {
            if key != who {
                others.extend(after(paths));
                dropped |= paths.dropped;
            }
        }
        Split {
            own,
            others: others.into_iter().collect(),
            dropped,
            lost_until: self.lost_until,
        }
    }

    /// How many identities are followed.
    #[must_use]
    pub fn identities(&self) -> usize {
        self.by.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn a_program_and_its_tree_are_both_credited_and_others_are_the_rest() {
        let mut ledger = Ledger::default();
        ledger.record(h(1), Some(h(9)), &h(100), 10);
        ledger.record(h(2), None, &h(101), 11);
        ledger.record(h(2), None, &h(100), 12);
        let split = ledger.split(&h(1), 0);
        assert_eq!(split.own, vec![h(100)]);
        assert_eq!(split.others, vec![h(100), h(101)]);
        assert!(!split.dropped);
        assert_eq!(split.lost_until, 0);
        assert_eq!(
            ledger.split(&h(9), 0).own,
            vec![h(100)],
            "the tree's own record"
        );
        assert_eq!(ledger.split(&h(7), 0).own, Vec::<[u8; 32]>::new());
    }

    #[test]
    fn the_bounds_hold_and_say_so() {
        let mut ledger = Ledger::default();
        for n in 0..=MAX_PATHS {
            ledger.record(h(1), None, &u64_hash(u64::try_from(n).unwrap()), 5);
        }
        let split = ledger.split(&h(1), 0);
        assert_eq!(split.own.len(), MAX_PATHS);
        assert!(split.dropped, "a dropped path is reported, not hidden");
        for n in 0..=u8::try_from(MAX_IDENTITIES).unwrap() {
            ledger.record(h(10 + n), None, &h(3), 6);
        }
        assert!(ledger.identities() <= MAX_IDENTITIES);
    }

    #[test]
    fn the_paths_of_one_identity_are_kept_at_the_bound_and_dropped_one_above() {
        let mut ledger = Ledger::default();
        for n in 0..MAX_PATHS {
            ledger.record(h(1), None, &u64_hash(u64::try_from(n).unwrap()), 5);
        }
        assert!(!ledger.split(&h(1), 0).dropped, "exactly at the bound");
        // A path already held is no new path.
        ledger.record(h(1), None, &u64_hash(0), 6);
        assert!(!ledger.split(&h(1), 0).dropped);
        ledger.record(h(1), None, &u64_hash(u64::try_from(MAX_PATHS).unwrap()), 7);
        assert!(ledger.split(&h(1), 0).dropped, "one above");
    }

    #[test]
    fn an_identity_that_made_room_for_another_is_told_as_lost() {
        let mut ledger = Ledger::default();
        // The editor works first, then 64 other programs, the least recently active leaves.
        ledger.record(h(1), None, &h(100), 10);
        for n in 0..u8::try_from(MAX_IDENTITIES).unwrap() {
            ledger.record(h(10 + n), None, &h(200), 20 + u64::from(n));
        }
        let split = ledger.split(&h(10), 0);
        assert_eq!(
            split.lost_until, 10,
            "the editor's last change was forgotten"
        );
        assert!(!split.others.contains(&h(100)));
        // Exactly at the bound nothing is lost.
        let mut full = Ledger::default();
        for n in 0..u8::try_from(MAX_IDENTITIES).unwrap() {
            full.record(h(10 + n), None, &h(200), 20);
        }
        assert_eq!(full.split(&h(10), 0).lost_until, 0);
    }

    #[test]
    fn an_identity_silent_for_thirty_days_is_forgotten_and_told_as_lost() {
        let mut ledger = Ledger::default();
        ledger.record(h(1), None, &h(100), 1_000);
        ledger.record(h(2), None, &h(101), 1_000 + RETENTION_SECONDS);
        assert_eq!(
            ledger.split(&h(1), 0).own,
            vec![h(100)],
            "exactly thirty days"
        );
        ledger.record(h(2), None, &h(101), 1_000 + RETENTION_SECONDS + 1);
        let split = ledger.split(&h(2), 0);
        assert_eq!(ledger.split(&h(1), 0).own, Vec::<[u8; 32]>::new());
        assert_eq!(split.own, vec![h(101)]);
        assert_eq!(split.lost_until, 1_000);
    }

    #[test]
    fn only_what_changed_since_the_clean_point_is_asked_for_and_a_later_change_renews_a_path() {
        let mut ledger = Ledger::default();
        ledger.record(h(2), None, &h(100), 10);
        ledger.record(h(2), None, &h(101), 50);
        ledger.record(h(1), None, &h(100), 60);
        // Asked from time 50: the user's old edit of 100 is not a change since, its edit of 101
        // is, and the offender's change of 100 is.
        let split = ledger.split(&h(1), 50);
        assert_eq!(split.own, vec![h(100)]);
        assert_eq!(split.others, vec![h(101)]);
        // A path at the very second of the clean point counts as changed since it.
        assert_eq!(ledger.split(&h(2), 50).own, vec![h(101)]);
        assert_eq!(ledger.split(&h(2), 51).own, Vec::<[u8; 32]>::new());
        // Another change of an old path renews its time, also at the bound of an identity.
        ledger.record(h(2), None, &h(100), 70);
        assert_eq!(ledger.split(&h(1), 65).others, vec![h(100)]);
    }

    fn u64_hash(n: u64) -> [u8; 32] {
        let mut out = [0; 32];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    }
}

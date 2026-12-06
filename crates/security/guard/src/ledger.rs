//! Who changed which path (U3, M-49): a bounded, memory-only record of the path hashes each
//! program and each agent tree wrote, created, removed or renamed. The genome log holds no
//! paths (FS-84), so a rollback that must keep what other programs changed asks for this. It is
//! lost when the decider restarts and holds hashes only, never a path.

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
    set: BTreeSet<[u8; 32]>,
    dropped: bool,
}

/// The path hashes each identity changed.
#[derive(Default, Debug)]
pub struct Ledger {
    by: BTreeMap<[u8; 32], Paths>,
}

impl Ledger {
    /// Credits the change of `path` to `program` and to `tree` when there is one.
    pub fn record(&mut self, program: [u8; 32], tree: Option<[u8; 32]>, path: &[u8; 32], now: u64) {
        self.by
            .retain(|_, p| now.saturating_sub(p.last) <= RETENTION_SECONDS);
        for who in std::iter::once(program).chain(tree) {
            if !self.by.contains_key(&who) && self.by.len() >= MAX_IDENTITIES {
                let oldest = self.by.iter().min_by_key(|(_, p)| p.last).map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    self.by.remove(&oldest);
                }
            }
            let entry = self.by.entry(who).or_default();
            entry.last = now;
            if entry.set.len() >= MAX_PATHS && !entry.set.contains(path) {
                entry.dropped = true;
            } else {
                entry.set.insert(*path);
            }
        }
    }

    /// The hashes `who` changed, the hashes every other identity changed (each once, sorted)
    /// and whether any path was dropped at a bound, so the sets may be short.
    #[must_use]
    pub fn split(&self, who: &[u8; 32]) -> (Vec<[u8; 32]>, Vec<[u8; 32]>, bool) {
        let own: Vec<[u8; 32]> = self
            .by
            .get(who)
            .map_or_else(Vec::new, |p| p.set.iter().copied().collect());
        let mut others = BTreeSet::new();
        let mut dropped = self.by.get(who).is_some_and(|p| p.dropped);
        for (key, paths) in &self.by {
            if key != who {
                others.extend(paths.set.iter().copied());
                dropped |= paths.dropped;
            }
        }
        (own, others.into_iter().collect(), dropped)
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
        let (own, others, dropped) = ledger.split(&h(1));
        assert_eq!(own, vec![h(100)]);
        assert_eq!(others, vec![h(100), h(101)]);
        assert!(!dropped);
        assert_eq!(ledger.split(&h(9)).0, vec![h(100)], "the tree's own record");
        assert_eq!(ledger.split(&h(7)).0, Vec::<[u8; 32]>::new());
    }

    #[test]
    fn the_bounds_hold_and_say_so() {
        let mut ledger = Ledger::default();
        for n in 0..=MAX_PATHS {
            ledger.record(h(1), None, &u64_hash(u64::try_from(n).unwrap()), 5);
        }
        let (own, _, dropped) = ledger.split(&h(1));
        assert_eq!(own.len(), MAX_PATHS);
        assert!(dropped, "a dropped path is reported, not hidden");
        for n in 0..=u8::try_from(MAX_IDENTITIES).unwrap() {
            ledger.record(h(10 + n), None, &h(3), 6);
        }
        assert!(ledger.identities() <= MAX_IDENTITIES);
    }

    #[test]
    fn an_identity_silent_for_thirty_days_is_forgotten() {
        let mut ledger = Ledger::default();
        ledger.record(h(1), None, &h(100), 1_000);
        ledger.record(h(2), None, &h(101), 1_000 + RETENTION_SECONDS + 1);
        assert_eq!(ledger.split(&h(1)).0, Vec::<[u8; 32]>::new());
        assert_eq!(ledger.split(&h(2)).0, vec![h(101)]);
    }

    fn u64_hash(n: u64) -> [u8; 32] {
        let mut out = [0; 32];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    }
}

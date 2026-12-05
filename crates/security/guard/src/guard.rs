//! One vault's guard: the canaries, the scores and the alert bound in one place, fed one touch
//! at a time (A6).

use crate::alert::{Alert, AlertLimiter};
use crate::canary::CanaryKind;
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
    /// A write, a rename, a removal or a new file at the path.
    Change,
}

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

/// The guard of one vault.
#[derive(Default, Debug)]
pub struct Guard {
    registry: CanaryRegistry,
    board: Scoreboard,
    limiter: AlertLimiter,
    raised: u64,
    held_back: u64,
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

    /// The hash of `path` as every touch is looked up by.
    #[must_use]
    pub fn hash_of(path: &[u8]) -> [u8; 32] {
        path_hash(path)
    }

    /// One touch of the path whose hash is `hash`. Every touch costs the same lookup; only a
    /// read or a change of a canary scores. No program is excused: not an indexer, not an agent.
    pub fn touch(
        &mut self,
        subject: Subject,
        hash: &[u8; 32],
        touch: Touch,
        now: u64,
    ) -> Option<Alert> {
        let hit = self.registry.contains_hash(hash);
        let signal = match (hit, touch) {
            (true, Touch::Read) => Signal::CanaryRead,
            (true, Touch::Change) => Signal::CanaryChanged,
            _ => return None,
        };
        let crossing = self.board.add(subject, signal, now)?;
        let admitted = self.limiter.admit(crossing, now);
        let counter = if admitted.is_some() {
            &mut self.raised
        } else {
            &mut self.held_back
        };
        *counter = counter.saturating_add(1);
        admitted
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
            (Touch::Change, Signal::CanaryChanged),
        ] {
            let (mut guard, hash) = watching();
            let alert = guard.touch(who(1), &hash, touch, 100).expect("an alert");
            assert_eq!(alert.crossing.signal, signal);
            assert!(alert.crossing.immediate);
            assert_eq!(guard.status().alerts, 1);
        }
    }

    #[test]
    fn looking_scores_nothing_and_other_paths_score_nothing() {
        let (mut guard, hash) = watching();
        assert!(guard.touch(who(1), &hash, Touch::Look, 100).is_none());
        let other = Guard::hash_of(b"proj/main.rs");
        assert!(guard.touch(who(1), &other, Touch::Read, 100).is_none());
        assert!(guard.touch(who(1), &other, Touch::Change, 100).is_none());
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
}

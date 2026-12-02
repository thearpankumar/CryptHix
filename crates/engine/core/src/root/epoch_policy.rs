//! When a rotation is due and how the epoch set changes with it (FS-90, FS-47).
//!
//! These are plain functions of the root's epoch set, the clock and the ages the caller read
//! from the epoch key files (each file's `created_at` is bound to the root by its hash, FS-78).
//! Running a rotation on a schedule is the event queue's and the daemon's.

use crypthix_types::format_error::FormatError;
use crypthix_types::id::Epoch;

use crate::root::{EpochEntry, EpochState, MAX_EPOCHS};

/// How often an epoch is replaced and how long a replaced one is kept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RotationPolicy {
    /// Seconds an epoch is active before the next rotation is due: a day by default (FS-90).
    pub interval_secs: u64,
    /// Seconds a replaced epoch waits before it can be retired: 7 days by default (vision 5.5).
    pub grace_secs: u64,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            interval_secs: 24 * 60 * 60,
            grace_secs: 7 * 24 * 60 * 60,
        }
    }
}

/// Whether a rotation is due: the active epoch's key file was created at least
/// `policy.interval_secs` before `now`. A clock that is behind the file's date never makes a
/// rotation due (AS-8: time is never the only proof, and a clock that went back must not
/// rotate in a loop).
#[must_use]
pub fn rotation_due(active_created_at: u64, now: u64, policy: RotationPolicy) -> bool {
    active_created_at
        .checked_add(policy.interval_secs)
        .is_some_and(|due_at| now >= due_at)
}

/// The epoch set of the root a rotation writes: `new` is the one active epoch, the epochs that
/// were `Active` or `Draining` become `Verified` (the rotation re-seals everything of the current
/// root under `new`, FS-90), and `Grace`, `Verified` and `Retired` entries are kept as they are.
/// Retired entries stay so that a reader that has the list skips their key files (FS-47, R-30);
/// the oldest of them are dropped when the set would pass [`MAX_EPOCHS`].
///
/// # Errors
///
/// `Binding` if `new` is not exactly one past the highest epoch of `old` or is not marked
/// active, `Limit` if the live epochs alone would pass [`MAX_EPOCHS`].
pub fn rotated_set(old: &[EpochEntry], new: EpochEntry) -> Result<Vec<EpochEntry>, FormatError> {
    let next = old.last().map_or(1, |last| u64::from(last.epoch.get()) + 1);
    if new.state != EpochState::Active || u64::from(new.epoch.get()) != next {
        return Err(FormatError::Binding);
    }
    let mut set: Vec<EpochEntry> = old
        .iter()
        .map(|entry| match entry.state {
            EpochState::Retired | EpochState::Grace | EpochState::Verified => *entry,
            // The active one and one still draining: this root uses neither any more.
            EpochState::Active | EpochState::Draining => EpochEntry {
                state: EpochState::Verified,
                ..*entry
            },
        })
        .collect();
    set.push(new);
    let excess = set.len().saturating_sub(MAX_EPOCHS);
    let mut dropped = 0;
    set.retain(|entry| {
        let drop = dropped < excess && entry.state == EpochState::Retired;
        dropped += usize::from(drop);
        !drop
    });
    if set.len() > MAX_EPOCHS {
        return Err(FormatError::Limit);
    }
    Ok(set)
}

/// The epochs of `set` that are not retired: the ones a root still needs a key file for. A caller
/// that decides which epochs may be retired takes the union of this over every retained root,
/// snapshot and window and gives it to [`advance_set`] as `needed` (FS-47, FS-91).
#[must_use]
pub fn live_epochs(set: &[EpochEntry]) -> Vec<Epoch> {
    set.iter()
        .filter(|entry| entry.state != EpochState::Retired)
        .map(|entry| entry.epoch)
        .collect()
}

/// The epochs of `set` that are retired: what a reader gives `crypthix_keys::unlock` as
/// `UnlockHints::retired_epochs`, so their key files, which stay until E8 deletes them, are
/// skipped unread (FS-47).
#[must_use]
pub fn retired_epochs(set: &[EpochEntry]) -> Vec<Epoch> {
    set.iter()
        .filter(|entry| entry.state == EpochState::Retired)
        .map(|entry| entry.epoch)
        .collect()
}

/// The lowest epoch of `set` that is not retired, for `UnlockHints::oldest_live_epoch`: every
/// epoch below it is retired or was dropped from the capped list of retired entries (FS-90), so
/// its key file need not be read.
#[must_use]
pub fn oldest_live_epoch(set: &[EpochEntry]) -> Option<Epoch> {
    set.iter()
        .filter(|entry| entry.state != EpochState::Retired)
        .map(|entry| entry.epoch)
        .min()
}

/// Moves replaced epochs along: `Verified` becomes `Grace`, and a `Grace` epoch becomes
/// `Retired` once its grace period has passed and no retained root still lists it live.
/// `replaced_at` gives, for each epoch, the creation time of the epoch that replaced it (read
/// from that key file); an epoch with no entry is never retired. `needed` lists the epochs that
/// any retained root, snapshot or window still names as live (FS-91, FS-47): none of them is
/// retired. The active epoch and `Draining` ones are untouched.
#[must_use]
pub fn advance_set(
    set: &[EpochEntry],
    replaced_at: &[(Epoch, u64)],
    needed: &[Epoch],
    now: u64,
    policy: RotationPolicy,
) -> Vec<EpochEntry> {
    set.iter()
        .map(|entry| {
            let state = match entry.state {
                EpochState::Verified | EpochState::Grace => {
                    let replaced = replaced_at
                        .iter()
                        .find(|(epoch, _)| *epoch == entry.epoch)
                        .map(|(_, at)| *at);
                    let over = replaced
                        .and_then(|at| at.checked_add(policy.grace_secs))
                        .is_some_and(|end| now >= end);
                    if over && !needed.contains(&entry.epoch) {
                        EpochState::Retired
                    } else {
                        EpochState::Grace
                    }
                }
                other => other,
            };
            EpochEntry { state, ..*entry }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypthix_crypto::hash::Hash32;

    fn epoch(n: u32) -> Epoch {
        Epoch::try_new(n).expect("non-zero")
    }

    fn entry(n: u32, state: EpochState) -> EpochEntry {
        EpochEntry {
            epoch: epoch(n),
            file_hash: Hash32::try_from_bytes([u8::try_from(n).expect("small") + 1; 32])
                .expect("non-zero"),
            state,
        }
    }

    #[test]
    fn a_root_needs_every_epoch_it_lists_but_the_retired_ones() {
        let set = [
            entry(1, EpochState::Retired),
            entry(2, EpochState::Grace),
            entry(3, EpochState::Verified),
            entry(4, EpochState::Draining),
            entry(5, EpochState::Active),
        ];
        let live: Vec<u32> = live_epochs(&set).iter().map(|e| e.get()).collect();
        assert_eq!(live, [2, 3, 4, 5]);
        let retired: Vec<u32> = retired_epochs(&set).iter().map(|e| e.get()).collect();
        assert_eq!(retired, [1]);
        assert_eq!(oldest_live_epoch(&set).map(Epoch::get), Some(2));
        assert_eq!(oldest_live_epoch(&[entry(1, EpochState::Retired)]), None);
    }

    #[test]
    fn a_rotation_is_due_after_the_interval_and_never_by_a_clock_that_went_back() {
        let policy = RotationPolicy::default();
        let day = policy.interval_secs;
        assert_eq!(day, 86_400);
        assert!(!rotation_due(1_000, 1_000 + day - 1, policy));
        assert!(rotation_due(1_000, 1_000 + day, policy));
        assert!(rotation_due(1_000, u64::MAX, policy));
        assert!(!rotation_due(1_000, 999, policy), "a clock behind the file");
        assert!(!rotation_due(u64::MAX, u64::MAX, policy), "no overflow");
        let never = RotationPolicy {
            interval_secs: u64::MAX,
            ..policy
        };
        assert!(!rotation_due(5, u64::MAX, never));
    }

    #[test]
    fn a_rotation_makes_the_new_epoch_the_only_active_one() {
        let old = [entry(1, EpochState::Verified), entry(2, EpochState::Active)];
        let set = rotated_set(&old, entry(3, EpochState::Active)).expect("rotates");
        let states: Vec<_> = set.iter().map(|e| (e.epoch.get(), e.state)).collect();
        assert_eq!(
            states,
            [
                (1, EpochState::Verified),
                (2, EpochState::Verified),
                (3, EpochState::Active)
            ]
        );
        assert_eq!(set[2].file_hash, entry(3, EpochState::Active).file_hash);
    }

    #[test]
    fn the_new_epoch_must_be_the_next_one_and_active() {
        let old = [entry(4, EpochState::Active)];
        for (n, state) in [
            (4, EpochState::Active),
            (3, EpochState::Active),
            (6, EpochState::Active),
            (5, EpochState::Draining),
            (5, EpochState::Verified),
        ] {
            assert_eq!(
                rotated_set(&old, entry(n, state)),
                Err(FormatError::Binding),
                "{n} {state:?}"
            );
        }
        assert!(rotated_set(&old, entry(5, EpochState::Active)).is_ok());
        assert_eq!(
            rotated_set(&[], entry(1, EpochState::Active)).map(|s| s.len()),
            Ok(1)
        );
        assert_eq!(
            rotated_set(&[], entry(2, EpochState::Active)),
            Err(FormatError::Binding)
        );
    }

    #[test]
    fn retired_entries_are_dropped_oldest_first_only_to_stay_within_the_cap() {
        // 60 retired, 3 live, then a rotation: 64 entries fit.
        let mut old: Vec<EpochEntry> = (1..=60).map(|n| entry(n, EpochState::Retired)).collect();
        old.extend((61..=63).map(|n| entry(n, EpochState::Grace)));
        old.push(entry(64, EpochState::Active));
        assert_eq!(old.len(), 64);
        let set = rotated_set(&old, entry(65, EpochState::Active)).expect("rotates");
        assert_eq!(set.len(), MAX_EPOCHS);
        assert_eq!(set[0].epoch.get(), 2, "the oldest retired one went");
        assert_eq!(set.last().map(|e| e.epoch.get()), Some(65));
        // The live ones alone at the cap: refused with the exact error, nothing dropped.
        let cap = u32::try_from(MAX_EPOCHS).expect("small");
        let live: Vec<EpochEntry> = (1..cap)
            .map(|n| entry(n, EpochState::Grace))
            .chain([entry(cap, EpochState::Active)])
            .collect();
        assert_eq!(
            rotated_set(&live, entry(cap + 1, EpochState::Active)),
            Err(FormatError::Limit)
        );
    }

    #[test]
    fn grace_starts_for_a_verified_epoch_and_ends_only_when_nothing_needs_it() {
        let policy = RotationPolicy::default();
        let grace = policy.grace_secs;
        let set = [
            entry(1, EpochState::Verified),
            entry(2, EpochState::Grace),
            entry(3, EpochState::Active),
        ];
        let replaced = [(epoch(1), 100), (epoch(2), 200)];
        let state_of = |set: &[EpochEntry], n: u32| {
            set.iter()
                .find(|e| e.epoch.get() == n)
                .map(|e| e.state)
                .expect("listed")
        };
        // Before the grace has passed: Verified becomes Grace, nothing is retired.
        let early = advance_set(&set, &replaced, &[], 100 + grace - 1, policy);
        assert_eq!(state_of(&early, 1), EpochState::Grace);
        assert_eq!(state_of(&early, 2), EpochState::Grace);
        // After: both are retired.
        let late = advance_set(&set, &replaced, &[], 200 + grace, policy);
        assert_eq!(state_of(&late, 1), EpochState::Retired);
        assert_eq!(state_of(&late, 2), EpochState::Retired);
        assert_eq!(
            state_of(&late, 3),
            EpochState::Active,
            "never the active one"
        );
        // A retained root that still lists epoch 2 keeps it.
        let held = advance_set(&set, &replaced, &[epoch(2)], 200 + grace, policy);
        assert_eq!(state_of(&held, 1), EpochState::Retired);
        assert_eq!(state_of(&held, 2), EpochState::Grace);
        // An epoch whose replacement time is not known is never retired.
        let unknown = advance_set(&set, &[], &[], u64::MAX, policy);
        assert_eq!(state_of(&unknown, 1), EpochState::Grace);
        assert_eq!(state_of(&unknown, 2), EpochState::Grace);
        // A clock behind the replacement time retires nothing.
        let behind = advance_set(&set, &replaced, &[], 0, policy);
        assert_eq!(state_of(&behind, 2), EpochState::Grace);
    }

    #[test]
    fn a_draining_epoch_is_left_alone_and_retired_ones_stay_retired() {
        let policy = RotationPolicy::default();
        let set = [
            entry(1, EpochState::Retired),
            entry(2, EpochState::Draining),
            entry(3, EpochState::Active),
        ];
        let replaced = [(epoch(1), 0), (epoch(2), 0)];
        let next = advance_set(&set, &replaced, &[], u64::MAX, policy);
        assert_eq!(next, set.to_vec());
    }
}

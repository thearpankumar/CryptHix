//! Monotonicity of roots (FS-80, FS-18, FS-77): a pure check against the last root a device
//! accepted.

use crypthix_crypto::hash::Hash32;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceSetSeq, KeyringGen, RootSeq};
use crypthix_types::registry::Features;
use crypthix_types::snapshot_lock::SnapshotLock;

use crate::root::VerifiedRoot;
use crate::root::fields::RootFields;

/// What a device remembers of the newest root it accepted (FS-81 keeps it in the device state).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AcceptedRoot {
    root_seq: RootSeq,
    root_hash: Hash32,
    min_format_version: u16,
    device_set_seq: DeviceSetSeq,
    features_seen: Features,
    keyring_gen: Option<KeyringGen>,
    /// The tick counter and next pending number of the accepted root's lock (14.1, v0.56).
    lock_floor: Option<(u64, u64)>,
}

impl AcceptedRoot {
    /// A remembered root, from the device state.
    #[must_use]
    pub const fn from_state(
        root_seq: RootSeq,
        root_hash: Hash32,
        min_format_version: u16,
        device_set_seq: DeviceSetSeq,
        features_seen: Features,
    ) -> Self {
        Self {
            root_seq,
            root_hash,
            min_format_version,
            device_set_seq,
            features_seen,
            keyring_gen: None,
            lock_floor: None,
        }
    }

    /// The same state with the keyring generation of the accepted root. A device state of
    /// FS-81 holds none, so [`from_state`](Self::from_state) leaves it unknown and nothing is
    /// compared against it; a root a caller has opened gives it ([`OpenedRoot::accepted`](crate::root::OpenedRoot::accepted)).
    #[must_use]
    pub const fn with_keyring_gen(mut self, keyring_gen: KeyringGen) -> Self {
        self.keyring_gen = Some(keyring_gen);
        self
    }

    /// The same state with the tick counter and the next pending number of the accepted root's
    /// snapshot lock; like the keyring generation, a device state holds neither.
    #[must_use]
    pub const fn with_snapshot_lock(mut self, ticks: u64, next_id: u64) -> Self {
        self.lock_floor = Some((ticks, next_id));
        self
    }

    /// A root's snapshot lock does not lower the tick counter or the next pending number of the
    /// accepted root (`Rollback`, format spec 14.1, v0.57): a lower counter would shorten the
    /// delay of a change and a lower number would give a pending number twice. With no lock
    /// state known, nothing is checked.
    ///
    /// # Errors
    ///
    /// [`FormatError::Rollback`] for a lower counter or number.
    pub fn check_snapshot_lock(&self, next: &SnapshotLock) -> Result<(), FormatError> {
        match self.lock_floor {
            Some((ticks, next_id)) if next.ticks < ticks || next.next_id < next_id => {
                Err(FormatError::Rollback)
            }
            _ => Ok(()),
        }
    }

    /// The keyring generation of the accepted root, if known.
    #[must_use]
    pub const fn keyring_gen(&self) -> Option<KeyringGen> {
        self.keyring_gen
    }

    /// A root names a keyring generation that is not below the accepted root's: a lower one is
    /// the keyring of a rolled-back root and is refused (`Rollback`, format spec FS-80). The
    /// generation is in the sealed part, so a reader checks it after step 6 and a writer before
    /// it seals; with no generation known, nothing is checked.
    ///
    /// # Errors
    ///
    /// [`FormatError::Rollback`] for a lower generation.
    pub fn check_keyring_gen(&self, next: KeyringGen) -> Result<(), FormatError> {
        match self.keyring_gen {
            Some(accepted) if next < accepted => Err(FormatError::Rollback),
            _ => Ok(()),
        }
    }

    /// Whether `next` may follow this root when writing or when filling a gap: sequence one
    /// higher, `prev_root_hash` equal to this root's hash, no lower device set, minimum format
    /// or feature set (FS-80, FS-77, FS-18, FS-81).
    ///
    /// # Errors
    ///
    /// The errors of monotonicity (see [`LastAccepted`]): `Rollback` for a lower sequence, a
    /// device set or a minimum format, `Fork` for another root at this sequence or a
    /// `prev_root_hash` that is not this root's, `Downgrade` for a minimum format or feature set
    /// below what was seen. Not a direct successor otherwise: `Rollback` for this very root
    /// again (it is not newer), `Binding` for a root that skips some (its link to this one is
    /// not what refers to it; fill the gap root by root, each against the one before).
    pub fn check_successor(&self, next: &VerifiedRoot) -> Result<(), FormatError> {
        match LastAccepted::Root(*self).check(&next.fields, &next.root_hash)? {
            Chain::Direct => Ok(()),
            Chain::Same => Err(FormatError::Rollback),
            _ => Err(FormatError::Binding),
        }
    }

    /// Its sequence number.
    #[must_use]
    pub const fn root_seq(&self) -> RootSeq {
        self.root_seq
    }

    /// `H(hash/root-chain, root file)`, which the next root's `prev_root_hash` must equal.
    #[must_use]
    pub const fn root_hash(&self) -> &Hash32 {
        &self.root_hash
    }
}

/// The last root a device accepted, or explicitly none. There is no default of 0 here: a device
/// that has no state is a case of its own (a fresh install, a recovery, a lost `device/`
/// folder), which accepts any validly signed root until E18 (format spec 2.2), and the go-tuf
/// flaw of CVE-2022-29173 was to compare against a missing state as if it were 0.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LastAccepted {
    /// The device holds no state.
    Nothing,
    /// The newest root it accepted.
    Root(AcceptedRoot),
}

/// How a verified root links to the last accepted one.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Chain {
    /// Sequence 1, with no previous root.
    Start,
    /// The device has no state, so the link to the previous root cannot be checked.
    Unanchored,
    /// The very root the device accepted.
    Same,
    /// The next root: sequence one higher, `prev_root_hash` the accepted root's hash.
    Direct,
    /// Newer, with `skipped` roots in between that this device did not see. The chain through
    /// them is unchecked: fetch them and check each link ([`AcceptedRoot::check_successor`]) to
    /// close it.
    Gap {
        /// How many roots lie between the accepted one and this.
        skipped: u64,
    },
}

impl LastAccepted {
    /// Checks `fields` of the root whose chain hash is `root_hash` against the last accepted
    /// root, in this order: the sequence (`Rollback` below it, `Fork` for another root at it), the
    /// device set sequence (`Rollback`), the minimum format (`Downgrade`), the feature bits seen
    /// (`Downgrade`) and, for the next root, `prev_root_hash` (`Fork`).
    pub(crate) fn check(
        &self,
        fields: &RootFields,
        root_hash: &Hash32,
    ) -> Result<Chain, FormatError> {
        let Self::Root(last) = self else {
            return Ok(if fields.root_seq == RootSeq::FIRST {
                Chain::Start
            } else {
                Chain::Unanchored
            });
        };
        if fields.root_seq < last.root_seq {
            return Err(FormatError::Rollback);
        }
        if fields.root_seq == last.root_seq {
            // Hash32 equality runs in constant time (FS-15).
            return if *root_hash == last.root_hash {
                Ok(Chain::Same)
            } else {
                Err(FormatError::Fork)
            };
        }
        if fields.device_set_seq < last.device_set_seq {
            return Err(FormatError::Rollback);
        }
        if fields.min_format_version < last.min_format_version
            || !fields.features.contains(last.features_seen)
        {
            return Err(FormatError::Downgrade);
        }
        // `root_seq` is above the last one, so the difference is at least 1.
        let skipped = fields.root_seq.get() - last.root_seq.get() - 1;
        if skipped > 0 {
            return Ok(Chain::Gap { skipped });
        }
        if fields.prev_root_hash.as_ref() == Some(&last.root_hash) {
            Ok(Chain::Direct)
        } else {
            Err(FormatError::Fork)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root::fields::tests::fields;
    use crate::table::test_support::hash;

    fn last(seq: u64) -> AcceptedRoot {
        AcceptedRoot::from_state(
            RootSeq::try_new(seq).expect("non-zero"),
            hash(3),
            0,
            DeviceSetSeq::try_new(6).expect("non-zero"),
            Features::EMPTY,
        )
    }

    /// The fields of a root at `seq` whose `prev_root_hash` is `hash(3)`, the hash of `last`.
    fn check(
        last: &LastAccepted,
        edit: impl FnOnce(&mut RootFields),
    ) -> Result<Chain, FormatError> {
        let mut root = fields(2);
        edit(&mut root);
        last.check(&root, &hash(99))
    }

    fn at(seq: u64) -> impl FnOnce(&mut RootFields) {
        move |root| {
            root.root_seq = RootSeq::try_new(seq).expect("non-zero");
            root.prev_root_hash = (seq != 1).then(|| hash(3));
        }
    }

    #[test]
    fn no_state_is_its_own_case_and_accepts_any_sequence() {
        assert_eq!(check(&LastAccepted::Nothing, at(1)), Ok(Chain::Start));
        assert_eq!(check(&LastAccepted::Nothing, at(2)), Ok(Chain::Unanchored));
        assert_eq!(
            check(&LastAccepted::Nothing, at(u64::MAX)),
            Ok(Chain::Unanchored)
        );
    }

    #[test]
    fn older_is_rollback_the_same_root_is_same_and_another_at_that_sequence_is_a_fork() {
        let state = LastAccepted::Root(last(5));
        for seq in [1, 4] {
            assert_eq!(check(&state, at(seq)), Err(FormatError::Rollback), "{seq}");
        }
        let same = |root: &mut RootFields| at(5)(root);
        let state_same = LastAccepted::Root(AcceptedRoot::from_state(
            RootSeq::try_new(5).expect("non-zero"),
            hash(99),
            0,
            DeviceSetSeq::try_new(6).expect("non-zero"),
            Features::EMPTY,
        ));
        assert_eq!(check(&state_same, same), Ok(Chain::Same));
        assert_eq!(check(&state, same), Err(FormatError::Fork));
    }

    #[test]
    fn the_next_root_must_name_the_accepted_hash_and_a_gap_is_explicit() {
        let state = LastAccepted::Root(last(5));
        assert_eq!(check(&state, at(6)), Ok(Chain::Direct));
        assert_eq!(
            check(&state, |root| {
                at(6)(root);
                root.prev_root_hash = Some(hash(4));
            }),
            Err(FormatError::Fork)
        );
        assert_eq!(check(&state, at(7)), Ok(Chain::Gap { skipped: 1 }));
        assert_eq!(check(&state, at(100)), Ok(Chain::Gap { skipped: 94 }));
        // A gap cannot check the link, so a hash that is not the accepted one is no error.
        assert_eq!(
            check(&state, |root| {
                at(8)(root);
                root.prev_root_hash = Some(hash(4));
            }),
            Ok(Chain::Gap { skipped: 2 })
        );
        let top = LastAccepted::Root(last(u64::MAX));
        assert_eq!(check(&top, at(u64::MAX - 1)), Err(FormatError::Rollback));
    }

    #[test]
    fn the_device_set_the_minimum_format_and_the_features_may_not_go_down() {
        let remembered = AcceptedRoot::from_state(
            RootSeq::try_new(5).expect("non-zero"),
            hash(3),
            1,
            DeviceSetSeq::try_new(6).expect("non-zero"),
            Features::new(2, 0, 0),
        );
        let state = LastAccepted::Root(remembered);
        let next = |root: &mut RootFields| {
            at(6)(root);
            root.min_format_version = 1;
            root.features = Features::new(2, 0, 0);
        };
        assert_eq!(check(&state, next), Ok(Chain::Direct));
        let lower_set = |root: &mut RootFields| {
            next(root);
            root.device_set_seq = DeviceSetSeq::try_new(5).expect("non-zero");
        };
        assert_eq!(check(&state, lower_set), Err(FormatError::Rollback));
        let lower_min = |root: &mut RootFields| {
            next(root);
            root.min_format_version = 0;
        };
        assert_eq!(check(&state, lower_min), Err(FormatError::Downgrade));
        let fewer = |root: &mut RootFields| {
            next(root);
            root.features = Features::EMPTY;
        };
        assert_eq!(check(&state, fewer), Err(FormatError::Downgrade));
        let more = |root: &mut RootFields| {
            next(root);
            root.features = Features::new(6, 0, 0);
            root.device_set_seq = DeviceSetSeq::try_new(7).expect("non-zero");
            root.min_format_version = 2;
        };
        assert_eq!(check(&state, more), Ok(Chain::Direct));
    }

    #[test]
    fn two_failures_are_reported_in_the_order_of_the_checks() {
        let remembered = AcceptedRoot::from_state(
            RootSeq::try_new(5).expect("non-zero"),
            hash(3),
            1,
            DeviceSetSeq::try_new(6).expect("non-zero"),
            Features::new(2, 0, 0),
        );
        let state = LastAccepted::Root(remembered);
        let all_wrong = |seq: u64| {
            move |root: &mut RootFields| {
                at(seq)(root);
                root.prev_root_hash = Some(hash(4));
                root.device_set_seq = DeviceSetSeq::try_new(1).expect("non-zero");
                root.min_format_version = 0;
                root.features = Features::EMPTY;
            }
        };
        // Sequence first: older is Rollback and another root at it a Fork, before anything else.
        assert_eq!(check(&state, all_wrong(4)), Err(FormatError::Rollback));
        assert_eq!(check(&state, all_wrong(5)), Err(FormatError::Fork));
        // Then the device set (Rollback), the minimum format, the features (both Downgrade) and
        // last the link.
        assert_eq!(check(&state, all_wrong(6)), Err(FormatError::Rollback));
        let fix_set = |seq: u64| {
            move |root: &mut RootFields| {
                all_wrong(seq)(root);
                root.device_set_seq = DeviceSetSeq::try_new(6).expect("non-zero");
            }
        };
        assert_eq!(check(&state, fix_set(6)), Err(FormatError::Downgrade));
        let fix_format = move |root: &mut RootFields| {
            fix_set(6)(root);
            root.min_format_version = 1;
        };
        assert_eq!(check(&state, fix_format), Err(FormatError::Downgrade));
        let fix_features = move |root: &mut RootFields| {
            fix_format(root);
            root.features = Features::new(2, 0, 0);
        };
        assert_eq!(check(&state, fix_features), Err(FormatError::Fork));
    }
}

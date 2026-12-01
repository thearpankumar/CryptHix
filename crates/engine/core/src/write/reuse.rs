//! What a commit may keep of the base root's trees and reuse of its blobs (FS-91).

use std::collections::BTreeMap;

use crypthix_types::id::Epoch;

use crypthix_types::format_error::FormatError;

use crate::blob::SplitKey;
use crate::error::{ReadError, WriteError};
use crate::pack::LocKey;
use crate::read::{CandidateSet, VaultReader};
use crate::table::{BlobRef, LocationEntry, PackRecord};
use crate::tree::{
    NodePlacer, NodeSource, RebuildError, TreeEntry, TreeReader, TreeRef, TreeRoot, edit_avoiding,
};
use crate::write::limits::WriterLimits;

/// Whether an edit may keep nodes of the base root's own trees.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Reuse<'g> {
    /// Keep a node of the base tree that names this (the active) epoch.
    Nodes(Epoch),
    /// As `Nodes`, but a node in a pack that has a candidate shard is not kept (the tree is
    /// built whole if an edit would keep one): the root names candidates that were read.
    Avoiding(Epoch, &'g CandidateSet),
    /// Keep nothing: rebuild each tree whole and store every node again (the safe rule, for a
    /// commit that changes the list of candidates or whose list cannot be read here).
    Nothing,
}

impl Reuse<'_> {
    /// Edits or rebuilds `old`; `avoid` says, for the tree's kind of reference, whether the node
    /// it names lies in a pack with a candidate shard.
    pub(crate) fn apply<E, R, S, P, F>(
        self,
        old: &mut TreeReader<'_, E, R, S>,
        changes: BTreeMap<Vec<u8>, Option<E>>,
        place: P,
        split: &SplitKey,
        avoid: F,
    ) -> Result<TreeRoot<R>, RebuildError>
    where
        E: TreeEntry + Clone,
        R: TreeRef,
        S: NodeSource<R>,
        P: NodePlacer<Ref = R>,
        F: Fn(&R, &CandidateSet) -> Result<bool, ReadError>,
    {
        match self {
            Reuse::Nodes(active) => crate::tree::edit(old, changes, place, split, active),
            Reuse::Avoiding(active, set) => {
                let avoid = |reference: &R| avoid(reference, set);
                edit_avoiding(old, changes, place, split, active, Some(&avoid))
            }
            Reuse::Nothing => crate::tree::rebuild(old, changes, place, split),
        }
    }
}

/// What a caller makes of a blob the location tree does not hold (`Ok(None)`), told apart from
/// every error of the lookup.
#[derive(Clone, Copy)]
pub(crate) enum Absent<'o> {
    /// The blob belongs to the base root's trees (a kept node, a manifest the base lists): an
    /// entry that is missing is damage, an exact error.
    Error,
    /// A blob of an earlier version that is offered for reuse: with no entry it is not reused
    /// and the chunk is stored again.
    Avoid,
    /// A blob that this commit may have stored itself: safe, with no entry in the base, only if
    /// the commit's own record of what it wrote holds exactly this blob.
    SafeIfStored(&'o BTreeMap<Vec<u8>, Option<LocationEntry>>),
}

/// The list as a unit test's seam leaves it (the identity in a production build).
#[cfg(test)]
fn with_test_extras(mut set: CandidateSet) -> CandidateSet {
    for shard in crate::tree::fault::extra_candidates() {
        set.insert_for_test(shard);
    }
    set
}

/// The list as read.
#[cfg(not(test))]
const fn with_test_extras(set: CandidateSet) -> CandidateSet {
    set
}

impl Absent<'_> {
    /// Whether the blob is avoided when the location tree has no entry for it.
    pub(crate) fn resolve(self, loc_key: &LocKey) -> Result<bool, ReadError> {
        match self {
            Absent::Avoid => Ok(true),
            Absent::SafeIfStored(_) if self.stored(loc_key) => Ok(false),
            Absent::Error | Absent::SafeIfStored(_) => Err(FormatError::Binding.into()),
        }
    }

    /// Whether the commit's own record holds exactly this blob.
    pub(crate) fn stored(self, loc_key: &LocKey) -> bool {
        matches!(self, Absent::SafeIfStored(stored)
            if matches!(stored.get(loc_key.as_bytes()), Some(Some(entry)) if entry.loc_key == *loc_key))
    }
}

/// Whether a pack record has a shard the root lists as a candidate: a pack with any candidate
/// shard is unusable for reuse, since sweeping that shard damages the pack (k = 1: it is the
/// pack).
pub(crate) fn record_has_candidate(set: &CandidateSet, record: &PackRecord) -> bool {
    record.shard_ids.iter().any(|shard| set.contains(shard))
}

/// What the commit may reuse of the base root's trees and blobs (FS-91).
pub(crate) enum Gate {
    /// The root lists no candidate (and neither does the one being written): reuse as usual.
    Open,
    /// The list is not the base root's own, so it cannot be read here (a commit that marks or
    /// unmarks is the local storage item's): nothing is reused and every tree is written whole.
    Closed,
    /// The base root's list, read and verified in this commit and carried over unchanged: a node
    /// or blob is reused unless its pack has a candidate shard.
    Candidates(CandidateSet),
}

impl Gate {
    /// The gate for a commit on `base` that names `new_list` in its root. `marking` is set when
    /// the commit writes a candidate tree of its own. The base list is read through the base
    /// reader (every node verified, at most `limits.candidate_entries` entries) before anything is
    /// written, so a damaged, missing, oversized or wrong list is an error with no shard stored.
    ///
    /// # Errors
    ///
    /// The error of reading the candidate tree.
    pub(crate) fn decide(
        base: Option<&VaultReader<'_>>,
        base_list: Option<&TreeRoot<BlobRef>>,
        new_list: Option<&TreeRoot<BlobRef>>,
        marking: bool,
        limits: &WriterLimits,
    ) -> Result<Self, WriteError> {
        // A tree of no entries holds no candidate, whatever it names.
        let named = |list: Option<&TreeRoot<BlobRef>>| list.filter(|tree| tree.count > 0).cloned();
        let (base_list, new_list) = (named(base_list), named(new_list));
        match (base_list, new_list, base) {
            (None, None, _) if !marking => Ok(Gate::Open),
            (Some(old), Some(new), Some(reader)) if old == new && !marking => Ok(Gate::Candidates(
                with_test_extras(reader.candidates(Some(&old), limits.candidate_entries)?),
            )),
            // A list the commit did not write and the base does not hold must still be readable
            // (its nodes verified, within the bound): a root that names one nobody can read would
            // make every later commit fail, and a writer refuses what a reader rejects (FS-95).
            (_, Some(new), Some(reader)) if !marking => {
                reader.candidates(Some(&new), limits.candidate_entries)?;
                Ok(Gate::Closed)
            }
            // With no base there is no node to read, so the list names nothing that exists.
            (_, Some(_), None) if !marking => Err(FormatError::MissingKey.into()),
            _ => Ok(Gate::Closed),
        }
    }

    /// Whether anything of the previous version or the base trees may be reused.
    ///
    /// For a chunk of the previous version this is the first of two guards. The second,
    /// `blob_avoided` with `Absent::Avoid`, runs for every chunk that would be reused, and under
    /// `Gate::Closed` it answers "avoid" for every blob it is asked about, whoever stored it:
    /// `Absent::Avoid` is never "stored by this commit" (only `Absent::SafeIfStored` can be). So
    /// with the first guard removed no chunk is reused under a closed gate either, and the first
    /// guard changes no result; what it saves is the work of listing the previous version's
    /// chunks. That is the argument, and it rests on the second guard alone: no test of results
    /// can tell the first guard from its absence, so that a break of it survives them proves
    /// nothing, and the second guard is pinned by tests that break it on its own.
    pub(crate) const fn reuses(&self) -> bool {
        !matches!(self, Gate::Closed)
    }

    /// The reuse of tree nodes this gate allows under `epoch`.
    pub(crate) const fn nodes(&self, epoch: Epoch) -> Reuse<'_> {
        match self {
            Gate::Open => Reuse::Nodes(epoch),
            Gate::Closed => Reuse::Nothing,
            Gate::Candidates(set) => Reuse::Avoiding(epoch, set),
        }
    }

    /// Whether the blob `loc_key` of the base root lies in a pack with a candidate shard. A blob
    /// the base root's location tree does not hold was stored by this commit, and its pack is
    /// new.
    ///
    /// # Errors
    ///
    /// A failed check of the location tree or the backend's error.
    pub(crate) fn blob_avoided(
        &self,
        base: &VaultReader<'_>,
        loc_key: &LocKey,
        absent: Absent<'_>,
    ) -> Result<bool, ReadError> {
        match self {
            Gate::Open => Ok(false),
            // Nothing of the base is kept, but a blob this commit stored lies in a new pack.
            Gate::Closed => Ok(!absent.stored(loc_key)),
            Gate::Candidates(set) => base.blob_pack_has_candidate(set, loc_key, absent),
        }
    }
}

#[cfg(test)]
mod tests {
    use crypthix_types::id::ShardId;

    use super::record_has_candidate;
    use crate::read::CandidateSet;
    use crate::table::test_support::record;

    #[test]
    fn one_candidate_shard_of_several_makes_the_pack_unusable() {
        let mut two = record(1, 1);
        two.k = 1;
        two.m = 1;
        two.shard_ids = vec![
            ShardId::try_from_bytes([1; 32]).expect("non-zero"),
            ShardId::try_from_bytes([2; 32]).expect("non-zero"),
        ];
        let listed = |shards: &[ShardId]| {
            let mut set = CandidateSet::default();
            for shard in shards {
                set.insert_for_test(*shard);
            }
            set
        };
        assert!(record_has_candidate(&listed(&two.shard_ids[..1]), &two));
        assert!(record_has_candidate(&listed(&two.shard_ids[1..]), &two));
        assert!(record_has_candidate(&listed(&two.shard_ids), &two));
        assert!(!record_has_candidate(&listed(&[]), &two));
        let other = ShardId::try_from_bytes([3; 32]).expect("non-zero");
        assert!(!record_has_candidate(&listed(&[other]), &two));
    }
}

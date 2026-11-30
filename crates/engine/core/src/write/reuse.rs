//! What a commit may keep of the base root's trees and reuse of its blobs (FS-91).

use std::collections::BTreeMap;

use crypthix_types::id::Epoch;

use crate::blob::SplitKey;
use crate::error::{ReadError, WriteError};
use crate::pack::LocKey;
use crate::read::{CandidateSet, VaultReader};
use crate::table::{BlobRef, PackRecord};
use crate::tree::edit_avoiding;
use crate::tree::{
    NodePlacer, NodeSource, RebuildError, TreeEntry, TreeReader, TreeRef, TreeRoot,
    TreeRoot as Root,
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
    pub(crate) fn apply<E, R, S, P>(
        self,
        old: &mut TreeReader<'_, E, R, S>,
        changes: BTreeMap<Vec<u8>, Option<E>>,
        place: P,
        split: &SplitKey,
        avoid: &dyn Fn(&R, &CandidateSet) -> Result<bool, ReadError>,
    ) -> Result<TreeRoot<R>, RebuildError>
    where
        E: TreeEntry + Clone,
        R: TreeRef,
        S: NodeSource<R>,
        P: NodePlacer<Ref = R>,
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
        base_list: Option<&Root<BlobRef>>,
        new_list: Option<&Root<BlobRef>>,
        marking: bool,
        limits: &WriterLimits,
    ) -> Result<Self, WriteError> {
        // A tree of no entries holds no candidate, whatever it names.
        let named = |list: Option<&Root<BlobRef>>| list.filter(|tree| tree.count > 0).cloned();
        let (base_list, new_list) = (named(base_list), named(new_list));
        match (base_list, new_list, base) {
            (None, None, _) if !marking => Ok(Gate::Open),
            (Some(old), Some(new), Some(reader)) if old == new && !marking => Ok(Gate::Candidates(
                reader.candidates(Some(&old), limits.candidate_entries)?,
            )),
            _ => Ok(Gate::Closed),
        }
    }

    /// Whether anything of the previous version or the base trees may be reused.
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
    ) -> Result<bool, ReadError> {
        match self {
            Gate::Open => Ok(false),
            Gate::Closed => Ok(true),
            Gate::Candidates(set) => base.blob_pack_has_candidate(set, loc_key),
        }
    }
}

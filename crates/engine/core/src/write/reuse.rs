//! What a commit may keep of the base root's trees.

use std::collections::BTreeMap;

use crypthix_types::id::Epoch;

use crate::blob::SplitKey;
use crate::tree::{NodePlacer, NodeSource, RebuildError, TreeEntry, TreeReader, TreeRef, TreeRoot};

/// Whether an edit may keep nodes of the base root's own trees.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Reuse {
    /// Keep a node of the base tree that names this (the active) epoch.
    Nodes(Epoch),
    /// Keep nothing: rebuild each tree whole and store every node again (FS-91: while the root
    /// names garbage-collection candidates, a kept node could lie in a pack that is one).
    Nothing,
}

impl Reuse {
    /// Edits or rebuilds `old`.
    pub(crate) fn apply<E, R, S, P>(
        self,
        old: &mut TreeReader<'_, E, R, S>,
        changes: BTreeMap<Vec<u8>, Option<E>>,
        place: P,
        split: &SplitKey,
    ) -> Result<TreeRoot<R>, RebuildError>
    where
        E: TreeEntry + Clone,
        R: TreeRef,
        S: NodeSource<R>,
        P: NodePlacer<Ref = R>,
    {
        match self {
            Reuse::Nodes(active) => crate::tree::edit(old, changes, place, split, active),
            Reuse::Nothing => crate::tree::rebuild(old, changes, place, split),
        }
    }
}

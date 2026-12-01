//! Editing a tree in place of rebuilding it (format spec FS-95 items 7 to 9, part 7d2).
//!
//! An edit applies sorted changes to a tree and writes only the nodes the changes touch and their
//! paths to the root. The result is exactly the tree of a build from nothing of the same content
//! under the same key: the same cuts at every level. One implementation serves all five trees.

mod base_nodes;
#[cfg(test)]
mod cost_tests;
#[cfg(test)]
mod edit_tests;
mod edit_tree;
mod level_edit;
mod old_levels;
#[cfg(feature = "vectors")]
mod shape;

pub(crate) use base_nodes::BaseNodes;
#[cfg(test)]
pub(crate) use edit_tree::edit_tree;
pub(crate) use edit_tree::{EditOutcome, edit_tree_feed};
#[cfg(feature = "vectors")]
pub use shape::edited_shape;

use std::collections::BTreeMap;

use crypthix_types::id::Epoch;

use crate::blob::SplitKey;
use crate::error::ReadError;
use crate::tree::change_feed::{ChangeFeed, MapFeed};
use crate::tree::node_placer::Lent;
use crate::tree::{
    NodeLimits, NodePlacer, NodeSource, RebuildError, TreeEntry, TreeReader, TreeRef, TreeRoot,
};

/// Nodes the edit must not keep: `Ok(true)` for a reference that names a node in a pack that the
/// root lists as a garbage-collection candidate (FS-91). An error is the read's.
pub(crate) type Avoid<'a, R> = Option<&'a dyn Fn(&R) -> Result<bool, ReadError>>;

/// Applies `changes` to the tree of `old` and returns its root: `Some(entry)` adds or replaces
/// the entry under that key, `None` removes it (a key that is not there is ignored). Only the
/// nodes the changes touch are read and stored, with their paths to the root, and nodes that come
/// out as they were are kept by their old reference; the result is the tree that
/// [`TreeWriter`](crate::tree::TreeWriter) builds from nothing for the same content under
/// `split` (FS-95 item 9). If nothing changes, the old root is returned and `place` is never
/// called. [`rebuild`](crate::tree::rebuild) is the full rebuild, for a re-seal under another
/// epoch's key (FS-90) and for tests.
///
/// `active` is the epoch of the key that writes: nodes of the old tree are kept only if they name
/// it, and a tree whose root or any node an edit would keep names another epoch is rebuilt whole
/// (a re-seal part way, FS-90).
///
/// # Errors
///
/// [`RebuildError::Read`] for the first error of an old node it reads, [`RebuildError::Write`]
/// for an error of `place`, `Schema` if an added entry's key is not the one it is listed under
/// and `Binding` if `split` is another kind's key.
pub fn edit<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    changes: BTreeMap<Vec<u8>, Option<E>>,
    place: P,
    split: &SplitKey,
    active: Epoch,
) -> Result<TreeRoot<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    edit_with(
        old,
        changes,
        place,
        split,
        NodeLimits::for_writing(),
        active,
    )
}

/// [`edit`] that keeps no node `avoid` names, the root included: such a tree is built whole.
///
/// # Errors
///
/// As [`edit`], and [`RebuildError::Read`] for an error of `avoid`.
pub(crate) fn edit_avoiding<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    changes: BTreeMap<Vec<u8>, Option<E>>,
    place: P,
    split: &SplitKey,
    active: Epoch,
    avoid: Avoid<'_, R>,
) -> Result<TreeRoot<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    edit_with_avoiding(
        old,
        changes,
        place,
        split,
        NodeLimits::for_writing(),
        active,
        avoid,
    )
}

/// [`edit`] with the bounds of a node given, to test deep trees with small nodes.
pub(crate) fn edit_with<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    changes: BTreeMap<Vec<u8>, Option<E>>,
    place: P,
    split: &SplitKey,
    limits: NodeLimits,
    active: Epoch,
) -> Result<TreeRoot<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    edit_with_avoiding(old, changes, place, split, limits, active, None)
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "the changes are given by value, as every caller owns them; the feed reads them by reference"
)]
fn edit_with_avoiding<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    changes: BTreeMap<Vec<u8>, Option<E>>,
    place: P,
    split: &SplitKey,
    limits: NodeLimits,
    active: Epoch,
    avoid: Avoid<'_, R>,
) -> Result<TreeRoot<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    edit_feed(old, &MapFeed(&changes), place, split, limits, active, avoid)
}

/// [`edit_with`] over a feed of changes, read as a stream (see
/// [`ChangeFeed`](crate::tree::change_feed::ChangeFeed)): an edit that gives up and the rebuild
/// that follows each read the stream from its start and get the same changes.
pub(crate) fn edit_feed<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    changes: &dyn ChangeFeed<E>,
    place: P,
    split: &SplitKey,
    limits: NodeLimits,
    active: Epoch,
    avoid: Avoid<'_, R>,
) -> Result<TreeRoot<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    let mut place = place;
    // The old root itself is kept when nothing changes: a root in a candidate pack is not.
    let root_avoided = match avoid {
        Some(avoid) => avoid(&old.root().reference)?,
        None => false,
    };
    // A tree whose root names another epoch was cut under another key: it is rebuilt whole, the
    // first commit after a rotation (FS-90), and every node of it is stored again.
    if !root_avoided && old.root().reference.blob().epoch == Some(active) {
        match edit_tree_feed(old, changes, Lent(&mut place), split, limits, active, avoid) {
            Ok(EditOutcome::Unchanged) => return Ok(old.root().clone()),
            Ok(EditOutcome::Changed(root)) => return Ok(root),
            // A node below the root still names another epoch (a re-seal part way, FS-90): the
            // nodes the failed attempt stored belong to no tree, and the placer is told so
            // before the tree is rebuilt whole.
            Err(RebuildError::OtherEpoch) => place.abandon(),
            Err(error) => return Err(error),
        }
    }
    crate::tree::rebuild::rebuild_feed(old, changes, place, split, limits)
}

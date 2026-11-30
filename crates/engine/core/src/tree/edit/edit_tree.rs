//! The edit of one tree, level by level from the leaves up.

use crate::tree::edit::Avoid;
use std::collections::BTreeMap;

use crypthix_types::format_error::FormatError;

use crypthix_types::id::Epoch;

use crate::blob::SplitKey;
use crate::error::WriteError;
use crate::tree::edit::level_edit::{Changes, Item, LevelEditor};
use crate::tree::edit::old_levels::OldLevels;
use crate::tree::{
    MAX_DEPTH, NodeLimits, NodePlacer, NodeSource, RebuildError, TreeEntry, TreeReader, TreeRef,
    TreeRoot,
};

/// What an edit made.
#[derive(Debug)]
pub(crate) enum EditOutcome<R> {
    /// Nothing changed: the old root stands and nothing was written.
    Unchanged,
    /// The new root.
    Changed(TreeRoot<R>),
}

/// Applies `changes` to the tree of `old`: `Some(entry)` adds or replaces the entry under that
/// key, `None` removes it (a key that is not there is ignored). Only the nodes the changes touch
/// are read and written, with their paths to the root, and the result is the tree that
/// [`TreeWriter`](crate::tree::TreeWriter) builds from nothing for the same content under
/// `split` (FS-95 item 9).
///
/// An edit works one level at a time. The changes of a level become the changes of the level
/// above: the old nodes it replaced are removed there and the new ones added, until a level
/// holds one node (the root) or nothing is left to change.
///
/// # Errors
///
/// [`RebuildError::OtherEpoch`] if a node it would keep does not name the `active` epoch,
/// [`RebuildError::Read`] for the first error of an old node it reads, and
/// [`RebuildError::Write`] for an error of the placer, `Schema` if an added entry's key is not
/// the one it is listed under and `Binding` if `split` is another kind's key.
#[cfg(test)]
pub(crate) fn edit_tree<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    changes: BTreeMap<Vec<u8>, Option<E>>,
    placer: P,
    split: &SplitKey,
    limits: NodeLimits,
    active: Epoch,
) -> Result<EditOutcome<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    edit_tree_avoiding(old, changes, placer, split, limits, active, None)
}

/// [`edit_tree`] that also refuses, like a node of another epoch, to keep a node `avoid` names
/// (a node in a garbage-collection candidate pack, FS-91): the error is the same
/// [`RebuildError::OtherEpoch`], which the caller answers by building the tree whole.
///
/// # Errors
///
/// As [`edit_tree`], and [`RebuildError::Read`] for an error of `avoid`.
pub(crate) fn edit_tree_avoiding<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    changes: BTreeMap<Vec<u8>, Option<E>>,
    placer: P,
    split: &SplitKey,
    limits: NodeLimits,
    active: Epoch,
    avoid: Avoid<'_, R>,
) -> Result<EditOutcome<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    if split.kind() != E::KIND {
        return Err(WriteError::Format(FormatError::Binding).into());
    }
    if changes.iter().any(|(key, change)| {
        change
            .as_ref()
            .is_some_and(|entry| entry.key().as_ref() != key.as_slice())
    }) {
        return Err(WriteError::Format(FormatError::Schema).into());
    }
    if changes.is_empty() {
        return Ok(EditOutcome::Unchanged);
    }
    let root = old.root().clone();
    let mut levels = OldLevels::new(old, root.clone());
    let mut editor = LevelEditor::new(&mut levels, placer, split, limits, active).avoiding(avoid);
    // Every change that remains changes the tree, so no region starts for nothing.
    let changes = editor.real_changes(changes)?;
    if changes.is_empty() {
        return Ok(EditOutcome::Unchanged);
    }
    let mut changes: Changes<E, R, P::Handle> = changes
        .into_iter()
        .map(|(key, change)| (key, change.map(Item::Entry)))
        .collect();
    let mut level = 0u8;
    loop {
        if level >= MAX_DEPTH {
            return Err(WriteError::Format(FormatError::Limit).into());
        }
        let out = editor.edit_level(level, changes)?;
        if let Some(lone) = out.lone {
            return Ok(EditOutcome::Changed(editor.lone_root(level - 1, lone)?));
        }
        if let Some(nodes) = out.whole {
            match nodes.as_slice() {
                // Every entry was removed: the empty tree is one empty leaf. The tree held entries,
                // since every change that is left changes it and an empty tree has none to remove.
                [] => return Ok(EditOutcome::Changed(editor.empty_root()?)),
                // The level is one old node that came out the same. At the old root's level it
                // is the old root (the only node there) and nothing changed; below it, the levels
                // above are gone and the node is the new root (or the lowest node under it that
                // has two children).
                [(_, Some(rec))] => {
                    if level < root.level {
                        return Ok(EditOutcome::Changed(editor.kept_root(level, rec.clone())?));
                    }
                    return Ok(EditOutcome::Unchanged);
                }
                // The level is one new node: the root.
                [(node, None)] => {
                    return Ok(EditOutcome::Changed(editor.root_of(level, node)?));
                }
                _ => {}
            }
        }
        // `next` is not empty here. Every change of level 0 that is left changes a leaf, so a
        // leaf is dropped or a new one added; each level above gets that as changes, and a node
        // with a child dropped or added differs from every old node. Were it empty the loop would
        // end at `MAX_DEPTH` with `Limit`, and never answer that nothing changed.
        changes = out.next;
        level += 1;
    }
}

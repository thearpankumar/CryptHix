//! The edit of one tree, level by level from the leaves up.

use crate::tree::edit::Avoid;
use std::cell::Cell;
#[cfg(test)]
use std::collections::BTreeMap;

use crypthix_types::format_error::FormatError;

use crypthix_types::id::Epoch;

use crate::blob::SplitKey;
use crate::error::WriteError;
#[cfg(test)]
use crate::tree::change_feed::MapFeed;
use crate::tree::change_feed::{ChangeFeed, Checked};
use crate::tree::edit::level_edit::{Item, LevelChanges, LevelEditor};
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
#[expect(
    clippy::needless_pass_by_value,
    reason = "the changes are given by value, as every caller owns them; the feed reads them by reference"
)]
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
    edit_tree_feed(old, &MapFeed(&changes), placer, split, limits, active, None)
}

/// [`edit_tree`] over a feed of changes, which is read as a stream: a feed that is
/// exact (every change differs from the tree) is applied as it comes and never held; any other
/// feed has its changes that change nothing dropped first, which holds what is left.
///
/// # Errors
///
/// As [`edit_tree`], with the stream's own read error, and `Schema` for an entry listed
/// under another key than its own (found where the stream reaches it).
pub(crate) fn edit_tree_feed<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    feed: &dyn ChangeFeed<E>,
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
    let failure: Cell<Option<RebuildError>> = Cell::new(None);
    let mut stream = Checked::new(feed.stream(), &failure).peekable();
    if stream.peek().is_none() {
        return failure.take().map_or(Ok(EditOutcome::Unchanged), Err);
    }
    let root = old.root().clone();
    let mut levels = OldLevels::new(old, root.clone());
    let mut editor = LevelEditor::new(&mut levels, placer, split, limits, active).avoiding(avoid);
    // Changes that change nothing are dropped before any region starts, so no region starts for
    // nothing; an exact feed has none, and its stream is applied as it comes.
    let mut changes: LevelChanges<'_, E, R, P::Handle> = if feed.exact() {
        Box::new(stream.map(|(key, change)| (key, change.map(Item::Entry))))
    } else {
        let real = editor.real_changes(stream)?;
        if let Some(error) = failure.take() {
            return Err(error);
        }
        if real.is_empty() {
            return Ok(EditOutcome::Unchanged);
        }
        Box::new(
            real.into_iter()
                .map(|(key, change)| (key, change.map(Item::Entry))),
        )
    };
    let mut level = 0u8;
    loop {
        if level >= MAX_DEPTH {
            return Err(WriteError::Format(FormatError::Limit).into());
        }
        let out = editor.edit_level(level, changes)?;
        if let Some(error) = failure.take() {
            return Err(error);
        }
        if let Some(lone) = out.lone {
            return Ok(EditOutcome::Changed(editor.lone_root(level - 1, lone)?));
        }
        if let Some(nodes) = &out.whole {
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
        // `next` is empty only if no node of the level changed: every change was one that
        // changes nothing, which only a feed that is not exact can hold (it is dropped above for
        // a map), so the tree is the old tree. Otherwise every change of level 0 that is left
        // changes a leaf, so a leaf is dropped or a new one added; each level above gets that as
        // changes, and a node with a child dropped or added differs from every old node.
        if out.next.is_empty() && out.whole.is_none() {
            return Ok(EditOutcome::Unchanged);
        }
        changes = Box::new(out.next.into_iter());
        level += 1;
    }
}

//! The final check of a commit for one tree: read the nodes the commit wrote, and check every
//! link from a new node to a node it kept, without reading the kept ones (FS-88, part 7d2).
//!
//! The nodes a commit wrote are known from what it stored. The walk starts at the new root and
//! reads each new node through [`TreeReader::load`], so its hash, seal, structure, level, first
//! key, count and key range are checked against its parent as for any read. A child that is not
//! new must be a node of the verified base tree with exactly the reference, level, first key and
//! count the new parent gives it, and must name the active epoch; it is not read, except when
//! the new tree puts a key at or below its last one, which only its bytes can show.

use std::collections::HashSet;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch};

use crate::error::ReadError;
use crate::tree::node::{Body, Child};
use crate::tree::{NodeSource, TreeEntry, TreeReader, TreeRef, TreeRoot};

/// What the base tree says of a node: the first key of the node after it (`Some(None)` for the
/// last node of its level) if the base tree holds exactly this node, `None` if it does not.
pub(crate) type BaseSays = Option<Option<Vec<u8>>>;

/// What the base tree is asked about a child.
pub(crate) type BaseFinder<'a, R> = dyn FnMut(u8, &Child<R>) -> Result<BaseSays, ReadError> + 'a;

/// What the final check says of the entries of one new leaf (each must be the commit's change
/// under its key, or the base tree's entry under it).
pub(crate) type LeafCheck<'a, E> = dyn FnMut(&[E]) -> Result<(), ReadError> + 'a;

/// What a walk holds besides the node it is at.
struct Walk<'a, E, R> {
    new: &'a HashSet<BlobId>,
    active: Epoch,
    base: &'a mut BaseFinder<'a, R>,
    leaf: &'a mut LeafCheck<'a, E>,
    reached: HashSet<BlobId>,
}

impl<E: TreeEntry, R: TreeRef + PartialEq, S: NodeSource<R>> TreeReader<'_, E, R, S> {
    /// Reads `child` and, while a node has children, its last child, down to a leaf, each under
    /// the upper bound `bound` (the last child of a node ends where the node does).
    fn check_right_edge(
        &mut self,
        child: &Child<R>,
        level: u8,
        bound: &[u8],
    ) -> Result<(), ReadError> {
        let (mut reference, mut level) = (child.reference.clone(), level);
        let (mut first_key, mut count) = (child.first_key.clone(), child.count);
        loop {
            let node = self.load(&reference, level, Some(&first_key), Some(bound), count)?;
            let Body::Inner(children) = node.body else {
                return Ok(());
            };
            let Some(last) = children.into_iter().next_back() else {
                return Err(FormatError::Merkle.into());
            };
            (reference, first_key, count) = (last.reference, last.first_key, last.count);
            level -= 1;
        }
    }

    /// Reads the nodes of the tree whose blob IDs are in `new`, checks every link to a node that
    /// is not, and returns the IDs it reached. `base` answers whether the verified base tree
    /// holds a child exactly (`level` is the child's level); `unchanged` says the root is the
    /// base root, so a root that is not new is only acceptable then.
    ///
    /// # Errors
    ///
    /// The first failed check of a node it reads; `Binding` for a node that is neither new nor
    /// exactly a node of the base tree, or that names another epoch than `active`.
    pub(crate) fn walk_new<'a>(
        &mut self,
        new: &'a HashSet<BlobId>,
        active: Epoch,
        unchanged: bool,
        base: &'a mut BaseFinder<'a, R>,
        leaf: &'a mut LeafCheck<'a, E>,
    ) -> Result<HashSet<BlobId>, ReadError> {
        let root = self.root().clone();
        let mut walk = Walk {
            new,
            active,
            base,
            leaf,
            reached: HashSet::new(),
        };
        if new.contains(&root.reference.blob().blob_id) {
            self.walk_node(
                &root.reference,
                root.level,
                (None, None),
                root.count,
                &mut walk,
            )?;
        } else if !unchanged {
            self.check_kept_root(&root, &mut walk)?;
        }
        Ok(walk.reached)
    }

    /// A root that is not new and is not the base root: the edit shrank the tree to one of its
    /// kept lower nodes. It is accepted only if it names the active epoch, loads under its
    /// claimed level and count, is a node of the verified base tree with exactly that reference,
    /// level, first key and count, and (for a root with children) lists at least two of them,
    /// as every root does (FS-95 item 5). A kept node that had a successor in the base now has no
    /// upper bound: its keys are below the successor's first key, which is the only bound a
    /// root had to meet.
    ///
    /// The first key is read from the node itself, so a root cannot claim a wrong one: a node
    /// that is not in the base tree under its own first key fails the lookup in the base tree
    /// (the reference, level and count are compared with it too), which is the same refusal the
    /// reference case gives.
    fn check_kept_root(
        &mut self,
        root: &TreeRoot<R>,
        walk: &mut Walk<'_, E, R>,
    ) -> Result<(), ReadError> {
        if root.reference.blob().epoch != Some(walk.active) {
            return Err(FormatError::Binding.into());
        }
        let node = self.load(&root.reference, root.level, None, None, root.count)?;
        if matches!(&node.body, Body::Inner(children) if children.len() < 2) {
            return Err(FormatError::Merkle.into());
        }
        let Some(first_key) = node.first_key() else {
            return Err(FormatError::Merkle.into());
        };
        let child = Child {
            first_key: first_key.into_owned(),
            reference: root.reference.clone(),
            count: root.count,
        };
        match (walk.base)(root.level, &child)? {
            Some(_) => Ok(()),
            None => Err(FormatError::Binding.into()),
        }
    }

    /// One new node, with its first key and the bound above its keys as its parent gives them.
    fn walk_node(
        &mut self,
        reference: &R,
        level: u8,
        (first, hi): (Option<&[u8]>, Option<&[u8]>),
        count: u64,
        walk: &mut Walk<'_, E, R>,
    ) -> Result<(), ReadError> {
        let node = self.load(reference, level, first, hi, count)?;
        // A node listed twice would repeat keys, which `load` refuses against the parent's key
        // range, so no check for it is needed here.
        walk.reached.insert(reference.blob().blob_id);
        let children = match &node.body {
            Body::Leaf(entries) => {
                // Every entry of a new leaf is the commit's change under its key or the base
                // tree's entry under it (FS-88): an entry no change names that was altered, or
                // swapped for another, or invented while another was dropped, is refused here.
                (walk.leaf)(entries)?;
                return Ok(());
            }
            Body::Inner(children) => children,
        };
        for (index, child) in children.iter().enumerate() {
            let child_hi = children
                .get(index + 1)
                .map_or(hi, |next| Some(next.first_key.as_slice()));
            let child_level = level - 1;
            if walk.new.contains(&child.reference.blob().blob_id) {
                let bounds = (Some(child.first_key.as_slice()), child_hi);
                self.walk_node(&child.reference, child_level, bounds, child.count, walk)?;
                continue;
            }
            if child.reference.blob().epoch != Some(walk.active) {
                return Err(FormatError::Binding.into());
            }
            let Some(base_hi) = (walk.base)(child_level, child)? else {
                return Err(FormatError::Binding.into());
            };
            // The base node holds keys below its own successor's first key. Where the new tree
            // ends the node earlier, only its bytes show whether a key reaches the bound, and
            // the keys that could are those at the end of the node: down the right edge, to the
            // leaf, each node is read under the same bound with its own first key, level and
            // count.
            if let Some(bound) = child_hi
                && base_hi.as_deref().is_none_or(|old| bound < old)
            {
                self.check_right_edge(child, child_level, bound)?;
            }
        }
        Ok(())
    }
}

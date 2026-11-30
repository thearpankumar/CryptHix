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
use crate::tree::{NodeSource, TreeEntry, TreeReader, TreeRef};

/// What the base tree says of a node: the first key of the node after it (`Some(None)` for the
/// last node of its level) if the base tree holds exactly this node, `None` if it does not.
pub(crate) type BaseSays = Option<Option<Vec<u8>>>;

/// What the base tree is asked about a child.
pub(crate) type BaseFinder<'a, R> = dyn FnMut(u8, &Child<R>) -> Result<BaseSays, ReadError> + 'a;

/// What a walk holds besides the node it is at.
struct Walk<'a, R> {
    new: &'a HashSet<BlobId>,
    active: Epoch,
    base: &'a mut BaseFinder<'a, R>,
    reached: HashSet<BlobId>,
}

impl<E: TreeEntry, R: TreeRef + PartialEq, S: NodeSource<R>> TreeReader<'_, E, R, S> {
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
    ) -> Result<HashSet<BlobId>, ReadError> {
        let root = self.root().clone();
        let mut walk = Walk {
            new,
            active,
            base,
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
            return Err(FormatError::Binding.into());
        }
        Ok(walk.reached)
    }

    /// One new node, with its first key and the bound above its keys as its parent gives them.
    fn walk_node(
        &mut self,
        reference: &R,
        level: u8,
        (first, hi): (Option<&[u8]>, Option<&[u8]>),
        count: u64,
        walk: &mut Walk<'_, R>,
    ) -> Result<(), ReadError> {
        let node = self.load(reference, level, first, hi, count)?;
        // A node listed twice would repeat keys, which `load` refuses against the parent's key
        // range, so no check for it is needed here.
        walk.reached.insert(reference.blob().blob_id);
        let Body::Inner(children) = &node.body else {
            return Ok(());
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
            // ends the node earlier, only its bytes show whether a key reaches the bound.
            if let Some(bound) = child_hi
                && base_hi.as_deref().is_none_or(|old| bound < old)
            {
                self.load(
                    &child.reference,
                    child_level,
                    Some(&child.first_key),
                    Some(bound),
                    child.count,
                )?;
            }
        }
        Ok(())
    }
}

//! The four tree roots a read depends on.

use crate::index::IndexRoot;
use crate::root::OpenedRoot;
use crate::table::{BlobRef, LocatedRef};
use crate::tree::TreeRoot;

/// What a root commits to for reading: the path index, the key table, the location tree and the
/// pack table. It is made from an [`OpenedRoot`], whose checks (FS-79) have passed, or, for the
/// read-back of FS-88, from the roots of a commit that is not yet put.
#[derive(Clone, Debug)]
pub struct TreeRoots {
    /// The path index.
    pub index: IndexRoot,
    /// The key table.
    pub key_table: TreeRoot<BlobRef>,
    /// The location tree.
    pub location: TreeRoot<LocatedRef>,
    /// The pack table.
    pub pack_table: TreeRoot<LocatedRef>,
}

impl From<&OpenedRoot> for TreeRoots {
    fn from(root: &OpenedRoot) -> Self {
        Self {
            index: *root.index(),
            key_table: root.key_table().clone(),
            location: root.location().clone(),
            pack_table: root.pack_table().clone(),
        }
    }
}

//! The reference to a whole tree.

/// What commits to a tree: the root node's reference, its level and the total leaf count
/// (FS-72). The signed vault root (part 5) holds one per tree.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TreeRoot<R> {
    /// The root node.
    pub reference: R,
    /// The root node's level, 0 for a tree of one leaf; at most 15.
    pub level: u8,
    /// The number of entries in the tree.
    pub count: u64,
}

impl<R> TreeRoot<R> {
    /// A root.
    #[must_use]
    pub const fn new(reference: R, level: u8, count: u64) -> Self {
        Self {
            reference,
            level,
            count,
        }
    }
}

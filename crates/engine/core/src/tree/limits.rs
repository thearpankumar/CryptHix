//! The limits of a tree (format spec 5.2, FS-11).

/// Most entries (or children) in one node, FS-11.
pub const MAX_FANOUT: usize = 4096;
/// Deepest tree: the root's level is at most 15, FS-11.
pub const MAX_DEPTH: u8 = 16;

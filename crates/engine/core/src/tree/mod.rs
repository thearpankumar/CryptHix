//! The one deterministic tree of the key table, the location tree, the pack table and (part 4)
//! the path index (format spec 10.5, 12; FS-72).
//!
//! A tree is a sorted list of entries in nodes of at most 4,096 entries. Each level is filled
//! left to right and the last node of a level takes the remainder, so the same content gives
//! the same nodes ([`TreeWriter`]). A node is sealed as a meta blob; a leaf (level 0) holds
//! entries and any other node holds children `{first key, reference, leaf count}`. The root
//! reference carries the root node's level and the total count ([`TreeRoot`], FS-72).
//!
//! A reader ([`TreeReader`]) takes the sealed bytes from a [`NodeSource`] and checks, before it
//! trusts anything inside a node: the blob hash against the reference (`Binding`), then the
//! seal, then the level (one less than the parent's, and the depth at most 16: `Limit`), the
//! width (4,096: `Limit`), strictly increasing keys, each child's first key and leaf count
//! against what the child holds, and the total against the root (`Merkle`). Work and memory
//! are bounded by the limits and never by a declared count: a node is decoded only after its
//! width is known, a level falls by exactly one per step, so no loop is possible, and a key
//! range is handed down so a node shared by two parents cannot repeat keys.

mod node;
mod node_source;
mod rebuild;
#[cfg(test)]
pub(crate) mod test_support;
mod tree_entry;
mod tree_reader;
mod tree_ref;
mod tree_root;
mod tree_writer;

#[cfg(feature = "vectors")]
pub use node::node_count;
pub use node_source::NodeSource;
pub use rebuild::{RebuildError, rebuild};
pub use tree_entry::TreeEntry;
pub use tree_reader::{TreeIter, TreeReader};
pub use tree_ref::TreeRef;
pub use tree_root::TreeRoot;
pub use tree_writer::{TreeWriter, write_sealed_tree};

/// Most entries (or children) in one node, FS-11.
pub const MAX_FANOUT: usize = 4096;
/// Deepest tree: the root's level is at most 15, FS-11.
pub const MAX_DEPTH: u8 = 16;

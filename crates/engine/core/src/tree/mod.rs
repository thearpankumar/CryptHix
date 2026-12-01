//! The one deterministic tree of the key table, the location tree, the pack table and
//! the path index (format spec 10.5, 12; FS-72).
//!
//! A tree is a sorted list of entries in nodes of at most 4,096 entries and 2 MiB of CBOR
//! ([`MAX_NODE_BYTES`], FS-95). Each level is cut into nodes at keyed content-defined
//! boundaries (at least [`MIN_NODE_ITEMS`] items apart) and at those bounds, so the same content
//! under the same epoch's key gives the same nodes and a small change changes only the nodes
//! near it ([`TreeWriter`], `split_rule`).
//! A node is sealed as a meta blob; a leaf (level 0) holds entries and any other node holds
//! children `{first key, reference, leaf count}`. The root
//! reference carries the root node's level and the total count ([`TreeRoot`], FS-72).
//!
//! A reader ([`TreeReader`]) takes the sealed bytes from a [`NodeSource`] and checks, before it
//! trusts anything inside a node: the blob hash against the reference (`Binding`), then the
//! size (`Limit`, from the length, before the seal is opened), the seal, then the level (one
//! less than the parent's, and the depth at most 16: `Limit`), the width (4,096: `Limit`),
//! strictly increasing keys, each child's first key and leaf count against what the child
//! holds, and the total against the root (`Merkle`). Work and memory
//! are bounded by the limits and never by a declared count: a node is decoded only after its
//! width is known, a level falls by exactly one per step, so no loop is possible, and a key
//! range is handed down so a node shared by two parents cannot repeat keys.

pub(crate) mod change_feed;
pub(crate) mod edit;
#[cfg(test)]
pub(crate) mod fault;
mod limits;
#[cfg(test)]
mod locality_tests;
#[cfg(test)]
mod measure_tests;
mod new_walk;
#[cfg(test)]
mod new_walk_tests;
pub(crate) mod node;
pub(crate) mod node_cache;
#[cfg(test)]
mod node_cache_tests;
mod node_placer;
mod node_source;
mod open_node;
mod rebuild;
#[cfg(test)]
mod rule_tests;
mod split_rule;
#[cfg(test)]
pub(crate) mod test_support;
mod tree_entry;
mod tree_reader;
mod tree_ref;
mod tree_root;
mod tree_writer;

pub use edit::edit;
pub(crate) use edit::edit_avoiding;
#[cfg(feature = "vectors")]
pub use edit::edited_shape;
pub(crate) use limits::NodeLimits;
pub use limits::{MAX_DEPTH, MAX_FANOUT, MAX_NODE_BYTES, MIN_NODE_ITEMS, TARGET_SHIFT};
pub use node::Child;
#[cfg(feature = "vectors")]
pub use node::node_count;
pub use node_cache::{DEFAULT_NODE_CACHE_BYTES, Locator, NodeCache, NodeCacheStats};
pub use node_placer::NodePlacer;
pub(crate) use node_placer::sealed;
pub use node_source::NodeSource;
pub(crate) use rebuild::rebuild_feed;
#[cfg(test)]
pub(crate) use rebuild::rebuild_with_limits;
pub use rebuild::{RebuildError, rebuild};
pub use tree_entry::TreeEntry;
#[cfg(test)]
pub(crate) use tree_reader::node_opens;
pub use tree_reader::{TreeIter, TreeReader};
pub use tree_ref::TreeRef;
pub use tree_root::TreeRoot;
#[cfg(feature = "vectors")]
pub use tree_writer::write_sealed_tree_with;
#[cfg(feature = "vectors")]
pub use tree_writer::{ShapeLimits, TreeShape, tree_shape};
pub use tree_writer::{TreeWriter, write_sealed_tree};

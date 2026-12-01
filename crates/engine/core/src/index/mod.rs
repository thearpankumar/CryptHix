//! The path index (format spec 12).
//!
//! The path rules of FS-71 ([`validate_path`], [`IndexPath`]), the leaf entry of FS-73
//! ([`IndexEntry`], [`FileEntry`], [`SymlinkTarget`]), the root the signed vault root holds
//! ([`IndexRoot`]), building and rebuilding ([`build_index`], [`rebuild_index`],
//! [`IndexChanges`]), and lookups, listings and walks of an index read through a
//! [`TreeReader`](crate::tree::TreeReader) of [`IndexEntry`]s ([`Children`], [`Walk`]). The tree
//! is the one of [`tree`](crate::tree).
//!
//! Paths and symlink targets are private (M-39): no type here prints one in `Debug`, and no
//! error carries one. They are held in ordinary heap memory, like manifest bodies (threat model,
//! review log of the fourth part).

mod file_entry;
mod index_builder;
mod index_changes;
mod index_entry;
mod index_listing;
mod index_path;
mod index_reader;
mod index_root;
mod path;
mod symlink_target;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod window;
mod writer_rules;

pub use file_entry::FileEntry;
pub use index_builder::{build_index, edit_index, rebuild_index};
pub(crate) use index_builder::{edit_index_feed, rebuild_index_feed};
pub use index_changes::IndexChanges;
pub use index_entry::{EntryKind, IndexEntry, MAX_UNKNOWN_BYTES};
pub use index_listing::{Children, ListedChild, Walk};
pub use index_path::IndexPath;
pub use index_root::IndexRoot;
pub use path::{MAX_COMPONENT_LEN, MAX_PATH_LEN, validate_path};
pub use symlink_target::{MAX_TARGET_LEN, SymlinkTarget};
pub(crate) use writer_rules::BuildCheck;

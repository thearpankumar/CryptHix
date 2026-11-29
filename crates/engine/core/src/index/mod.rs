//! The path index (format spec 12).
//!
//! The path rules of FS-71 ([`validate_path`], [`IndexPath`]) and the leaf entry of FS-73
//! ([`IndexEntry`]). The tree is the one of [`tree`](crate::tree).

mod file_entry;
mod index_entry;
mod index_path;
mod path;
mod symlink_target;

pub use file_entry::FileEntry;
pub use index_entry::{EntryKind, IndexEntry};
pub use index_path::IndexPath;
pub use path::{MAX_COMPONENT_LEN, MAX_PATH_LEN, validate_path};
pub use symlink_target::{MAX_TARGET_LEN, SymlinkTarget};

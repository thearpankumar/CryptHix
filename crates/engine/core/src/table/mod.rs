//! The storage tables and references (format spec 10.5, FS-58).
//!
//! Blobs are found through two trees, as in restic, Kopia and Borg 2, so packs can be
//! compacted without touching manifests or older roots: the location tree says which pack holds
//! a blob and the pack table says where that pack's shards are and how to open it. A third
//! tree, the key table, holds the object DEKs, wrapped under the epoch KEK. This module holds
//! the structures of those tables ([`PackRecord`], [`BlobRef`], [`LocatedRef`],
//! [`ManifestRef`]) and the three tables themselves; the one tree code they share is in
//! [`tree`](crate::tree).

pub(crate) mod blob_ref;
mod epoch_keys;
mod key_entry;
mod located_ref;
mod location_entry;
mod manifest_ref;
mod pack_record;
#[cfg(test)]
pub(crate) mod test_support;

pub use blob_ref::BlobRef;
#[cfg(test)]
pub(crate) use epoch_keys::tests as epoch_keys_tests;
pub use epoch_keys::{EpochKeyring, EpochKeys};
pub use key_entry::KeyEntry;
pub use located_ref::LocatedRef;
pub use location_entry::LocationEntry;
pub use manifest_ref::ManifestRef;
pub use pack_record::PackRecord;

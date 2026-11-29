//! Object manifests (format spec 11): the signed list of an object version's chunks.
//!
//! The storage, signing and sealing of a manifest follow the Merkle tree of FS-66 in
//! [`merkle`].

mod manifest_keys;
pub mod merkle;
mod object_manifest;
mod signed_manifest;

pub use manifest_keys::ManifestKeys;
pub use object_manifest::{Manifest, ManifestChunk};
pub use signed_manifest::{
    ManifestSigner, SealedManifest, check_chain, open_manifest, seal_manifest,
};

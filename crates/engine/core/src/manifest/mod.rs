//! Object manifests (format spec 11): the signed list of an object version's chunks.
//!
//! [`Manifest`] is the body of FS-65 with the chunk list and the Merkle root of FS-66 over it
//! (`merkle_root`); [`seal_manifest`] signs and seals one, [`open_manifest`] checks one back and
//! [`check_chain`] checks the link between two versions (FS-68).

mod fs_attrs;
mod manifest_keys;
mod merkle;
mod object_manifest;
mod signed_manifest;

pub use fs_attrs::{FsAttrs, MAX_MODE};
pub use manifest_keys::ManifestKeys;
pub use merkle::{ChunkLeaf, merkle_root};
pub use object_manifest::{Manifest, ManifestChunk};
pub use signed_manifest::{
    MAX_MANIFEST_LEN, ManifestSigner, SealedManifest, check_chain, open_manifest, seal_manifest,
};

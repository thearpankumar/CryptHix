//! A DEK read from the key table.

use crypthix_crypto::key::KdfKey;

/// An object's DEK and the salt of the keys derived from it (FS-38): what
/// [`ChunkKeys::derive`](crate::blob::ChunkKeys::derive) and
/// [`ManifestKeys`](crate::manifest::ManifestKeys) take.
#[derive(Debug)]
pub struct Dek {
    /// The DEK, in protected memory.
    pub key: KdfKey,
    /// `dek_salt`.
    pub salt: [u8; 32],
}

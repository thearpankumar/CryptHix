//! The keys derived from a pack key (FS-35, FS-38).

use std::fmt;

use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, SealKey, ShardNonceKey};
use crypthix_crypto::label::{SealKeyLabel, ShardNonceKeyLabel};
use crypthix_crypto::secure_mem::MemError;
use crypthix_types::id::{PackId, VaultId};

/// `K_ph`, `K_sh` and `K_shn` of one pack, with the vault and pack they were derived for. The
/// pack and shard AADs take both IDs from here, so a key is never used with another pack's AAD.
pub struct PackKeys {
    vault_id: VaultId,
    pack_id: PackId,
    header: SealKey,
    shard_header: SealKey,
    shard_nonce: ShardNonceKey,
}

impl PackKeys {
    /// `KDF(pack_key, -, label, vault_id ‖ pack_id)` for the three labels of FS-38.
    ///
    /// # Errors
    ///
    /// [`MemError`] if protected memory cannot be allocated for a key.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after `pack_key` was made.
    pub fn derive(pack_key: &KdfKey, vault_id: VaultId, pack_id: PackId) -> Result<Self, MemError> {
        let context = KdfContext::new()
            .field(vault_id.as_bytes())
            .field(pack_id.as_bytes());
        Ok(Self {
            header: kdf::kdf(pack_key, None, SealKeyLabel::PackHeaderKey, &context)?,
            shard_header: kdf::kdf(pack_key, None, SealKeyLabel::ShardHeaderKey, &context)?,
            shard_nonce: kdf::kdf(pack_key, None, ShardNonceKeyLabel::ShardNonce, &context)?,
            vault_id,
            pack_id,
        })
    }

    /// The vault the keys were derived for.
    #[must_use]
    pub const fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// The pack the keys were derived for.
    #[must_use]
    pub const fn pack_id(&self) -> &PackId {
        &self.pack_id
    }

    /// `K_ph`, which seals the pack header. Public only with the `vectors` feature, for the
    /// fuzz targets: sealing with it directly would bypass the header's AAD.
    #[cfg(feature = "vectors")]
    #[must_use]
    pub const fn header_key(&self) -> &SealKey {
        &self.header
    }

    /// `K_ph`, which seals the pack header.
    #[cfg(not(feature = "vectors"))]
    pub(crate) const fn header_key(&self) -> &SealKey {
        &self.header
    }

    /// `K_sh`, which seals the shard header. Public only with the `vectors` feature.
    #[cfg(feature = "vectors")]
    #[must_use]
    pub const fn shard_header_key(&self) -> &SealKey {
        &self.shard_header
    }

    /// `K_sh`, which seals the shard header.
    #[cfg(not(feature = "vectors"))]
    pub(crate) const fn shard_header_key(&self) -> &SealKey {
        &self.shard_header
    }

    /// `K_shn`, the key of the synthetic shard-header nonce. Public only with the `vectors`
    /// feature.
    #[cfg(feature = "vectors")]
    #[must_use]
    pub const fn shard_nonce_key(&self) -> &ShardNonceKey {
        &self.shard_nonce
    }

    /// `K_shn`, the key of the synthetic shard-header nonce.
    #[cfg(not(feature = "vectors"))]
    pub(crate) const fn shard_nonce_key(&self) -> &ShardNonceKey {
        &self.shard_nonce
    }
}

/// Prints the IDs, never a key.
impl fmt::Debug for PackKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackKeys")
            .field("pack_id", &self.pack_id)
            .finish_non_exhaustive()
    }
}

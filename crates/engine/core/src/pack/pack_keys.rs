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

    pub(crate) const fn header_key(&self) -> &SealKey {
        &self.header
    }

    #[expect(dead_code, reason = "used by the shard header")]
    pub(crate) const fn shard_header_key(&self) -> &SealKey {
        &self.shard_header
    }

    #[expect(dead_code, reason = "used by the shard header")]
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

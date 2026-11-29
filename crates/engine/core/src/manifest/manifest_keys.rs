//! The per-object keys of manifests (FS-38).

use std::fmt;

use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, KeyError, MacKey, SealKey};
use crypthix_crypto::label::{MacKeyLabel, SealKeyLabel};
use crypthix_crypto::mac::Mac;
use crypthix_types::format_error::FormatError;

use crate::blob::BlobContext;

/// `K_man` and `K_ptmac` of one object, derived from its DEK like [`ChunkKeys`](crate::blob::ChunkKeys)
/// with the labels `kdf/manifest-key` and `kdf/plaintext-mac-key`.
pub struct ManifestKeys {
    manifest: SealKey,
    plaintext_mac: MacKey,
    context: BlobContext,
}

impl ManifestKeys {
    /// Derives the keys of the object `context` names.
    ///
    /// # Errors
    ///
    /// - [`KeyError::Format`] with `ZeroValue` if `dek_salt` is all zero (FS-03).
    /// - [`KeyError::Memory`] if protected memory cannot be allocated for a key.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after `dek` was made.
    pub fn derive(
        dek: &KdfKey,
        dek_salt: &[u8; 32],
        context: BlobContext,
    ) -> Result<Self, KeyError> {
        if *dek_salt == [0u8; 32] {
            return Err(FormatError::ZeroValue.into());
        }
        let kdf_context = KdfContext::new()
            .field(context.vault_id().as_bytes())
            .field(context.object_id().as_bytes())
            .field(context.dek_id().as_bytes());
        Ok(Self {
            manifest: kdf::kdf(dek, Some(dek_salt), SealKeyLabel::ManifestKey, &kdf_context)?,
            plaintext_mac: kdf::kdf(
                dek,
                Some(dek_salt),
                MacKeyLabel::PlaintextMacKey,
                &kdf_context,
            )?,
            context,
        })
    }

    /// The vault, object and DEK the keys were derived for.
    #[must_use]
    pub const fn context(&self) -> &BlobContext {
        &self.context
    }

    /// A MAC over the whole plaintext of one version under `K_ptmac` (FS-69, M-45): feed it the
    /// plaintext in order, then compare `finalize` with the manifest's `plaintext_mac`.
    pub fn plaintext_mac(&self) -> Mac {
        Mac::new(&self.plaintext_mac)
    }

    /// `K_man`, which seals the manifest envelope. Public only with the `vectors` feature, for
    /// the fuzz targets: sealing with it directly would bypass the manifest's AAD.
    #[cfg(feature = "vectors")]
    #[must_use]
    pub const fn seal_key(&self) -> &SealKey {
        &self.manifest
    }

    /// `K_man`, which seals the manifest envelope.
    #[cfg(not(feature = "vectors"))]
    pub(crate) const fn seal_key(&self) -> &SealKey {
        &self.manifest
    }
}

/// Prints no key bytes.
impl fmt::Debug for ManifestKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ManifestKeys(..)")
    }
}

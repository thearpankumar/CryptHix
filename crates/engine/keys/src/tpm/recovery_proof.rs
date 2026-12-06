//! The proof that the user holds the recovery text, which enrolment needs (M-16, T-51).

use crypthix_crypto::hash::Hash32;
use crypthix_crypto::recovery;
use crypthix_crypto::root_secret::RootSecret;
use crypthix_types::id::VaultId;

use crate::tpm::TpmError;

/// Proof that the recovery text, typed back, is this vault's root secret. [`seal_tpm_slot`]
/// takes one, and there is no other way to make one, so no TPM slot is written before the user
/// has shown the text that opens the vault without the TPM (M-16): a lost or cleared TPM never
/// loses the vault (T-51).
///
/// [`seal_tpm_slot`]: crate::tpm::seal_tpm_slot
#[derive(Debug)]
pub struct RecoveryProof {
    vault_id: VaultId,
    root_commit: Hash32,
}

impl RecoveryProof {
    /// Checks that `text` decodes, for `vault_id`, to the secret `secret` (its checksum, then the
    /// root commitment of both).
    ///
    /// # Errors
    ///
    /// [`TpmError::RecoveryMismatch`] for a text that is another secret; the checksum and
    /// scalar errors of the decode as [`TpmError::Keys`].
    pub fn confirm(text: &str, vault_id: &VaultId, secret: &RootSecret) -> Result<Self, TpmError> {
        let (_, typed) = recovery::decode(text, vault_id)?;
        let typed = typed.root_commit(vault_id)?;
        let wanted = secret.root_commit(vault_id)?;
        if typed != wanted {
            return Err(TpmError::RecoveryMismatch);
        }
        Ok(Self {
            vault_id: *vault_id,
            root_commit: wanted,
        })
    }

    /// The root commitment of the secret the typed text gave, which the secret to seal must match.
    #[must_use]
    pub(crate) fn root_commit(&self) -> &Hash32 {
        &self.root_commit
    }

    /// The vault the proof is for.
    #[must_use]
    pub fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }
}

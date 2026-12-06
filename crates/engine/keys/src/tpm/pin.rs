//! The PIN of a TPM slot (M-19).

use crypthix_crypto::key::{Passphrase, SealKey};
use crypthix_crypto::tpm_bridge::pin_auth_value;
use crypthix_types::id::VaultId;

use crate::tpm::TpmError;

/// A PIN as the TPM sees it: the 32-byte `authValue` made from the text, in protected memory.
/// The TPM proves it knows it in an HMAC of the session, so it is never sent, and the TPM's
/// dictionary-attack lockout counts the wrong tries (M-19).
pub struct Pin(SealKey);

impl Pin {
    /// The fewest characters of a PIN. The lockout is what stops guessing, so the PIN may be
    /// short, but not trivially so.
    pub const MIN_CHARS: usize = 6;

    /// Makes the PIN of `text` for `vault_id`, normalized to NFKC as the passphrase is, and wipes
    /// `text`.
    ///
    /// # Errors
    ///
    /// [`TpmError::PinTooShort`] below [`Self::MIN_CHARS`] characters; memory errors.
    pub fn new(text: String, vault_id: &VaultId) -> Result<Self, TpmError> {
        // Normalize first (FS-99 counts the NFKC form), which also wipes `text` on every path.
        let pin = Passphrase::new_normalized(text)?;
        if pin.char_count() < Self::MIN_CHARS {
            return Err(TpmError::PinTooShort);
        }
        Ok(Self(pin_auth_value(&pin, vault_id)?))
    }

    /// Lends the `authValue` to the TPM call that needs it.
    pub fn with_auth<R>(&self, f: impl FnOnce(&[u8; 32]) -> R) -> R {
        self.0.with_bytes_for_tpm(f)
    }
}

impl std::fmt::Debug for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pin(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> VaultId {
        VaultId::try_from_bytes([7; 16]).expect("id")
    }

    #[test]
    fn the_length_rule_counts_characters_of_the_nfkc_form_at_its_value_and_one_below() {
        assert!(
            Pin::new("12345".to_owned(), &vault()).is_err(),
            "5 is short"
        );
        assert!(
            Pin::new("123456".to_owned(), &vault()).is_ok(),
            "6 is enough"
        );
        // Six code points that compose to three characters (e + combining acute, three times).
        let combining = "e\u{301}".repeat(3);
        assert_eq!(combining.chars().count(), 6);
        assert_eq!(
            Pin::new(combining, &vault()).err(),
            Some(TpmError::PinTooShort),
            "FS-99 counts the normalized form"
        );
        assert!(
            Pin::new("\u{e9}".repeat(6), &vault()).is_ok(),
            "six composed letters"
        );
    }
}

//! Handing a [`MacKey`] to another process of the daemon (M4, M-164).
//!
//! The key holder derives one key for each webhook destination and the sender process, which has
//! the network and no root key, needs those and no other. The 32 bytes cross a process
//! boundary on a socket, so they leave the key type here and nowhere else: in a [`SecretBuf`] on
//! the way out, and back into a key slot on the way in. A caller sees the bytes only as a slice
//! of protected memory to write to or read from a descriptor.

use crypthix_types::format_error::FormatError;
use crypthix_types::id::VaultId;

use crate::hmac::hmac_into_key;
use crate::kdf::{self, KdfContext};
use crate::key::check_nonzero::check_nonzero;
use crate::key::{KdfKey, KeyError, MacKey, sealed};
use crate::label::MacKeyLabel;
use crate::secure_mem::{MemError, SecretBuf};

/// The bytes of one handed-out key.
const KEY_LEN: usize = 32;
/// The bytes of [`WebhookKeys`] on the wire: the signing key, then the outbox key.
pub const HANDOUT_LEN: usize = 2 * KEY_LEN;

/// What the key that signs for a destination makes its outbox key from (M-164).
const OUTBOX_CONTEXT: &[u8] = b"crypthix/webhook-outbox/v1";

/// The two keys of one webhook destination, the only keys that leave a slot for another process:
/// `K_webhook`, which signs each body, and the key that authenticates the destination's outbox
/// folder, made from `K_webhook` by one HMAC. Both come from the destination's own derivation, so
/// no key of the vault's own (the device's queue key, a blob key, the root) can be handed out
/// through this type, and the outbox key is no key the key holder uses for anything else (M-164).
pub struct WebhookKeys {
    signing: MacKey,
    outbox: MacKey,
}

impl WebhookKeys {
    /// `K_webhook = KDF(RK, -, kdf/webhook-secret, vault_id ‖ destination_id)` (FS-38) and the
    /// outbox key `HMAC-SHA-256(K_webhook, "crypthix/webhook-outbox/v1")`.
    ///
    /// # Errors
    ///
    /// [`MemError`] if no key slot is free.
    pub fn derive(
        root_key: &KdfKey,
        vault_id: &VaultId,
        destination_id: &[u8; 16],
    ) -> Result<Self, MemError> {
        let context = KdfContext::new()
            .field(vault_id.as_bytes())
            .field(destination_id);
        let signing: MacKey = kdf::kdf(root_key, None, MacKeyLabel::WebhookSecret, &context)?;
        let outbox = hmac_into_key(&signing, OUTBOX_CONTEXT)?;
        Ok(Self { signing, outbox })
    }

    /// The signing key.
    #[must_use]
    pub const fn signing(&self) -> &MacKey {
        &self.signing
    }

    /// The outbox key.
    #[must_use]
    pub const fn outbox(&self) -> &MacKey {
        &self.outbox
    }

    /// Another copy of the two keys, each in a slot of its own.
    ///
    /// # Errors
    ///
    /// [`MemError`] if no key slot is free.
    pub fn try_clone(&self) -> Result<Self, MemError> {
        let copy = |key: &MacKey| {
            sealed::new_with(|material| {
                *material = *sealed::material(key);
                Ok::<(), MemError>(())
            })
        };
        Ok(Self {
            signing: copy(&self.signing)?,
            outbox: copy(&self.outbox)?,
        })
    }

    /// The two keys, signing first.
    #[must_use]
    pub fn into_keys(self) -> (MacKey, MacKey) {
        (self.signing, self.outbox)
    }

    /// The 64 bytes in protected memory, to be written to the channel of the process that gets
    /// them and then dropped (which wipes them).
    ///
    /// # Errors
    ///
    /// [`MemError`] if no protected buffer is free.
    pub fn export(&self) -> Result<SecretBuf, MemError> {
        let mut buffer = SecretBuf::try_zeroed(HANDOUT_LEN)?;
        let (first, second) = buffer.as_mut_slice().split_at_mut(KEY_LEN);
        first.copy_from_slice(sealed::material(&self.signing));
        second.copy_from_slice(sealed::material(&self.outbox));
        Ok(buffer)
    }

    /// The signing key as the text a receiver is given (K-1): 64 lower-case hex digits and
    /// nothing else, in protected memory, to be written to the descriptor of the user who asked
    /// and then dropped (which wipes it). The outbox key never leaves through this.
    ///
    /// # Errors
    ///
    /// [`MemError`] if no protected buffer is free.
    pub fn signing_text(&self) -> Result<SecretBuf, MemError> {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut buffer = SecretBuf::try_zeroed(2 * KEY_LEN)?;
        let (pairs, _) = buffer.as_mut_slice().as_chunks_mut::<2>();
        for (pair, byte) in pairs.iter_mut().zip(sealed::material(&self.signing)) {
            *pair = [
                DIGITS[usize::from(byte >> 4)],
                DIGITS[usize::from(byte & 15)],
            ];
        }
        Ok(buffer)
    }

    /// The keys from the bytes [`WebhookKeys::export`] made. The receiver takes them as given:
    /// it has no root to check them against.
    ///
    /// # Errors
    ///
    /// [`KeyError::Format`] for a length other than 64 or a key of all zeros (FS-03), and
    /// [`KeyError::Memory`] if no key slot is free.
    pub fn import(bytes: &[u8]) -> Result<Self, KeyError> {
        let bytes: &[u8; HANDOUT_LEN] = bytes
            .try_into()
            .map_err(|_| KeyError::Format(FormatError::Schema))?;
        let (first, second) = bytes.split_at(KEY_LEN);
        Ok(Self {
            signing: import_one(first)?,
            outbox: import_one(second)?,
        })
    }
}

fn import_one(bytes: &[u8]) -> Result<MacKey, KeyError> {
    let bytes: &[u8; KEY_LEN] = bytes
        .try_into()
        .map_err(|_| KeyError::Format(FormatError::Schema))?;
    check_nonzero(bytes)?;
    sealed::new_with(|material| {
        *material = *bytes;
        Ok::<(), KeyError>(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hmac::hmac_sha256;

    fn root() -> KdfKey {
        KdfKey::from_bytes([3; 32]).expect("root")
    }

    fn vault() -> VaultId {
        VaultId::try_from_bytes([4; 16]).expect("vault")
    }

    #[test]
    fn keys_survive_the_hand_out_and_sign_the_same() {
        let keys = WebhookKeys::derive(&root(), &vault(), &[5; 16]).expect("derives");
        let wire = keys.export().expect("exports");
        assert_eq!(wire.as_slice().len(), HANDOUT_LEN);
        let back = WebhookKeys::import(wire.as_slice()).expect("imports");
        assert_eq!(
            hmac_sha256(keys.signing(), b"notice"),
            hmac_sha256(back.signing(), b"notice")
        );
        assert!(keys.signing().ct_eq(back.signing()) && keys.outbox().ct_eq(back.outbox()));
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        bytes.iter().fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
    }

    #[test]
    fn the_signing_key_as_text_is_64_lower_case_hex_digits_of_the_signing_key_alone() {
        let keys = WebhookKeys::derive(&root(), &vault(), &[5; 16]).expect("derives");
        let text = keys.signing_text().expect("text");
        let wire = keys.export().expect("exports");
        let expected = hex(&wire.as_slice()[..KEY_LEN]);
        assert_eq!(text.as_slice(), expected.as_bytes());
        assert_eq!(text.as_slice().len(), 64);
        let outbox = hex(&wire.as_slice()[KEY_LEN..]);
        assert!(!String::from_utf8_lossy(text.as_slice()).contains(&outbox));
    }

    #[test]
    fn a_copy_of_the_keys_signs_the_same() {
        let keys = WebhookKeys::derive(&root(), &vault(), &[5; 16]).expect("derives");
        let copy = keys.try_clone().expect("copies");
        assert!(keys.signing().ct_eq(copy.signing()) && keys.outbox().ct_eq(copy.outbox()));
    }

    #[test]
    fn the_outbox_key_is_the_hmac_of_the_signing_key_and_is_not_the_signing_key() {
        let keys = WebhookKeys::derive(&root(), &vault(), &[5; 16]).expect("derives");
        assert!(!keys.signing().ct_eq(keys.outbox()));
        let wire = keys.export().expect("exports");
        let expected = hmac_sha256(keys.signing(), OUTBOX_CONTEXT);
        assert_eq!(&wire.as_slice()[KEY_LEN..], expected.as_bytes());
    }

    #[test]
    fn each_destination_and_each_vault_has_keys_of_its_own() {
        let one = WebhookKeys::derive(&root(), &vault(), &[5; 16]).expect("derives");
        let other = WebhookKeys::derive(&root(), &vault(), &[6; 16]).expect("derives");
        let elsewhere = WebhookKeys::derive(
            &root(),
            &VaultId::try_from_bytes([7; 16]).expect("vault"),
            &[5; 16],
        )
        .expect("derives");
        assert!(!one.signing().ct_eq(other.signing()) && !one.outbox().ct_eq(other.outbox()));
        assert!(!one.signing().ct_eq(elsewhere.signing()));
    }

    #[test]
    fn a_length_other_than_64_and_a_zero_key_are_refused() {
        for length in [0, 1, 31, 32, 33, 63, 65, 128] {
            assert!(WebhookKeys::import(&vec![7; length]).is_err(), "{length}");
        }
        assert!(WebhookKeys::import(&[7; HANDOUT_LEN]).is_ok());
        let mut zero_second = [7; HANDOUT_LEN];
        zero_second[KEY_LEN..].fill(0);
        assert!(WebhookKeys::import(&zero_second).is_err());
        let mut zero_first = [7; HANDOUT_LEN];
        zero_first[..KEY_LEN].fill(0);
        assert!(WebhookKeys::import(&zero_first).is_err());
    }
}

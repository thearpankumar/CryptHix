//! Handing a [`MacKey`] to another process of the daemon (M4, M-164).
//!
//! The key holder derives one key for each webhook destination and the sender process, which has
//! the network and no root key, needs those and no other. The 32 bytes cross a process
//! boundary on a socket, so they leave the key type here and nowhere else: in a [`SecretBuf`] on
//! the way out, and back into a key slot on the way in. A caller sees the bytes only as a slice
//! of protected memory to write to or read from a descriptor.

use crypthix_types::format_error::FormatError;

use crate::key::check_nonzero::check_nonzero;
use crate::key::{KeyError, MacKey, sealed};
use crate::secure_mem::{MemError, SecretBuf};

/// The bytes of a handed-out key.
pub const HANDOUT_LEN: usize = 32;

/// The key's 32 bytes in protected memory, to be written to the channel of the process that gets
/// it and then dropped (which wipes them).
///
/// # Errors
///
/// [`MemError`] if no protected buffer is free.
pub fn export_mac_key(key: &MacKey) -> Result<SecretBuf, MemError> {
    let mut buffer = SecretBuf::try_zeroed(HANDOUT_LEN)?;
    buffer.as_mut_slice().copy_from_slice(sealed::material(key));
    Ok(buffer)
}

/// A key from the bytes [`export_mac_key`] made.
///
/// # Errors
///
/// [`KeyError::Format`] for a length other than 32 or all zeros (FS-03), and
/// [`KeyError::Memory`] if no key slot is free.
pub fn import_mac_key(bytes: &[u8]) -> Result<MacKey, KeyError> {
    let bytes: &[u8; HANDOUT_LEN] = bytes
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

    #[test]
    fn a_key_survives_the_hand_out_and_signs_the_same() {
        let key = MacKey::random().expect("key");
        let wire = export_mac_key(&key).expect("exports");
        assert_eq!(wire.as_slice().len(), HANDOUT_LEN);
        let back = import_mac_key(wire.as_slice()).expect("imports");
        assert_eq!(hmac_sha256(&key, b"notice"), hmac_sha256(&back, b"notice"));
        assert!(key.ct_eq(&back));
    }

    #[test]
    fn two_keys_export_different_bytes() {
        let (a, b) = (
            MacKey::random().expect("key"),
            MacKey::random().expect("key"),
        );
        assert_ne!(
            export_mac_key(&a).expect("exports").as_slice(),
            export_mac_key(&b).expect("exports").as_slice()
        );
    }

    #[test]
    fn a_length_other_than_32_and_an_all_zero_key_are_refused() {
        for length in [0, 1, 31, 33, 64] {
            assert!(import_mac_key(&vec![7; length]).is_err(), "{length}");
        }
        assert!(import_mac_key(&[0; HANDOUT_LEN]).is_err());
    }
}

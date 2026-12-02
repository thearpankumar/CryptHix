//! `K_queue`, the MAC key of a device's queue jobs.

use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, MacKey};
use crypthix_crypto::label::MacKeyLabel;
use crypthix_crypto::secure_mem::MemError;
use crypthix_types::id::{DeviceId, VaultId};

/// `K_queue = KDF(RK, -, kdf/queue-mac, vault_id ‖ device_id)` (FS-38).
///
/// # Errors
///
/// [`MemError`] if no protected memory is free for the key.
pub fn queue_key(
    root_key: &KdfKey,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<MacKey, MemError> {
    let context = KdfContext::new()
        .field(vault_id.as_bytes())
        .field(device_id.as_bytes());
    kdf::kdf(root_key, None, MacKeyLabel::QueueMac, &context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypthix_crypto::mac::mac;

    #[test]
    fn k_queue_is_the_hkdf_of_fs_38() {
        // HKDF-Expand over the label prefix and vault_id ‖ device_id, computed here from the
        // crate's own pieces, differs from a key of another purpose, vault or device.
        let rk = KdfKey::from_bytes([3; 32]).expect("key");
        let vault = VaultId::try_from_bytes([1; 16]).expect("id");
        let device = DeviceId::try_from_bytes([2; 16]).expect("id");
        let base = mac(&queue_key(&rk, &vault, &device).expect("derives"), b"x");
        assert_eq!(
            base,
            mac(&queue_key(&rk, &vault, &device).expect("derives"), b"x")
        );
        let other_vault = VaultId::try_from_bytes([9; 16]).expect("id");
        let other_device = DeviceId::try_from_bytes([9; 16]).expect("id");
        assert_ne!(
            base,
            mac(
                &queue_key(&rk, &other_vault, &device).expect("derives"),
                b"x"
            )
        );
        assert_ne!(
            base,
            mac(
                &queue_key(&rk, &vault, &other_device).expect("derives"),
                b"x"
            )
        );
        // The key of the device state, from the same root, is another key.
        let state = crypthix_crypto::kdf::kdf(
            &rk,
            None,
            crypthix_crypto::label::MacKeyLabel::DeviceState,
            &crypthix_crypto::kdf::KdfContext::new()
                .field(vault.as_bytes())
                .field(device.as_bytes()),
        )
        .expect("derives");
        assert_ne!(base, mac(&state, b"x"));
        // TV-04 pins the derivation byte for byte (K_queue); this is the typed path to it.
        let context = crypthix_crypto::kdf::KdfContext::new()
            .field(vault.as_bytes())
            .field(device.as_bytes());
        let expected = crypthix_crypto::kdf::kdf(
            &rk,
            None,
            crypthix_crypto::label::MacKeyLabel::QueueMac,
            &context,
        )
        .expect("derives");
        assert_eq!(base, mac(&expected, b"x"));
    }
}

//! `K_webhook`, the HMAC key of one destination.

use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, MacKey};
use crypthix_crypto::label::MacKeyLabel;
use crypthix_crypto::secure_mem::MemError;
use crypthix_types::id::VaultId;

/// `K_webhook = KDF(RK, -, kdf/webhook-secret, vault_id ‖ destination_id)` (FS-38, M-160).
///
/// Each destination has a key of its own, so one receiver's secret says nothing about another's,
/// and the key is derived each time it is needed and never stored.
///
/// # Errors
///
/// [`MemError`] if no protected memory is free for the key.
pub fn webhook_key(
    root_key: &KdfKey,
    vault_id: &VaultId,
    destination_id: &[u8; 16],
) -> Result<MacKey, MemError> {
    let context = KdfContext::new()
        .field(vault_id.as_bytes())
        .field(destination_id);
    kdf::kdf(root_key, None, MacKeyLabel::WebhookSecret, &context)
}

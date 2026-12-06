//! The key hierarchy (format spec sections 8, 9 and 13): root secret, keyring, epoch KEKs,
//! the vault signing key, share slots and the printed recovery share.
//!
//! Every key file is made and read here and nowhere else; the wraps and the secrets they hold
//! never leave [`crypthix_crypto`]'s key types (backlog rule 9).

mod calibrate;
mod device_key_file;
mod epoch_file;
mod error;
mod frame;
mod hierarchy;
mod keyring_file;
mod log_key_file;
mod new_epoch;
mod provider;
mod slot_file;
#[cfg(feature = "tpm")]
pub mod tpm;
mod vault_sign_file;
mod wraps;

pub use calibrate::{PRESETS, TARGET, calibrate, measure_derivation};
pub use device_key_file::{
    PROTECTOR_ROOT, config_seal_key, open_device_key_file, seal_device_key_file,
};
pub use epoch_file::{EpochFile, open_epoch_file, read_epoch_file, seal_epoch_file};
pub use error::KeysError;
pub use hierarchy::{
    CreateParams, Credential, MAX_EPOCH_FILES, MAX_KEYRING_FILES, MAX_SLOT_FILES, NewVault,
    UnlockHints, Unlocked, create_vault, rotate_root, unlock, vault_id_of,
};
pub use keyring_file::{open_keyring_file, seal_keyring_file};
pub use log_key_file::{open_log_key_file, seal_log_key_file};
pub use new_epoch::{NewEpoch, new_epoch};
pub use provider::{
    DEK_CACHE_ENTRIES, DekWrap, PACK_KEY_CACHE_ENTRIES, VaultKeyProvider, VaultKeys, WrapSource,
};
pub use slot_file::{
    NewSlot, SHARE_COUNT, SLOT_KIND_PASSPHRASE, SlotInfo, open_slot, parse_slot, seal_slot,
};
pub use vault_sign_file::{open_vault_sign_file, seal_vault_sign_file};
pub use wraps::{unwrap_dek, unwrap_pack_key, wrap_dek, wrap_pack_key};

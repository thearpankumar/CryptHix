//! The keyring, epoch, vault signing key, device key and log key files on hostile bytes (FS-32, FS-33,
//! FS-36, FS-37, section 9).

use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_keys::tpm::parse_tpm_protector;
use crypthix_keys::{
    KeysError, open_device_key_file, open_epoch_file, open_keyring_file, open_log_key_file,
    open_vault_sign_file, seal_device_key_file, seal_epoch_file, seal_keyring_file,
    seal_log_key_file, seal_vault_sign_file,
};
use crypthix_types::id::VaultId;

fn known(error: &KeysError) {
    assert!(
        matches!(error, KeysError::Format(_) | KeysError::Memory(_)),
        "a key file failed with {error:?}"
    );
}

/// Reads `data` as `mode ‖ key[32] ‖ vault_id[16] ‖ file`: mode 0 a keyring file under the root
/// key `key`, 1 an epoch file under the keyring key `key`, 2 a vault signing key file, 3 a
/// device key file and 4 a log key file under the root key `key`.
///
/// A file that opens is sealed again from what it gave and must open to the same key, so a
/// reader that accepts what it cannot write back, or a key that is not the one in the file,
/// fails here; every other input must fail with a format error.
///
/// # Panics
///
/// If a file fails with anything but a format or memory error, or a file that opens does not
/// seal and open again to the same values.
pub fn key_file_open(data: &[u8]) {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    if rest.len() < 48 {
        return;
    }
    let (key, rest) = rest.split_at(32);
    let (vault, file) = rest.split_at(16);
    let (Ok(key), Ok(vault)) = (<[u8; 32]>::try_from(key), <[u8; 16]>::try_from(vault)) else {
        return;
    };
    let (Ok(vault), Ok(root)) = (VaultId::try_from_bytes(vault), KdfKey::from_bytes(key)) else {
        return;
    };
    match mode % 5 {
        0 => match open_keyring_file(file, &root, &vault) {
            Ok((generation, keyring_key)) => {
                let again =
                    seal_keyring_file(&root, &vault, generation, &keyring_key).expect("seals");
                let (again_generation, again_key) =
                    open_keyring_file(&again, &root, &vault).expect("opens again");
                assert_eq!(again_generation, generation);
                assert_eq!(again_key.to_bytes(), keyring_key.to_bytes());
            }
            Err(error) => known(&error),
        },
        1 => {
            let Ok(keyring) = SealKey::from_bytes(key) else {
                return;
            };
            let from_keyring = |_| keyring.duplicate().map_err(KeysError::from);
            match open_epoch_file(file, &vault, from_keyring) {
                Ok(opened) => {
                    let again = seal_epoch_file(
                        &keyring,
                        &vault,
                        opened.epoch,
                        opened.keyring_gen,
                        opened.created_at,
                        &opened.kek,
                    )
                    .expect("seals");
                    let second =
                        open_epoch_file(&again, &vault, from_keyring).expect("opens again");
                    assert_eq!(second.epoch, opened.epoch);
                    assert_eq!(second.keyring_gen, opened.keyring_gen);
                    assert_eq!(second.created_at, opened.created_at);
                    assert_eq!(second.kek.to_bytes(), opened.kek.to_bytes());
                }
                Err(error) => known(&error),
            }
        }
        2 => match open_vault_sign_file(file, &root, &vault) {
            Ok(master) => {
                let again = seal_vault_sign_file(&root, &vault, &master).expect("seals");
                let second = open_vault_sign_file(&again, &root, &vault).expect("opens again");
                assert_eq!(second.verifying_key(), master.verifying_key());
            }
            Err(error) => known(&error),
        },
        4 => match open_log_key_file(file, &root, &vault) {
            Ok(log_key) => {
                let again = seal_log_key_file(&root, &vault, &log_key).expect("seals");
                let second = open_log_key_file(&again, &root, &vault).expect("opens again");
                assert_eq!(second.to_bytes(), log_key.to_bytes());
            }
            Err(error) => known(&error),
        },
        _ => {
            tpm_protector(file);
            match open_device_key_file(file, &root, &vault) {
                Ok((device_id, device)) => {
                    let again =
                        seal_device_key_file(&root, &vault, &device_id, &device).expect("seals");
                    let (second_id, second) =
                        open_device_key_file(&again, &root, &vault).expect("opens again");
                    assert_eq!(second_id, device_id);
                    assert_eq!(second.verifying_key(), device.verifying_key());
                }
                Err(error) => known(&error),
            }
        }
    }
}

/// A device key file with a TPM protector reads to fields within the limits of 9.6, or to a
/// format error; a file the root opener opens has no TPM protector the reader could also take.
fn tpm_protector(file: &[u8]) {
    match parse_tpm_protector(file) {
        Ok(info) => {
            assert!(info.kind == 2 || info.kind == 3);
            assert_eq!(
                info.kind == 3,
                info.blob.pin,
                "the kind and the PIN flag differ"
            );
            assert!(info.blob.signed.len() <= 8);
            assert!((1..=8).contains(&info.blob.pcrs.as_slice().len()));
        }
        Err(error) => known(&error),
    }
}

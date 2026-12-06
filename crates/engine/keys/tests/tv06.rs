//! Runs TV-06: key wraps (FS-03, FS-32 to FS-36, FS-50). The files and wraps were made by the
//! generator from the format spec alone.

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::sign::SigningKey;
use crypthix_keys::{
    KeysError, open_device_key_file, open_epoch_file, open_keyring_file, open_log_key_file,
    open_vault_sign_file, unwrap_dek, unwrap_pack_key,
};
use crypthix_types::id::{DekId, Epoch, ObjectId, PackId, VaultId};
use serde_json::Value;

use common::{VectorSet, comment, expect, input, input_array, int, key_name, keys_name, output};

const FILE: &str = "crypthix/v0/tv-06-key-wraps.json";

/// The groups of TV-06 and their sizes.
const GROUPS: [(&str, usize); 7] = [
    ("KeyringFile", 8),
    ("EpochFile", 9),
    ("VaultSignFile", 6),
    ("DeviceKeyFile", 8),
    ("DekWrap", 9),
    ("PackKeyWrap", 6),
    ("LogKeyFile", 9),
];

fn vault(test: &Value) -> VaultId {
    VaultId::try_from_bytes(input_array(test, "vaultId")).expect("non-zero ID")
}

fn root_key(test: &Value) -> KdfKey {
    KdfKey::from_bytes(input_array(test, "rootKey")).expect("key")
}

/// Compares an opened result with the test's expectation: the error name, or `Ok` and the
/// output `key` (and `deviceId` when the test lists it).
fn check<T>(test: &Value, result: Result<T, String>, bytes: impl FnOnce(&T) -> Vec<u8>) {
    check_as(test, result, bytes, |key| key);
}

/// [`check`] where the output key is a signing seed and the opened key is compared by its
/// public key.
fn check_seed<T>(test: &Value, result: Result<T, String>, public: impl FnOnce(&T) -> Vec<u8>) {
    check_as(test, result, public, |seed| {
        let seed: [u8; 32] = seed.try_into().expect("a seed");
        SigningKey::from_seed(&seed)
            .expect("seed")
            .verifying_key()
            .as_bytes()
            .to_vec()
    });
}

fn check_as<T>(
    test: &Value,
    result: Result<T, String>,
    bytes: impl FnOnce(&T) -> Vec<u8>,
    expected: impl FnOnce(Vec<u8>) -> Vec<u8>,
) {
    match result {
        Ok(opened) => {
            assert_eq!(expect(test), "Ok", "{}: opened", comment(test));
            assert_eq!(
                bytes(&opened),
                expected(output(test, "key")),
                "{}",
                comment(test)
            );
        }
        Err(name) => assert_eq!(name, expect(test), "{}", comment(test)),
    }
}

#[test]
fn keyring_files() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("KeyringFile") {
        let result = open_keyring_file(&input(test, "file"), &root_key(test), &vault(test))
            .map_err(|error| keys_name(&error).to_owned());
        check(test, result, |(_, key): &(_, SealKey)| {
            key.to_bytes().to_vec()
        });
    }
}

#[test]
fn epoch_files() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("EpochFile") {
        let keyring = SealKey::from_bytes(input_array(test, "keyringKey")).expect("key");
        let result = open_epoch_file(&input(test, "file"), &vault(test), |_| {
            keyring.duplicate().map_err(KeysError::from)
        })
        .map_err(|error| keys_name(&error).to_owned());
        check(test, result, |file| file.kek.to_bytes().to_vec());
    }
}

#[test]
fn vault_signing_key_files() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("VaultSignFile") {
        let result = open_vault_sign_file(&input(test, "file"), &root_key(test), &vault(test))
            .map_err(|error| keys_name(&error).to_owned());
        check_seed(test, result, |master: &SigningKey| {
            master.verifying_key().as_bytes().to_vec()
        });
    }
}

#[test]
fn log_key_files() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("LogKeyFile") {
        let result = open_log_key_file(&input(test, "file"), &root_key(test), &vault(test))
            .map_err(|error| keys_name(&error).to_owned());
        check(test, result, |key: &SealKey| key.to_bytes().to_vec());
    }
}

#[test]
fn device_key_files() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("DeviceKeyFile") {
        let result = open_device_key_file(&input(test, "file"), &root_key(test), &vault(test))
            .map_err(|error| keys_name(&error).to_owned());
        check_seed(test, result, |(device_id, key): &(_, SigningKey)| {
            assert_eq!(device_id.as_bytes().to_vec(), output(test, "deviceId"));
            key.verifying_key().as_bytes().to_vec()
        });
    }
}

#[test]
fn dek_wraps() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("DekWrap") {
        let kek = KdfKey::from_bytes(input_array(test, "kek")).expect("kek");
        let epoch =
            Epoch::try_new(u32::try_from(int(test, "epoch")).expect("epoch")).expect("epoch");
        let result = unwrap_dek(
            &kek,
            &vault(test),
            epoch,
            &ObjectId::try_from_bytes(input_array(test, "objectId")).expect("id"),
            &DekId::try_from_bytes(input_array(test, "dekId")).expect("id"),
            &input_array(test, "dekSalt"),
            &input_array(test, "wrap"),
        )
        .map_err(|error| key_name(error).to_owned());
        check(test, result, |dek: &KdfKey| dek.to_bytes().to_vec());
    }
}

#[test]
fn pack_key_wraps() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("PackKeyWrap") {
        let kek = KdfKey::from_bytes(input_array(test, "kek")).expect("kek");
        let epoch =
            Epoch::try_new(u32::try_from(int(test, "epoch")).expect("epoch")).expect("epoch");
        let result = unwrap_pack_key(
            &kek,
            &vault(test),
            epoch,
            &PackId::try_from_bytes(input_array(test, "packId")).expect("id"),
            &input_array(test, "wrap"),
        )
        .map_err(|error| key_name(error).to_owned());
        check(test, result, |key: &KdfKey| key.to_bytes().to_vec());
    }
}

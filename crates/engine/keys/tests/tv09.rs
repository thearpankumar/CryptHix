//! Runs TV-09: epoch files read by name, and retirement (FS-33, FS-47, FS-92).

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use crypthix_crypto::key::SealKey;
use crypthix_keys::{KeysError, read_epoch_file};
use crypthix_types::id::{Epoch, KeyringGen, VaultId};

use common::{VectorSet, comment, expect, input, input_array, input_ints, int, keys_name, output};

const FILE: &str = "crypthix/v0/tv-09-epoch-files.json";

#[test]
fn epoch_files_by_name_and_retirement() {
    let set = VectorSet::load_exact(FILE, &[("EpochRead", 9)]);
    let epoch = |n: u64| Epoch::try_new(u32::try_from(n).expect("epoch")).ok();
    for test in set.group("EpochRead") {
        let keyring = SealKey::from_bytes(input_array(test, "keyringKey")).expect("key");
        let held =
            KeyringGen::try_new(u32::try_from(int(test, "keyringGen")).expect("gen")).expect("gen");
        let retired: Vec<Epoch> = input_ints(test, "retired")
            .into_iter()
            .filter_map(epoch)
            .collect();
        let name = epoch(int(test, "name")).expect("a name of a file that exists");
        let result = read_epoch_file(
            &input(test, "file"),
            name,
            &VaultId::try_from_bytes(input_array(test, "vaultId")).expect("id"),
            &retired,
            |generation| {
                if generation == held {
                    keyring.duplicate().map_err(KeysError::from)
                } else {
                    Err(KeysError::Format(
                        crypthix_types::format_error::FormatError::MissingKey,
                    ))
                }
            },
        );
        match result {
            Ok(file) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(
                    file.kek.to_bytes().to_vec(),
                    output(test, "key"),
                    "{}",
                    comment(test)
                );
            }
            Err(error) => assert_eq!(keys_name(&error), expect(test), "{}", comment(test)),
        }
    }
}

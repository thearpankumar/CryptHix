//! Runs TV-08: passphrase share slots and Argon2id (FS-40, FS-41). The parsing group is fast;
//! the opening group runs Argon2id at its 256 MiB floor for every case and is `#[ignore]`d
//! (FS-94); the scheduled deep-test job runs it.

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use crypthix_crypto::key::Passphrase;
use crypthix_crypto::root_secret::RootSecret;
use crypthix_keys::{open_slot, parse_slot};
use crypthix_types::id::VaultId;

use common::{VectorSet, comment, expect, input, input_array, input_text, keys_name, output};

const FILE: &str = "crypthix/v0/tv-08-share-slots.json";

/// The groups of TV-08 and their sizes.
const GROUPS: [(&str, usize); 2] = [("SlotParse", 27), ("SlotOpen", 13)];

fn int_out(test: &serde_json::Value, key: &str) -> u64 {
    test[key].as_u64().unwrap_or_else(|| panic!("output {key}"))
}

#[test]
fn slots_are_checked_before_any_kdf_runs() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("SlotParse") {
        match parse_slot(&input(test, "file")) {
            Ok((info, _wrap)) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(u64::from(info.params.m_cost()), int_out(test, "mCost"));
                assert_eq!(u64::from(info.params.t_cost()), int_out(test, "tCost"));
                assert_eq!(
                    u64::from(info.params.parallelism()),
                    int_out(test, "parallelism")
                );
                assert_eq!(info.slot_id.as_bytes().to_vec(), output(test, "slotId"));
            }
            Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
#[ignore = "slow: Argon2id at its 256 MiB floor for every case"]
fn slots_open_with_their_passphrase_and_every_clear_field_is_bound() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("SlotOpen") {
        let vault = VaultId::try_from_bytes(input_array(test, "vaultId")).expect("id");
        let passphrase =
            Passphrase::new_normalized(input_text(test, "passphrase").to_owned()).expect("buffer");
        match open_slot(&input(test, "file"), &vault, &passphrase) {
            Ok((_, share)) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(u64::from(share.x.get()), int_out(test, "x"));
                let y: [u8; 32] = output(test, "y").try_into().expect("y");
                assert_eq!(
                    share.secret.root_commit(&vault).expect("commit"),
                    RootSecret::from_y(&y)
                        .expect("secret")
                        .root_commit(&vault)
                        .expect("commit"),
                    "{}",
                    comment(test)
                );
            }
            Err(error) => assert_eq!(keys_name(&error), expect(test), "{}", comment(test)),
        }
    }
}

//! Runs TV-16: shares and the recovery text (FS-31, FS-42 to FS-45).

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use std::num::NonZeroU8;

use crypthix_crypto::aad::Aad;
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::SealKey;
use crypthix_crypto::recovery;
use crypthix_crypto::root_secret::{RootSecret, ShareToCombine, combine};
use crypthix_types::id::crockford;
use crypthix_types::id::{ShareSetId, ShareSetVersion, VaultId};
use serde_json::Value;

use common::{VectorSet, comment, expect, input, input_array, input_text, key_name, output};

const FILE: &str = "crypthix/v0/tv-16-shares.json";

/// The groups of TV-16 and their sizes.
const GROUPS: [(&str, usize); 5] = [
    ("RecoveryText", 22),
    ("Combine", 10),
    ("RootCommit", 4),
    ("SharePlaintext", 7),
    ("VaultIdText", 21),
];

fn vault(test: &Value) -> VaultId {
    VaultId::try_from_bytes(input_array(test, "vaultId")).expect("non-zero ID")
}

/// The root commitment of the secret whose `y` is `y`: how the runner compares secrets, which
/// have no bytes to show.
fn commit_of(y: &[u8; 32], vault: &VaultId) -> Hash32 {
    RootSecret::from_y(y)
        .expect("a canonical y")
        .root_commit(vault)
        .expect("commit")
}

#[test]
fn recovery_text() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("RecoveryText") {
        let vault = vault(test);
        match recovery::decode(input_text(test, "text"), &vault) {
            Ok((meta, secret)) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(
                    meta.share_set_id.as_bytes().to_vec(),
                    output(test, "shareSetId")
                );
                assert_eq!(
                    u64::from(meta.version.get()),
                    test["version"].as_u64().expect("v")
                );
                assert_eq!(u64::from(meta.x.get()), test["x"].as_u64().expect("x"));
                assert_eq!(u64::from(meta.t.get()), test["t"].as_u64().expect("t"));
                assert_eq!(u64::from(meta.n.get()), test["n"].as_u64().expect("n"));
                let y: [u8; 32] = output(test, "y").try_into().expect("y");
                assert_eq!(
                    secret.root_commit(&vault).expect("commit"),
                    commit_of(&y, &vault),
                    "{}",
                    comment(test)
                );
            }
            Err(error) => assert_eq!(key_name(error), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn combining_shares() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    let vault_id = VaultId::try_from_bytes([9; 16]).expect("id");
    for test in set.group("Combine") {
        let bytes = input(test, "shares");
        assert_eq!(bytes.len() % 55, 0, "{}: whole shares", comment(test));
        // Each share is 55 bytes: set, version, x, t, n and y. The runner holds the secrets in
        // a list first, since a share borrows its secret; a `y` it cannot make a secret of
        // (zero or above the order) is not in this group.
        let records: Vec<&[u8]> = bytes.chunks(55).collect();
        let secrets: Vec<RootSecret> = records
            .iter()
            .map(|r| RootSecret::from_y(&r[23..55].try_into().expect("y")).expect("secret"))
            .collect();
        let shares: Vec<ShareToCombine<'_>> = records
            .iter()
            .zip(&secrets)
            .map(|(r, secret)| ShareToCombine {
                share_set_id: ShareSetId::try_from_bytes(r[..16].try_into().expect("id"))
                    .expect("id"),
                version: ShareSetVersion::try_new(u32::from_be_bytes(
                    r[16..20].try_into().expect("v"),
                ))
                .expect("version"),
                // A share index of 0 is `ShareInvalid` where a share is read (the groups
                // `RecoveryText` and `SharePlaintext`), so none is offered here.
                x: NonZeroU8::new(r[20]).expect("x"),
                t: NonZeroU8::new(r[21]).expect("t"),
                n: NonZeroU8::new(r[22]).expect("n"),
                secret,
            })
            .collect();
        match combine(&shares) {
            Ok(secret) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                let y: [u8; 32] = output(test, "y").try_into().expect("y");
                assert_eq!(
                    secret.root_commit(&vault_id).expect("commit"),
                    commit_of(&y, &vault_id)
                );
            }
            Err(error) => assert_eq!(key_name(error), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn root_commitments() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("RootCommit") {
        let y: [u8; 32] = input_array(test, "y");
        let secret = RootSecret::from_y(&y).expect("secret");
        let commit = Hash32::try_from_bytes(input_array(test, "rootCommit")).expect("hash");
        match secret.check_commit(&vault(test), &commit) {
            Ok(()) => assert_eq!(expect(test), "Ok", "{}", comment(test)),
            Err(error) => assert_eq!(key_name(error), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn share_plaintexts() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("SharePlaintext") {
        let key = SealKey::from_bytes(input_array(test, "key")).expect("key");
        let aad = Aad::from_bytes(input(test, "aad"));
        match RootSecret::open_share(&key, &aad, &input(test, "sealed")) {
            Ok(share) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(u64::from(share.x.get()), int_out(test, "x"));
                assert_eq!(u64::from(share.slot_kind), int_out(test, "slotKind"));
                let y: [u8; 32] = output(test, "y").try_into().expect("y");
                let vault_id = VaultId::try_from_bytes([9; 16]).expect("id");
                assert_eq!(
                    share.secret.root_commit(&vault_id).expect("commit"),
                    commit_of(&y, &vault_id)
                );
            }
            Err(error) => assert_eq!(key_name(error), expect(test), "{}", comment(test)),
        }
    }
}

fn int_out(test: &Value, key: &str) -> u64 {
    test[key].as_u64().unwrap_or_else(|| panic!("output {key}"))
}

/// The text of a vault ID on the recovery sheet (FS-45), written by the generator from bits.
#[test]
fn vault_id_text() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("VaultIdText") {
        match crockford::decode(input_text(test, "text")) {
            Some(id) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(id.to_vec(), output(test, "vaultId"), "{}", comment(test));
                assert_eq!(
                    crockford::encode(&id),
                    test["canonical"].as_str().expect("canonical text"),
                    "{}",
                    comment(test)
                );
            }
            None => assert_eq!(expect(test), "Checksum", "{}", comment(test)),
        }
    }
}

//! Runs TV-26: the TPM slot of kind 3 and the TPM protectors of a device key file (format spec
//! 9.1 and 9.6, v0.66), the `PolicyPCR` digest and the `PolicyAuthorize` policy digest of the
//! sealed object. The vector file is written by the generator from the spec alone; the chip's
//! own digests are checked against these in the swtpm tests, which run at the end of a phase.
#![cfg(feature = "tpm")]

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use crypthix_keys::KeysError;
use crypthix_keys::tpm::{
    PcrSelection, Pin, TpmError, authorized_policy_digest, parse_tpm_protector, parse_tpm_slot,
    pcr_policy_digest, signer_name, signing_hash,
};
use crypthix_types::id::VaultId;

use common::{
    VectorSet, comment, expect, input, input_array, input_ints, input_text, int, keys_name, output,
};

/// An integer the generator wrote beside `expect`.
fn out_int(test: &serde_json::Value, key: &str) -> u64 {
    test[key].as_u64().unwrap_or_else(|| panic!("output {key}"))
}

const FILE: &str = "crypthix/v0/tv-26-tpm-sealing.json";

/// The groups of TV-26 and their sizes.
const GROUPS: [(&str, usize); 5] = [
    ("TpmSlot", 35),
    ("TpmProtector", 13),
    ("PcrDigest", 10),
    ("Authorize", 5),
    ("PinAuth", 9),
];

#[test]
fn tpm_slots_are_read_field_by_field() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("TpmSlot") {
        match parse_tpm_slot(&input(test, "file")) {
            Ok((info, _wrap)) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(info.threshold, 1);
                assert_eq!(
                    info.blob.pcrs.as_slice().len() as u64,
                    out_int(test, "pcrs"),
                    "{}",
                    comment(test)
                );
                assert_eq!(u64::from(info.blob.pin), out_int(test, "pin"));
                assert_eq!(info.blob.signed.len() as u64, out_int(test, "signed"));
            }
            Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn tpm_protectors_are_read_beside_a_root_protector() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("TpmProtector") {
        match parse_tpm_protector(&input(test, "file")) {
            Ok(info) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(
                    u64::from(info.kind),
                    out_int(test, "kind"),
                    "{}",
                    comment(test)
                );
                assert_eq!(u64::from(info.blob.pin), out_int(test, "pin"));
            }
            Err(error) => assert_eq!(keys_name(&error), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn the_policy_digests_follow_the_tpm_specification() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("PcrDigest") {
        let numbers: Vec<u8> = input_ints(test, "pcrs")
            .into_iter()
            .map(|n| u8::try_from(n).expect("small"))
            .collect();
        let values: Vec<[u8; 32]> = input(test, "values")
            .chunks(32)
            .map(|chunk| chunk.try_into().expect("32 bytes"))
            .collect();
        match PcrSelection::new(&numbers) {
            Ok(selection) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                let digest = pcr_policy_digest(&selection, &values).expect("digest");
                assert_eq!(digest.to_vec(), output(test, "digest"), "{}", comment(test));
            }
            Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
        }
    }
    for test in set.group("Authorize") {
        let signer: [u8; 64] = input_array(test, "signer");
        let policy_ref: [u8; 16] = input_array(test, "policyRef");
        let approved: [u8; 32] = input_array(test, "approved");
        let name = signer_name(&signer);
        assert_eq!(name.to_vec(), output(test, "name"), "{}", comment(test));
        let digest = authorized_policy_digest(&name, &policy_ref, int(test, "pin") == 1);
        assert_eq!(digest.to_vec(), output(test, "digest"), "{}", comment(test));
        let hash = signing_hash(&approved, &policy_ref);
        assert_eq!(hash.to_vec(), output(test, "hash"), "{}", comment(test));
    }
}

#[test]
fn a_pin_is_one_auth_value_for_one_vault_by_its_nfkc_form() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("PinAuth") {
        let vault = VaultId::try_from_bytes(input_array(test, "vaultId")).expect("vault id");
        match Pin::new(input_text(test, "pin").to_owned(), &vault) {
            Ok(pin) => {
                assert_eq!(out_int(test, "accepted"), 1, "{}", comment(test));
                let auth = pin.with_auth(|bytes| bytes.to_vec());
                assert_eq!(auth, output(test, "pinDigest"), "{}", comment(test));
            }
            Err(error) => {
                assert_eq!(error, TpmError::PinTooShort, "{}", comment(test));
                assert_eq!(out_int(test, "accepted"), 0, "{}", comment(test));
            }
        }
    }
}

#[test]
fn the_error_type_of_a_protector_is_the_keys_error() {
    // A compile-time check that the runner reads the right error type.
    let _: fn(&[u8]) -> Result<_, KeysError> = parse_tpm_protector;
}

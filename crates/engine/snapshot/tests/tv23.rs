//! Runs the `SnapshotRecord` group of TV-23 (format spec 14.1, FS-93): a whole record file, the
//! key the verifier is given for the signer, and what opening it answers. The file is written by
//! the generator from the spec alone, with its own CBOR writer, preamble and signature input.

use std::path::Path;

use crypthix_crypto::sign::VerifyingKey;
use crypthix_snapshot::{CertifiedKey, SnapshotRecord};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, VaultId};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Set {
    number_of_tests: usize,
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    #[serde(rename = "type")]
    kind: String,
    tests: Vec<Value>,
}

/// The groups of TV-23 and their sizes; the other two are run by `crypthix-core`.
const GROUPS: [(&str, usize); 3] = [
    ("SnapshotRecord", 42),
    ("SnapshotNode", 21),
    ("SnapshotSet", 7),
];

fn load() -> Set {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/test-vectors/crypthix/v0/tv-23-snapshots.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let set: Set = serde_json::from_str(&text).expect("a vector file");
    let found: Vec<(&str, usize)> = set
        .test_groups
        .iter()
        .map(|g| (g.kind.as_str(), g.tests.len()))
        .collect();
    assert_eq!(found, GROUPS);
    assert_eq!(
        set.number_of_tests,
        GROUPS.iter().map(|g| g.1).sum::<usize>()
    );
    set
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn bytes(test: &Value, name: &str) -> Vec<u8> {
    hex(test["inputs"][name]
        .as_str()
        .unwrap_or_else(|| panic!("input {name}")))
}

fn number(test: &Value, name: &str) -> u64 {
    test[name]
        .as_str()
        .unwrap_or_else(|| panic!("output {name}"))
        .parse()
        .expect("a decimal text")
}

fn run(test: &Value) -> Result<SnapshotRecord, FormatError> {
    let vault =
        VaultId::try_from_bytes(bytes(test, "vaultId").try_into().expect("16")).expect("an ID");
    let key =
        VerifyingKey::from_bytes(&bytes(test, "signerKey").try_into().expect("32")).expect("a key");
    let device =
        DeviceId::try_from_bytes(bytes(test, "deviceId").try_into().expect("16")).expect("an ID");
    let known = test["inputs"]["lookup"].as_str() == Some("certified");
    SnapshotRecord::open(&bytes(test, "file"), &vault, |signer: &KeyId| {
        if known && *signer == key.key_id() {
            Ok(CertifiedKey {
                key,
                device_id: device,
            })
        } else {
            Err(FormatError::CertChain)
        }
    })
}

#[test]
fn every_record_opens_or_fails_as_the_vector_says() {
    let set = load();
    for test in &set.test_groups[0].tests {
        let (id, comment) = (
            test["tcId"].as_u64().expect("tcId"),
            test["comment"].as_str().expect("comment"),
        );
        let expect = test["expect"].as_str().expect("expect");
        match run(test) {
            Ok(record) => {
                assert_eq!(expect, "Ok", "tc {id}: {comment}");
                assert_eq!(record.seq.get(), number(test, "seq"), "tc {id}: {comment}");
                assert_eq!(
                    record.root_seq,
                    number(test, "rootSeq"),
                    "tc {id}: {comment}"
                );
                assert_eq!(
                    record.root_hash.as_bytes().as_slice(),
                    hex(test["rootHash"].as_str().expect("hash")),
                    "tc {id}: {comment}"
                );
                assert_eq!(
                    record.created_at,
                    number(test, "createdAt"),
                    "tc {id}: {comment}"
                );
                assert_eq!(
                    u64::from(record.pinned),
                    test["pinned"].as_u64().expect("pinned"),
                    "tc {id}: {comment}"
                );
            }
            Err(error) => assert_eq!(format!("{error:?}"), expect, "tc {id}: {comment}"),
        }
    }
}

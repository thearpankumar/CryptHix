//! Runs TV-19: the genome log chain (FS-84, FS-85). The vector file is written by the generator
//! from the format spec alone, with its own CBOR writer, hashes, CX-AEAD and Ed25519 signatures;
//! each test is a store of segments, the head a root commits to and the head a device saw, and
//! the answer of a walk of the whole chain with the number of the entry it names.

use std::collections::BTreeMap;
use std::path::Path;

use crypthix_crypto::key::SealKey;
use crypthix_crypto::sign::VerifyingKey;
use crypthix_log::{Cause, CertifiedSigner, Log, LogKeys, SignerLookup};
use crypthix_testkit::MemoryBackend;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, LogEntryId, LogHead, LogSeq, VaultId};
use crypthix_types::store_key::StoreKey;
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

fn load() -> Set {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/test-vectors/crypthix/v0/tv-19-log-chain.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let set: Set = serde_json::from_str(&text).expect("a vector file");
    // Every runner pins how many cases a file holds, so a trimmed file fails here too.
    let found: Vec<(&str, usize)> = set
        .test_groups
        .iter()
        .map(|g| (g.kind.as_str(), g.tests.len()))
        .collect();
    assert_eq!(found, [("ChainWalk", PINNED)]);
    assert_eq!(set.number_of_tests, PINNED);
    set
}

const PINNED: usize = 59;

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

fn text<'a>(test: &'a Value, name: &str) -> Option<&'a str> {
    test["inputs"][name].as_str()
}

/// `seq:hex`.
fn head_of(text: &str) -> LogHead {
    let (seq, hash) = text.split_once(':').expect("seq:hash");
    LogHead {
        seq: LogSeq::try_new(seq.parse().expect("a number")).expect("non-zero"),
        hash: LogEntryId::try_from_bytes(hex(hash).try_into().expect("32 bytes")).expect("hash"),
    }
}

struct Lookup {
    key: VerifyingKey,
    device: DeviceId,
    certified: bool,
}

impl SignerLookup for Lookup {
    fn signer(&self, signer: &KeyId) -> Result<CertifiedSigner, FormatError> {
        if !self.certified || *signer != self.key.key_id() {
            return Err(FormatError::CertChain);
        }
        Ok(CertifiedSigner {
            key: self.key,
            device_id: self.device,
        })
    }
}

fn run(test: &Value) -> Result<u64, (Option<u64>, FormatError)> {
    let key =
        SealKey::from_bytes(bytes(test, "logKey").try_into().expect("32 bytes")).expect("a key");
    let keys = LogKeys {
        vault_id: VaultId::try_from_bytes(bytes(test, "vaultId").try_into().expect("16"))
            .expect("id"),
        key: &key,
    };
    let lookup = Lookup {
        key: VerifyingKey::from_bytes(&bytes(test, "signerKey").try_into().expect("32"))
            .expect("a key"),
        device: DeviceId::try_from_bytes(bytes(test, "deviceId").try_into().expect("16"))
            .expect("id"),
        certified: text(test, "lookup") == Some("certified"),
    };
    let mut files = BTreeMap::new();
    for number in 1..=8 {
        let Some(name) = text(test, &format!("name{number}")) else {
            continue;
        };
        let stored = StoreKey::parse(name)
            .expect("canonical")
            .expect("a segment name");
        files.insert(stored, bytes(test, &format!("segment{number}")));
    }
    let backend = MemoryBackend::from_files(files);
    let head = head_of(text(test, "head").expect("head"));
    let seen = text(test, "seen").map(head_of);
    Log::new(&backend, keys, &lookup)
        .verify_chain(head, seen, &mut |_| {})
        .map(|report| report.entries)
        .map_err(|error| match error.cause {
            Cause::Format(format) => (error.seq.map(LogSeq::get), format),
            other => panic!("not a format error: {other:?}"),
        })
}

#[test]
fn every_walk_gives_the_answer_and_names_the_entry_the_vector_says() {
    let set = load();
    for test in &set.test_groups[0].tests {
        let (id, comment) = (
            test["tcId"].as_u64().expect("tcId"),
            test["comment"].as_str().expect("comment"),
        );
        let expect = test["expect"].as_str().expect("expect");
        match run(test) {
            Ok(entries) => {
                assert_eq!(expect, "Ok", "tc {id}: {comment}");
                assert_eq!(
                    Some(entries),
                    test["entries"].as_u64(),
                    "tc {id}: {comment}"
                );
            }
            Err((seq, error)) => {
                assert_eq!(
                    format!("{error:?}"),
                    expect,
                    "tc {id}: {comment} (failed at {seq:?})"
                );
                assert_eq!(seq, test["failedAt"].as_u64(), "tc {id}: {comment}");
            }
        }
    }
}

#[test]
fn the_set_covers_every_error_the_matrix_names() {
    let set = load();
    let expects: std::collections::BTreeSet<&str> = set.test_groups[0]
        .tests
        .iter()
        .filter_map(|t| t["expect"].as_str())
        .collect();
    for name in [
        "Ok",
        "Rollback",
        "Fork",
        "Signature",
        "CertChain",
        "Binding",
        "ZeroValue",
        "Schema",
        "Decrypt",
        "UnknownCritical",
        "Limit",
        "NonCanonical",
        "NameMismatch",
        "Flags",
        "UnsupportedFormat",
        "UnsupportedStruct",
        "TrailingBytes",
        "Truncated",
    ] {
        assert!(expects.contains(name), "no vector expects {name}");
    }
}

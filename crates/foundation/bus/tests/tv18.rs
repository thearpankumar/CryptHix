//! Runs TV-18: the queue job envelope (FS-86). The vector file is written by the generator from
//! the format spec alone, with its own CBOR writer and MAC.

use std::path::Path;

use crypthix_bus::envelope::{Audience, accept_job, check_name, open_job, seal_job};
use crypthix_crypto::key::MacKey;
use crypthix_crypto::mac::mac;
use crypthix_types::id::{JobSeq, SenderId, VaultId};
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
        .join("../../../tests/test-vectors/crypthix/v0/tv-18-queue-envelope.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let set: Set = serde_json::from_str(&text).expect("a vector file");
    // Every runner pins how many cases a file holds, so a trimmed file fails here too.
    let found: Vec<(&str, usize)> = set
        .test_groups
        .iter()
        .map(|g| (g.kind.as_str(), g.tests.len()))
        .collect();
    assert_eq!(found, [("JobOpen", 82), ("JobAccept", 17), ("JobName", 3)]);
    assert_eq!(set.number_of_tests, 102);
    set
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The job file of a test: its `file`, or, for the files too large for hex, the bytes before a
/// run of zeros, the count of zeros and the bytes after them.
fn file_of(test: &Value) -> Vec<u8> {
    let Some(head) = test["inputs"]["fileHead"].as_str() else {
        return input(test, "file");
    };
    let zeros = usize::try_from(test["inputs"]["fileZeros"].as_u64().expect("fileZeros"))
        .expect("a length");
    let tail = input(test, "fileTail");
    [hex(head), vec![0; zeros], tail].concat()
}

fn input(test: &Value, name: &str) -> Vec<u8> {
    hex(test["inputs"][name]
        .as_str()
        .unwrap_or_else(|| panic!("input {name}")))
}

fn text<'a>(test: &'a Value, name: &str) -> &'a str {
    test["inputs"][name]
        .as_str()
        .unwrap_or_else(|| panic!("input {name}"))
}

fn key_of(test: &Value) -> MacKey {
    MacKey::from_bytes(input(test, "key").try_into().expect("32 bytes")).expect("a key")
}

fn expect(test: &Value) -> &str {
    test["expect"].as_str().expect("expect")
}

fn comment(test: &Value) -> &str {
    test["comment"].as_str().expect("comment")
}

fn group<'a>(set: &'a Set, kind: &str) -> &'a [Value] {
    &set.test_groups
        .iter()
        .find(|g| g.kind == kind)
        .expect("group")
        .tests
}

#[test]
fn job_files() {
    let set = load();
    for test in group(&set, "JobOpen") {
        let file = file_of(test);
        let key = key_of(test);
        match open_job(&file, &key) {
            Ok(job) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(
                    job.seq.get().to_string(),
                    test["seq"].as_str().expect("seq")
                );
                assert_eq!(job.payload, hex(test["payload"].as_str().expect("payload")));
                // The MAC is the one over the preamble's first 16 bytes and the covered map,
                // computed here with the crypto crate directly, not by the queue's code.
                let covered = hex(test["coveredMap"].as_str().expect("map"));
                let expected = hex(test["mac"].as_str().expect("mac"));
                let computed = mac(&key, &[&file[..16], &covered].concat());
                assert_eq!(
                    computed.as_bytes().as_slice(),
                    expected,
                    "{}",
                    comment(test)
                );
                assert!(
                    file.windows(32).any(|w| w == expected.as_slice()),
                    "{}",
                    comment(test)
                );
                // A job written again is the file, unless the file had keys the reader ignores.
                let flags = test["flags"].as_array().expect("flags");
                let ignores = flags
                    .iter()
                    .any(|f| matches!(f.as_str(), Some("UnknownKey" | "ReservedSig")));
                if !ignores {
                    assert_eq!(
                        seal_job(&job, &key).expect("seals"),
                        file,
                        "{}",
                        comment(test)
                    );
                }
            }
            Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn what_a_receiver_accepts() {
    let set = load();
    for test in group(&set, "JobAccept") {
        let audience = Audience {
            vault: VaultId::try_from_bytes(input(test, "vault").try_into().expect("16"))
                .expect("id"),
            recipient: SenderId::try_from_bytes(input(test, "recipient").try_into().expect("16"))
                .expect("id"),
        };
        let last: u64 = text(test, "lastSeq").parse().expect("number");
        let now: u64 = text(test, "now").parse().expect("number");
        let result = accept_job(
            &input(test, "file"),
            &key_of(test),
            &audience,
            now,
            JobSeq::try_new(last).ok(),
        );
        match result {
            Ok(_) => assert_eq!(expect(test), "Ok", "{}", comment(test)),
            Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn names_carry_the_sender_and_sequence() {
    let set = load();
    for test in group(&set, "JobName") {
        let job = open_job(&input(test, "file"), &key_of(test)).expect("a valid job");
        let sender = SenderId::try_from_bytes(input(test, "nameSender").try_into().expect("16"))
            .expect("id");
        let seq = JobSeq::try_new(text(test, "nameSeq").parse().expect("number")).expect("seq");
        match check_name(&job, &sender, seq) {
            Ok(()) => assert_eq!(expect(test), "Ok", "{}", comment(test)),
            Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
        }
    }
}

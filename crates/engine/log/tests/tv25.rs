//! Runs TV-25: the records of the guard, the details of a kind 8 entry of subtype 2 (canaries)
//! and 3 (learning start and exceptions) (format spec 15, v0.59). The vector file is written by the generator from the spec alone.

use std::path::Path;

use crypthix_log::{CanarySet, GuardState};
use serde_json::Value;

/// Every runner pins how many cases a file holds, so a trimmed file fails here too.
const PINNED: usize = 22;
/// The cases of the `GuardState` group.
const PINNED_STATE: usize = 20;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn tv25_canary_set() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/test-vectors/crypthix/v0/tv-25-canary-set.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let file: Value = serde_json::from_str(&text).expect("a vector file");
    assert_eq!(file["set"], "TV-25");
    let groups = file["testGroups"].as_array().expect("groups");
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0]["type"], "CanarySet");
    assert_eq!(groups[1]["type"], "GuardState");
    let tests = groups[0]["tests"].as_array().expect("tests");
    assert_eq!(tests.len(), PINNED);
    let states = groups[1]["tests"].as_array().expect("tests");
    assert_eq!(states.len(), PINNED_STATE);
    assert_eq!(file["numberOfTests"], PINNED + PINNED_STATE);
    for test in states {
        let details = hex(test["inputs"]["details"].as_str().expect("details"));
        let expect = test["expect"].as_str().expect("expect");
        let got = GuardState::decode(&details);
        let name = got.as_ref().err().map_or("Ok", |e| e.name());
        assert_eq!(name, expect, "tcId {}: {}", test["tcId"], test["comment"]);
        if let Ok(state) = got {
            assert_eq!(
                test["hashes"],
                state.exceptions.len(),
                "{}",
                test["comment"]
            );
            assert_eq!(
                test["started"], state.learning_started,
                "{}",
                test["comment"]
            );
            if !test["comment"].as_str().expect("c").contains("ignored") {
                assert_eq!(
                    state.encode().expect("encodes"),
                    details,
                    "{}",
                    test["comment"]
                );
            }
        }
    }
    for test in tests {
        let details = hex(test["inputs"]["details"].as_str().expect("details"));
        let expect = test["expect"].as_str().expect("expect");
        let got = CanarySet::decode(&details);
        let name = got.as_ref().err().map_or("Ok", |e| e.name());
        assert_eq!(name, expect, "tcId {}: {}", test["tcId"], test["comment"]);
        if let Ok(set) = got {
            assert_eq!(test["hashes"], set.hashes.len(), "{}", test["comment"]);
            // A set that reads writes back to the same bytes, unless it held an ordinary key
            // that a writer drops.
            if !test["comment"].as_str().expect("c").contains("ignored") {
                assert_eq!(
                    set.encode().expect("encodes"),
                    details,
                    "{}",
                    test["comment"]
                );
            }
        }
    }
}

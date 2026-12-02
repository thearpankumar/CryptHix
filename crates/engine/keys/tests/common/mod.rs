//! Helpers shared by the vector runners of this crate.
//!
//! This mirrors `crates/engine/core/tests/common/mod.rs` (a fix to how vectors are loaded or
//! decoded belongs in both; they are not shared through a `#[path]` module because the crates are
//! peers), cut down to what the key-file sets need.

use std::fs;
use std::path::Path;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crypthix_crypto::key::KeyError;
use crypthix_keys::KeysError;

/// Reads a vector file under `tests/test-vectors/`.
pub(crate) fn load<T: DeserializeOwned>(relative: &str) -> T {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/test-vectors")
        .join(relative);
    let text =
        fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Decodes lowercase or uppercase hex.
pub(crate) fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd-length hex: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// A generated CryptHix set (format spec 20.2), with tests kept as JSON.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VectorSet {
    pub(crate) number_of_tests: usize,
    pub(crate) test_groups: Vec<VectorGroup>,
}

/// One group of a generated set.
#[derive(Deserialize)]
pub(crate) struct VectorGroup {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) tests: Vec<Value>,
}

impl VectorSet {
    /// Loads a set and checks it has exactly the expected groups, in order, with these numbers of
    /// tests, so a generator change that drops cases fails here as well as in `vectors --check`.
    pub(crate) fn load_exact(relative: &str, groups: &[(&str, usize)]) -> Self {
        let set: VectorSet = load(relative);
        let found: Vec<(&str, usize)> = set
            .test_groups
            .iter()
            .map(|group| (group.kind.as_str(), group.tests.len()))
            .collect();
        assert_eq!(found, groups, "{relative}: groups and test counts");
        let total: usize = groups.iter().map(|(_, count)| count).sum();
        assert_eq!(set.number_of_tests, total, "{relative}: numberOfTests");
        set
    }

    /// The tests of the group `kind`.
    pub(crate) fn group(&self, kind: &str) -> &[Value] {
        &self
            .test_groups
            .iter()
            .find(|group| group.kind == kind)
            .unwrap_or_else(|| panic!("group {kind}"))
            .tests
    }
}

fn text<'a>(test: &'a Value, key: &str) -> &'a str {
    test["inputs"][key]
        .as_str()
        .unwrap_or_else(|| panic!("input {key}"))
}

/// A byte input of a generated test.
pub(crate) fn input(test: &Value, key: &str) -> Vec<u8> {
    hex(text(test, key))
}

/// A byte input of exactly `N` bytes.
pub(crate) fn input_array<const N: usize>(test: &Value, key: &str) -> [u8; N] {
    input(test, key).try_into().expect("the expected length")
}

/// A text input of a generated test.
pub(crate) fn input_text<'a>(test: &'a Value, key: &str) -> &'a str {
    text(test, key)
}

/// An integer input of a generated test.
pub(crate) fn int(test: &Value, key: &str) -> u64 {
    test["inputs"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("integer input {key}"))
}

/// A list of integers given as an input.
pub(crate) fn input_ints(test: &Value, key: &str) -> Vec<u64> {
    test["inputs"][key]
        .as_array()
        .unwrap_or_else(|| panic!("input {key}"))
        .iter()
        .map(|value| value.as_u64().expect("an integer"))
        .collect()
}

/// An expected byte output of a generated test.
pub(crate) fn output(test: &Value, key: &str) -> Vec<u8> {
    hex(test[key].as_str().unwrap_or_else(|| panic!("output {key}")))
}

/// The test's comment, for assertion messages.
pub(crate) fn comment(test: &Value) -> &str {
    test["comment"].as_str().expect("comment")
}

/// The error name (or `Ok`) the test expects.
pub(crate) fn expect(test: &Value) -> &str {
    test["expect"].as_str().expect("expect")
}

/// The name of a key-file error; anything but a format error is a bug in the set-up.
pub(crate) fn keys_name(error: &KeysError) -> &'static str {
    match error {
        KeysError::Format(format) => format.name(),
        other => panic!("not a format error: {other:?}"),
    }
}

/// The name of a key error.
pub(crate) fn key_name(error: KeyError) -> &'static str {
    match error {
        KeyError::Format(format) => format.name(),
        other => panic!("not a format error: {other:?}"),
    }
}

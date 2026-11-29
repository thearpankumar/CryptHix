//! Helpers shared by the vector runners.
//!
//! This mirrors `crates/foundation/crypto/tests/common/mod.rs`, plus the `zstd` header field and
//! the integer accessors of generated sets. Keep the two in sync: a fix to how vectors are
//! loaded or decoded belongs in both. They are not shared through a `#[path]` module because
//! the crypto crate's tests would then reach up into a crate of a higher layer.

use std::fs;
use std::path::Path;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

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

/// Decodes hex of exactly `N` bytes.
pub(crate) fn hex_array<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().expect("hex of the expected length")
}

/// A generated CryptHix set (format spec 20.2), with tests kept as JSON.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VectorSet {
    /// The zstd version the generator linked, for sets that compress.
    pub(crate) zstd: Option<String>,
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
}

/// A text input of a generated test.
pub(crate) fn text<'a>(test: &'a Value, key: &str) -> &'a str {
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
    hex_array(text(test, key))
}

/// An expected byte output of a generated test.
pub(crate) fn output(test: &Value, key: &str) -> Vec<u8> {
    hex(test[key].as_str().unwrap_or_else(|| panic!("output {key}")))
}

/// A signed integer input of a generated test.
pub(crate) fn signed(test: &Value, key: &str) -> i64 {
    test["inputs"][key]
        .as_i64()
        .unwrap_or_else(|| panic!("integer input {key}"))
}

/// An integer input of a generated test.
pub(crate) fn int(test: &Value, key: &str) -> u64 {
    test["inputs"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("integer input {key}"))
}

/// An expected integer output of a generated test.
pub(crate) fn output_int(test: &Value, key: &str) -> u64 {
    test[key]
        .as_u64()
        .unwrap_or_else(|| panic!("integer output {key}"))
}

/// An expected list of integers of a generated test.
pub(crate) fn output_ints(test: &Value, key: &str) -> Vec<u64> {
    test[key]
        .as_array()
        .unwrap_or_else(|| panic!("output {key}"))
        .iter()
        .map(|value| value.as_u64().expect("an integer"))
        .collect()
}

/// Whether a generated test has an input named `key`.
pub(crate) fn has_input(test: &Value, key: &str) -> bool {
    test["inputs"].get(key).is_some()
}

/// The test's comment, for assertion messages.
pub(crate) fn comment(test: &Value) -> &str {
    test["comment"].as_str().expect("comment")
}

/// The error name (or `Ok`) the test expects.
pub(crate) fn expect(test: &Value) -> &str {
    test["expect"].as_str().expect("expect")
}

/// A JSON integer as a length.
pub(crate) fn usize_of(value: u64) -> usize {
    usize::try_from(value).expect("fits")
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

/// Whether a generated test has an expected output named `key`.
pub(crate) fn has_output(test: &Value, key: &str) -> bool {
    test.get(key).is_some()
}

/// An expected text output of a generated test.
pub(crate) fn text_output<'a>(test: &'a Value, key: &str) -> &'a str {
    test[key]
        .as_str()
        .unwrap_or_else(|| panic!("text output {key}"))
}

/// The node `base` (a CBOR map) with the entry `1: bstr(pad zero bytes)` added as its first
/// entry, the padding of a node of an exact size: the map head grows by no byte (it has fewer
/// than 23 entries), key 1 sorts before every negative key, and the byte string's head takes
/// 1, 2, 3 or 5 bytes.
pub(crate) fn padded(base: &[u8], pad: usize) -> Vec<u8> {
    let mut out = vec![base[0] + 1, 0x01];
    match pad {
        0..=23 => out.push(0x40 | u8::try_from(pad).expect("small")),
        24..=255 => out.extend([0x58, u8::try_from(pad).expect("small")]),
        256..=65_535 => {
            out.push(0x59);
            out.extend(u16::try_from(pad).expect("small").to_be_bytes());
        }
        _ => {
            out.push(0x5a);
            out.extend(u32::try_from(pad).expect("fits").to_be_bytes());
        }
    }
    out.resize(out.len() + pad, 0);
    out.extend_from_slice(&base[1..]);
    out
}

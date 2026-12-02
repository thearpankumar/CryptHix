//! Helpers shared by the store tests.
#![allow(dead_code, reason = "each test file uses some of the helpers")]

pub(crate) mod sim_fs;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crypthix_types::id::{RootSeq, ShardId};
use crypthix_types::store_key::StoreKey;

/// A fresh empty folder under the cargo target folder (never `/tmp`, which is memory).
pub(crate) fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("makes the scratch folder");
    dir
}

pub(crate) fn shard(first: u8, rest: u8) -> StoreKey {
    let mut bytes = [rest; 32];
    bytes[0] = first;
    StoreKey::Shard(ShardId::try_from_bytes(bytes).expect("non-zero"))
}

pub(crate) fn root(seq: u64) -> StoreKey {
    StoreKey::Root(RootSeq::try_new(seq).expect("non-zero"))
}

/// Reads a vector file under `tests/test-vectors/`.
pub(crate) fn load<T: serde::de::DeserializeOwned>(relative: &str) -> T {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/test-vectors")
        .join(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Decodes hex.
pub(crate) fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd-length hex: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// A generated set (format spec 20.2).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VectorSet {
    pub(crate) number_of_tests: usize,
    pub(crate) test_groups: Vec<VectorGroup>,
}

#[derive(serde::Deserialize)]
pub(crate) struct VectorGroup {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) tests: Vec<serde_json::Value>,
}

impl VectorSet {
    /// Loads a set and checks it has exactly these groups and numbers of tests.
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

    pub(crate) fn group(&self, kind: &str) -> &[serde_json::Value] {
        &self
            .test_groups
            .iter()
            .find(|group| group.kind == kind)
            .unwrap_or_else(|| panic!("group {kind}"))
            .tests
    }
}

pub(crate) fn input(test: &serde_json::Value, key: &str) -> Vec<u8> {
    hex(test["inputs"][key]
        .as_str()
        .unwrap_or_else(|| panic!("input {key}")))
}

pub(crate) fn input_text<'a>(test: &'a serde_json::Value, key: &str) -> &'a str {
    test["inputs"][key]
        .as_str()
        .unwrap_or_else(|| panic!("input {key}"))
}

pub(crate) fn int(test: &serde_json::Value, key: &str) -> u64 {
    test["inputs"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("integer input {key}"))
}

pub(crate) fn expect(test: &serde_json::Value) -> &str {
    test["expect"].as_str().expect("expect")
}

pub(crate) fn comment(test: &serde_json::Value) -> &str {
    test["comment"].as_str().expect("comment")
}

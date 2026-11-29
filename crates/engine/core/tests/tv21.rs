//! Runs TV-21: the path rules of FS-71. The index tree and the entries (FS-72, FS-73) come in
//! a later group of the same file.

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use crypthix_core::index::validate_path;
use crypthix_types::format_error::FormatError;
use serde_json::Value;

use common::VectorSet;

const FILE: &str = "crypthix/v0/tv-21-path-index.json";

/// The groups of TV-21 and their sizes. Part 4 of the item adds the index tree groups.
const GROUPS: [(&str, usize); 1] = [("Path", 37)];

/// A path given as `path` hex, or as `pathPattern` repeated to `pathLength` bytes.
fn path(test: &Value) -> Vec<u8> {
    if common::has_input(test, "path") {
        common::input(test, "path")
    } else {
        let len = usize::try_from(common::int(test, "pathLength")).expect("fits");
        common::input(test, "pathPattern")
            .into_iter()
            .cycle()
            .take(len)
            .collect()
    }
}

#[test]
fn paths() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    let mut seen = std::collections::BTreeSet::new();
    for group in &set.test_groups {
        for test in &group.tests {
            let comment = test["comment"].as_str().expect("comment");
            let expect = test["expect"].as_str().expect("expect");
            let result = validate_path(&path(test));
            match expect {
                "Ok" => assert_eq!(result, Ok(()), "{comment}"),
                name => assert_eq!(result.map_err(FormatError::name), Err(name), "{comment}"),
            }
            seen.insert(expect.to_owned());
        }
    }
    let seen: Vec<&str> = seen.iter().map(String::as_str).collect();
    assert_eq!(seen, ["Ok", "Path"], "both results are covered");
}

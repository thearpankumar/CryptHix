//! The daemon and the API build neither the active epoch nor a root from unchecked parts: they
//! go through `crypthix-vault` (the opening order, `CheckedEpoch`, the commit order), which is
//! the one place `ActiveEpoch::from_verified` is called (finding F-072).
#![cfg(target_os = "linux")]

use std::fs;
use std::path::Path;

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).expect("reads").flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push((
                path.display().to_string(),
                fs::read_to_string(&path).expect("reads"),
            ));
        }
    }
}

#[test]
fn neither_the_daemon_nor_the_api_calls_the_unchecked_epoch_constructors() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    sources(&here.join("src"), &mut files);
    sources(&here.join("../../crates/access/api/src"), &mut files);
    assert!(files.len() > 10, "{} files", files.len());
    for (name, text) in files {
        for forbidden in [
            "from_verified",
            "CheckedEpoch::from_new",
            "ActiveEpoch",
            "RootInputs",
            "Writer::new",
        ] {
            assert!(!text.contains(forbidden), "{name} uses {forbidden}");
        }
    }
}

#[test]
fn only_the_vault_crate_calls_from_verified() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for dir in [
        "apps",
        "crates/access",
        "crates/security",
        "crates/engine/vault/src",
    ] {
        sources(&root.join(dir), &mut files);
    }
    let callers: Vec<_> = files
        .iter()
        .filter(|(name, text)| text.contains("from_verified(") && !name.contains("/tests/"))
        .map(|(name, _)| name.rsplit('/').next().expect("name").to_owned())
        .collect();
    assert_eq!(callers, ["epoch.rs"], "{callers:?}");
}

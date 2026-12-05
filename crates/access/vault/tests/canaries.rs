//! Canaries in a vault: placed once with the real commit path, named in the log by path hash
//! only, found again after a restart, and shaped like the vault's own files (A6, A-14, M-23).
#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{RealFs, VaultDir};
use crypthix_types::id::VaultId;
use crypthix_vault::held::{HeldVault, PutJob};
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::log::{LogLine, LogReport};
use crypthix_vault::session::hex;

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn folder(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("canary-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("folder");
    dir
}

fn make(name: &str) -> (PathBuf, VaultId) {
    use std::os::unix::fs::DirBuilderExt;
    let root = folder(name);
    let staging = root.join("staging");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = VaultDir::create(&staging).unwrap_or_else(|e| panic!("{e:?}"));
    let backend = dir.backend();
    let made = init_into(
        &backend,
        &RealFs::new(staging.clone()),
        &InitParams {
            passphrase: &pass(),
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: NOW,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    drop((dir, backend));
    let id = root.join(hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &id).expect("renames");
    (id, made.vault_id)
}

fn held(path: &Path, id: &VaultId) -> HeldVault {
    HeldVault::open(
        path,
        id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

fn job(dir: &Path, path: &str, bytes: &[u8]) -> PutJob {
    let file = dir.join(format!("src-{}", path.replace('/', "_")));
    fs::write(&file, bytes).expect("source");
    PutJob {
        path: IndexPath::try_new(path.as_bytes()).expect("path"),
        class: ObjectClass::Ordinary,
        source: File::open(&file).expect("open"),
    }
}

fn report(vault: &HeldVault) -> (Vec<LogLine>, LogReport) {
    vault.log(usize::MAX).unwrap_or_else(|e| panic!("{e}"))
}

use crypthix_guard::{CanaryRegistry, canary::CanaryKind};
use crypthix_vault::fs::FsKind;

fn put_files(vault: &mut HeldVault, dir: &Path, n: usize) {
    let jobs = (0..n)
        .map(|i| {
            job(
                dir,
                &format!("proj{}/src/file{i}.rs", i % 4),
                &vec![b'x'; 200 + i * 37],
            )
        })
        .collect();
    vault
        .commit_group(jobs, NOW)
        .unwrap_or_else(|e| panic!("{e}"));
}

/// Every file path of the vault.
fn walk(vault: &HeldVault, dir: &[u8], out: &mut Vec<Vec<u8>>) {
    for child in vault.fs_children(dir, None, 10_000).expect("children") {
        let path = if dir.is_empty() {
            child.name.clone()
        } else {
            [dir, b"/", child.name.as_slice()].concat()
        };
        match child.kind {
            FsKind::Dir => walk(vault, &path, out),
            _ => out.push(path),
        }
    }
}

fn registry_of(vault: &HeldVault) -> CanaryRegistry {
    let set = vault
        .latest_canaries()
        .unwrap_or_else(|e| panic!("{e}"))
        .expect("a set");
    let mut registry = CanaryRegistry::new();
    for hash in set.hashes {
        registry.insert_hash(hash, CanaryKind::Document);
    }
    registry
}

#[test]
fn canaries_are_placed_once_and_the_log_names_them_by_hash() {
    let (path, id) = make("place");
    let mut vault = held(&path, &id);
    put_files(&mut vault, &path, 80);
    assert_eq!(vault.latest_canaries().expect("reads"), None);
    let before = vault.summary().root_seq;
    let placed = vault
        .place_canaries(NOW + 10)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(placed.placed && placed.count >= 4, "{placed:?}");
    assert_eq!(placed.root_seq, before + 1, "one commit");
    let registry = registry_of(&vault);
    assert_eq!(registry.len(), placed.count);
    // Every canary is a real file of the vault with attributes, found by its path hash.
    let mut all = Vec::new();
    walk(&vault, b"", &mut all);
    let canaries: Vec<&Vec<u8>> = all
        .iter()
        .filter(|p| registry.kind_of(p).is_some())
        .collect();
    assert_eq!(canaries.len(), placed.count, "each named canary exists");
    for path in canaries {
        let stat = vault.fs_stat(path).expect("stat").expect("exists");
        assert!(
            stat.mode.is_some() && stat.mtime_ns.is_some(),
            "attributes like a real file"
        );
        let read = vault.fs_read(path, 0, 1 << 20).expect("reads");
        assert_eq!(read.len() as u64, stat.size);
    }
    // The log holds the set and no path.
    let (lines, _) = report(&vault);
    assert!(
        lines
            .iter()
            .any(|l| l.text == format!("GuardAlert trap set of {}", placed.count)),
        "{:?}",
        lines.iter().map(|l| &l.text).collect::<Vec<_>>()
    );
    for line in &lines {
        assert!(
            !line.text.contains(".env") && !line.text.contains("id_ed25519"),
            "{}",
            line.text
        );
    }
    // Once: a second call changes nothing.
    let again = vault
        .place_canaries(NOW + 20)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!again.placed && again.count == placed.count);
    assert_eq!(vault.summary().root_seq, before + 1);
}

#[test]
fn the_set_and_the_files_survive_a_restart_and_the_log_verifies() {
    let (path, id) = make("restart");
    let mut vault = held(&path, &id);
    put_files(&mut vault, &path, 60);
    let placed = vault
        .place_canaries(NOW + 10)
        .unwrap_or_else(|e| panic!("{e}"));
    drop(vault);
    let vault = held(&path, &id);
    let set = vault.latest_canaries().expect("reads").expect("a set");
    assert_eq!(set.hashes.len(), placed.count);
    let (_, log) = report(&vault);
    assert_eq!(log.head_seq, log.entries);
    assert!(vault.verify().is_ok());
}

#[test]
fn another_root_gives_other_places_and_names() {
    // The seed comes from the root key, so two vaults with the same files differ (A-14).
    let (path, id) = make("again");
    let mut vault = held(&path, &id);
    put_files(&mut vault, &path, 60);
    let first = vault
        .place_canaries(NOW + 10)
        .unwrap_or_else(|e| panic!("{e}"));
    drop(vault);
    let (other, other_id) = make("other");
    let mut second = held(&other, &other_id);
    put_files(&mut second, &other, 60);
    let theirs = second
        .place_canaries(NOW + 10)
        .unwrap_or_else(|e| panic!("{e}"));
    // The number depends on the seed too, within the planner's bounds.
    for n in [first.count, theirs.count] {
        assert!((4..=24).contains(&n), "{n}");
    }
    let a = held(&path, &id).latest_canaries().expect("a").expect("set");
    let b = second.latest_canaries().expect("b").expect("set");
    assert_ne!(a.hashes, b.hashes, "another root, other places and names");
}

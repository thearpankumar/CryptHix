//! A vault held open: the commits, reads and rotations the daemon makes, on a real folder.
#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, RealFs};
use crypthix_types::id::VaultId;
use crypthix_vault::held::{HeldVault, PutJob};
use crypthix_vault::init::{InitParams, init_into};

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass(text: &str) -> Passphrase {
    Passphrase::new_normalized(text.to_owned()).expect("passphrase")
}

fn folder(name: &str) -> PathBuf {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("held-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("folder");
    dir
}

/// A new vault on disk; returns its folder and ID.
fn make(name: &str) -> (PathBuf, VaultId) {
    use std::os::unix::fs::DirBuilderExt;
    let root = folder(name);
    let staging = root.join("staging");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = crypthix_store::VaultDir::create(&staging).unwrap_or_else(|e| panic!("{e:?}"));
    let backend = dir.backend();
    let made = init_into(
        &backend,
        &RealFs::new(staging.clone()),
        &InitParams {
            passphrase: &pass(PASS),
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: NOW,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    drop((dir, backend));
    let id = root.join(crypthix_vault::session::hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &id).expect("renames");
    (id, made.vault_id)
}

fn open(path: &Path, id: &VaultId) -> HeldVault {
    HeldVault::open(
        path,
        id,
        &Credential::Passphrase(&pass(PASS)),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

fn job(dir: &std::path::Path, path: &str, bytes: &[u8]) -> PutJob {
    let file = dir.join(format!("src-{}", path.replace('/', "_")));
    fs::write(&file, bytes).expect("source");
    PutJob {
        path: IndexPath::try_new(path.as_bytes()).expect("path"),
        class: ObjectClass::Ordinary,
        source: File::open(&file).expect("open"),
    }
}

#[test]
fn a_held_vault_commits_reads_back_and_builds_on_its_own_commit() {
    let (path, id) = make("commit");
    let mut vault = open(&path, &id);
    assert_eq!(vault.summary().root_seq, 1);
    let seq = vault
        .commit_group(
            vec![
                job(&path, "a.txt", b"alpha"),
                job(&path, "b/c.txt", &[7; 5000]),
            ],
            NOW,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(seq, 2);
    assert_eq!(vault.summary().root_seq, 2);
    // A second commit builds on the first without a reopen.
    assert_eq!(
        vault
            .commit_group(vec![job(&path, "d.txt", b"delta")], NOW + 1)
            .expect("second"),
        3
    );
    let out = path.join("out");
    for (name, want) in [
        ("a.txt", b"alpha".to_vec()),
        ("b/c.txt", vec![7; 5000]),
        ("d.txt", b"delta".to_vec()),
    ] {
        let mut sink = File::create(&out).expect("sink");
        let n = vault
            .get_into(name, &mut sink)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(usize::try_from(n).expect("len"), want.len());
        assert_eq!(fs::read(&out).expect("read"), want, "{name}");
    }
    assert!(
        vault
            .get_into("missing", &mut File::create(&out).expect("sink"))
            .is_err()
    );
    assert!(
        vault
            .verify()
            .expect("verifies")
            .starts_with("verified root 3")
    );
}

#[test]
fn a_second_holder_of_the_same_vault_is_refused_while_the_first_lives() {
    let (path, id) = make("lock");
    let first = open(&path, &id);
    let second = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass(PASS)),
        Duration::from_millis(50),
    );
    assert!(second.is_err(), "two writers of one vault");
    drop(first);
    let _ = open(&path, &id);
}

#[test]
fn a_wrong_passphrase_opens_nothing_and_leaves_no_lock() {
    let (path, id) = make("wrong");
    let refused = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass("a different passphrase entirely")),
        Duration::from_secs(1),
    );
    assert!(refused.is_err());
    let _ = open(&path, &id);
}

#[test]
fn a_rotation_moves_the_epoch_and_the_next_commit_and_reopen_work() {
    let (path, id) = make("rotate");
    let mut vault = open(&path, &id);
    vault
        .commit_group(vec![job(&path, "a.txt", b"alpha")], NOW)
        .expect("commit");
    let rotated = vault.rotate(NOW + 10).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((rotated.epoch, rotated.root_seq), (2, 3));
    assert_eq!(vault.summary().epoch, 2);
    vault
        .commit_group(vec![job(&path, "b.txt", b"beta")], NOW + 20)
        .expect("commit after rotate");
    let out = path.join("out");
    let mut sink = File::create(&out).expect("sink");
    vault.get_into("a.txt", &mut sink).expect("old file reads");
    assert_eq!(fs::read(&out).expect("read"), b"alpha");
    assert!(vault.verify().is_ok());
    drop(vault);
    let again = open(&path, &id);
    assert_eq!(again.summary().root_seq, 4);
    assert_eq!(again.summary().epoch, 2);
    let _ = LocalBackend::new(RealFs::new(path.clone()));
}

#[test]
fn a_failing_commit_changes_nothing_that_this_holds() {
    let (path, id) = make("fail");
    let mut vault = open(&path, &id);
    // Two puts of one path in one commit: the second is refused (FS-96) and nothing lands.
    let result = vault.commit_group(
        vec![job(&path, "x.txt", b"one"), job(&path, "x.txt", b"two")],
        NOW,
    );
    assert!(result.is_err());
    assert_eq!(vault.summary().root_seq, 1);
    assert_eq!(
        vault
            .commit_group(vec![job(&path, "x.txt", b"one")], NOW)
            .expect("then fine"),
        2
    );
}

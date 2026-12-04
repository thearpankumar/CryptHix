//! The handlers over a real held vault: what a program does through the mount lands in the
//! vault, whole, one root for each change, and reads back through the engine's checks.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::assert_is_empty,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    reason = "tests"
)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{OWNER, ROOT, Steered, owner};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_fs::attr::SetAttr;
use crypthix_fs::handlers::{FsConfig, FsCore, OpenFlags};
use crypthix_fs::vault_backend::VaultBackend;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, RealFs};
use crypthix_types::id::VaultId;
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn make(name: &str) -> (PathBuf, VaultId) {
    use std::os::unix::fs::DirBuilderExt;
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fsvb-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("folder");
    let staging = root.join("staging");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = crypthix_store::VaultDir::create(&staging).unwrap_or_else(|e| panic!("{e:?}"));
    let backend: LocalBackend<RealFs> = dir.backend();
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
    let id = root.join(crypthix_vault::session::hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &id).expect("renames");
    (id, made.vault_id)
}

fn clock() -> u64 {
    NOW + 5
}

fn ns() -> u64 {
    1_800_000_000_000_000_000
}

#[test]
fn what_a_program_does_through_the_handlers_lands_in_the_vault() {
    let (path, id) = make("handlers");
    let vault = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let vault = Arc::new(Mutex::new(vault));
    let policy = common::Policy::new();
    let core = FsCore::new(
        VaultBackend::new(vault.clone(), clock),
        Steered(policy),
        FsConfig {
            owner_uid: OWNER,
            owner_gid: OWNER,
            block: 1 << 20,
            staging_bytes: 64 << 20,
            max_file: 1 << 30,
            clock: ns,
        },
    );
    let who = owner();
    let root_seq = || vault.lock().unwrap().summary().root_seq;
    assert_eq!(root_seq(), 1);
    // A folder, a file written in two pieces across a chunk edge, and a secret file.
    let docs = core.mkdir(&who, ROOT, b"docs").unwrap().ino;
    assert_eq!(root_seq(), 2);
    let (entry, opened) = core.create(&who, docs, b"big.bin", 0o640, true).unwrap();
    let first: Vec<u8> = (0..1_300_000u32).map(|i| (i % 253) as u8).collect();
    let second: Vec<u8> = (0..900_000u32).map(|i| (i % 241) as u8).collect();
    core.write(&who, opened.fh, 0, &first[..1 << 20]).unwrap();
    core.write(&who, opened.fh, 1 << 20, &first[1 << 20..])
        .unwrap();
    core.write(&who, opened.fh, first.len() as u64, &second)
        .unwrap();
    assert_eq!(root_seq(), 2, "nothing is committed before the flush");
    core.flush(&who, opened.fh).unwrap();
    core.release(opened.fh).unwrap();
    assert_eq!(root_seq(), 3, "one root for the file");
    let (_, env) = core.create(&who, ROOT, b".env", 0o600, true).unwrap();
    assert!(env.direct_io);
    core.write(&who, env.fh, 0, b"TOKEN=abc").unwrap();
    core.release(env.fh).unwrap();
    assert_eq!(root_seq(), 4);
    // Reads come back through the engine, across the chunk edge.
    let fh = core.open(&who, entry.ino, OpenFlags::default()).unwrap().fh;
    let mut whole = first.clone();
    whole.extend_from_slice(&second);
    let got = core.read(&who, fh, 1_048_000, 5_000).unwrap();
    assert_eq!(got.as_slice(), &whole[1_048_000..1_053_000]);
    let got = core.read(&who, fh, 0, 1 << 20).unwrap();
    assert_eq!(got.as_slice(), &whole[..1 << 20]);
    core.release(fh).unwrap();
    let attr = core.getattr(&who, entry.ino).unwrap();
    assert_eq!(
        (attr.size, attr.mode, attr.mtime_ns),
        (whole.len() as u64, 0o640, ns())
    );
    // A change of mode only retags: no data moves, the file reads as before.
    core.setattr(
        &who,
        entry.ino,
        &SetAttr {
            mode: Some(0o600),
            ..SetAttr::default()
        },
    )
    .unwrap();
    assert_eq!(root_seq(), 5);
    assert_eq!(core.getattr(&who, entry.ino).unwrap().mode, 0o600);
    // Rename a folder with its file, then remove the file.
    core.rename(&who, ROOT, b"docs", ROOT, b"papers", 0)
        .unwrap();
    assert_eq!(root_seq(), 6);
    let papers = core.lookup(&who, ROOT, b"papers").unwrap().ino;
    let big = core.lookup(&who, papers, b"big.bin").unwrap();
    assert_eq!(big.attr.size, whole.len() as u64);
    core.unlink(&who, papers, b"big.bin").unwrap();
    assert_eq!(root_seq(), 7);
    assert!(core.lookup(&who, papers, b"big.bin").is_err());
    // Everything verifies from the store.
    vault
        .lock()
        .unwrap()
        .verify()
        .unwrap_or_else(|e| panic!("{e}"));
}

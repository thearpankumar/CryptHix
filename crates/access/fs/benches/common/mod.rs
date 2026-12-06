//! What the benchmarks share: a vault on disk built straight through the engine in a few large
//! commits (never one request at a time), and the measurements.
#![allow(dead_code, reason = "each benchmark uses some of it")]

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_fs::decision::{Caller, Decision, Operation, PathClass, Verdict};
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, RealFs};
use crypthix_types::id::VaultId;
use crypthix_vault::fs::FsChange;
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};

pub(crate) const PASS: &str = "violet kettle sparrow mosaic lantern";
pub(crate) const NOW: u64 = 1_700_000_000;

pub(crate) fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

/// A new vault in a folder under the target directory (never `/tmp`, which is in memory).
pub(crate) fn make(name: &str) -> (PathBuf, VaultId) {
    use std::os::unix::fs::DirBuilderExt;
    // `CRYPTHIX_BENCH_TMP` moves the 1 GiB vaults of a run to a disk with room (the guest's).
    let base = std::env::var_os("CRYPTHIX_BENCH_TMP").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../target/bench-tmp"),
        PathBuf::from,
    );
    let root = base.join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("folder");
    let staging = root.join("staging");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = crypthix_store::VaultDir::create(&staging).expect("dir");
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
    .expect("init");
    drop((dir, backend));
    let id = root.join(crypthix_vault::session::hex(made.vault_id.as_bytes()));
    std::fs::rename(&staging, &id).expect("renames");
    (id, made.vault_id)
}

pub(crate) fn open(path: &Path, id: &VaultId) -> HeldVault {
    HeldVault::open(
        path,
        id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(5),
    )
    .expect("opens")
}

/// `count` one-byte files in `dir`, in commits of at most 5,000.
pub(crate) fn fill(vault: &mut HeldVault, dir: &str, count: usize) {
    let mut at = 0;
    while at < count {
        let end = (at + 5_000).min(count);
        let changes = (at..end)
            .map(|n| FsChange::Put {
                path: format!("{dir}/f{n:06}").into_bytes(),
                secret: false,
                mode: 0o644,
                mtime_ns: 1,
                source: Box::new(Cursor::new(vec![b'x'])),
            })
            .collect();
        vault
            .fs_commit(changes, NOW + 1 + at as u64)
            .expect("commit");
        at = end;
    }
}

pub(crate) fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .expect("status")
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .expect("VmRSS")
}

/// A policy for measuring only: it says yes to everything. Not for any other use.
pub(crate) struct Everything;

impl Decision for Everything {
    fn decide(&self, _: &Caller, _: &[u8], _: Operation) -> Verdict {
        Verdict::Allow
    }

    fn class_of(&self, _: &[u8]) -> PathClass {
        PathClass::Ordinary
    }
}

pub(crate) fn owner() -> Caller {
    Caller {
        pid: 1,
        uid: 1000,
        gid: 1000,
    }
}

pub(crate) fn clock() -> u64 {
    1_800_000_000_000_000_000
}

pub(crate) fn config() -> crypthix_fs::handlers::FsConfig {
    crypthix_fs::handlers::FsConfig {
        owner_uid: 1000,
        owner_gid: 1000,
        block: crypthix_fs::staging::BLOCK,
        staging_bytes: 2 << 30,
        max_file: 2 << 30,
        clock,
        group: crypthix_fs::handlers::GroupCommit::OFF,
    }
}

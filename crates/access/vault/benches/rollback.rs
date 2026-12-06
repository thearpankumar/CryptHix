//! Measurement (U3 target): a dry-run rollback of a vault of 10,000 files, 500 of them changed by
//! the offender, takes at most 2 seconds. Run with `cargo bench -p crypthix-vault --bench
//! rollback` (release build); prints the measurement and exits non-zero when it is missed or
//! when the plan is not the one the setup makes (500 files put back, nothing else).
//!
//! A dry run reads the log for the first anomaly, opens the clean snapshot, compares the two
//! trees and decides each path that differs, so the work is a walk of both indexes plus a
//! comparison of each changed file with its snapshot. The setup is the real write path: 10,000
//! files in ten commits, a snapshot, 500 files rewritten and the guard's alert logged.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_guard::path_hash;
use crypthix_keys::Credential;
use crypthix_log::Presence;
use crypthix_store::{RealFs, VaultDir};
use crypthix_types::id::VaultId;
use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::fs::FsChange;
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::rollback::{Attribution, RollbackRequest, Scope};
use crypthix_vault::session::hex;
use crypthix_vault::snapshot::Response;

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";
const FILES: usize = 10_000;
const AFFECTED: usize = 500;
const PER_COMMIT: usize = 1_000;
/// The most a dry run may take.
const LIMIT: Duration = Duration::from_secs(2);
const OFFENDER: [u8; 32] = [0xee; 32];

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn make(root: &Path) -> (PathBuf, VaultId) {
    let staging = root.join("staging");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = VaultDir::create(&staging).expect("dir");
    let made = init_into(
        &dir.backend(),
        &RealFs::new(staging.clone()),
        &InitParams {
            passphrase: &pass(),
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: NOW,
        },
    )
    .expect("init");
    drop(dir);
    let path = root.join(hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &path).expect("renames");
    (path, made.vault_id)
}

fn name(n: usize) -> String {
    format!("project/dir{:02}/file-{n:05}.txt", n % 50)
}

fn put(n: usize, text: &str) -> FsChange<'static> {
    FsChange::Put {
        path: name(n).into_bytes(),
        secret: false,
        mode: 0o644,
        mtime_ns: 5,
        source: Box::new(Cursor::new(format!("{text} {n}").into_bytes())),
    }
}

fn main() -> ExitCode {
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rollback-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("root");
    let (path, id) = make(&root);
    let mut vault = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .expect("opens");
    let built = Instant::now();
    for start in (0..FILES).step_by(PER_COMMIT) {
        let changes = (start..start + PER_COMMIT)
            .map(|n| put(n, "clean"))
            .collect();
        vault.fs_commit(changes, NOW + 10).expect("commit");
    }
    vault
        .snapshot_create(NOW + 1_000, SnapshotOrigin::Timer)
        .expect("snapshot");
    let changes = (0..AFFECTED).map(|n| put(n * 20, "encrypted")).collect();
    vault.fs_commit(changes, NOW + 3_000).expect("attack");
    vault
        .apply_responses(
            NOW + 3_100,
            &[Response {
                operation: crypthix_log::OP_RESPONSE_FREEZE_TREE,
                program: OFFENDER,
                path: [1; 32],
                tree: Vec::new(),
            }],
        )
        .expect("alert");
    println!(
        "setup {FILES} files, {AFFECTED} changed, took {:?}",
        built.elapsed()
    );
    let offender: BTreeSet<[u8; 32]> = (0..AFFECTED)
        .map(|n| path_hash(name(n * 20).as_bytes()))
        .collect();
    let request = RollbackRequest {
        offender: OFFENDER,
        scope: Scope::Affected,
        attribution: Attribution {
            offender,
            others: BTreeSet::new(),
        },
        presence: Presence::None,
    };
    let start = Instant::now();
    let plan = vault.rollback_plan(&request).expect("plans");
    let took = start.elapsed();
    println!(
        "dry-run rollback of {FILES} files, {AFFECTED} affected: {:?} (limit {LIMIT:?}); {} paths listed, {} collisions",
        took,
        plan.paths.len(),
        plan.collisions.len()
    );
    drop(vault);
    let _ = fs::remove_dir_all(&root);
    if plan.paths.len() != AFFECTED || !plan.collisions.is_empty() {
        println!("MISS: the plan is not the 500 files put back");
        return ExitCode::FAILURE;
    }
    if took > LIMIT {
        println!("MISS: the dry run took longer than {LIMIT:?}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

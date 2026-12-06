//! Measurement (A15, M-49, R-43): the incident list is answered from the key holder's index, so
//! a poll that finds no new entry reads none and one that finds a few reads only those. Run with
//! `cargo bench -p crypthix-vault --bench incident_list` (release build); prints the table and
//! exits non-zero when a bound is missed. Slow: run at the end of the phase, not in the fast
//! suite.
//!
//! The vault's log holds 100,000 guard summaries of many programs (none reaches the threshold of
//! an incident) and one freeze that opened an incident. The first list reads the whole log, as a
//! key holder does after a restart; later ones start from the index.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_log::{DenySummary, Draft, KIND_GUARD_ALERT};
use crypthix_store::{RealFs, VaultDir};
use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::hex;
use crypthix_vault::snapshot::Response;

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";
const ENTRIES: usize = 100_000;
const PER_COMMIT: usize = 2_000;
/// The most a list may take when the index is current or a few entries behind. Measured at phase
/// end.
const LIMIT_WARM: Duration = Duration::from_millis(50);

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn summary(n: usize, at: u64) -> Draft {
    let mut program = [0_u8; 32];
    program[..8].copy_from_slice(&(n as u64).to_be_bytes());
    Draft {
        kind: KIND_GUARD_ALERT,
        details: DenySummary {
            program,
            path: [2; 32],
            operation: 14,
            count: 1,
            since: at,
            until: at,
            tree: Vec::new(),
        }
        .encode()
        .expect("encodes"),
    }
}

fn main() -> ExitCode {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("incident-list-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("root");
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
    let open = || {
        HeldVault::open(
            &path,
            &made.vault_id,
            &Credential::Passphrase(&pass()),
            Duration::from_secs(1),
        )
        .expect("opens")
    };
    let mut vault = open();
    vault
        .snapshot_create(NOW + 10, SnapshotOrigin::Timer)
        .expect("snapshot");
    for start in (0..ENTRIES).step_by(PER_COMMIT) {
        let drafts = (start..start + PER_COMMIT)
            .map(|n| summary(n, NOW + 100))
            .collect();
        vault.append_log(drafts, NOW + 100).expect("appends");
    }
    vault
        .apply_responses(
            NOW + 200,
            &[Response {
                operation: crypthix_log::OP_RESPONSE_FREEZE_TREE,
                program: [0xee; 32],
                path: [1; 32],
                tree: Vec::new(),
            }],
        )
        .expect("freeze");
    assert_eq!(vault.incident_open_due(NOW + 300).expect("opens").len(), 1);
    drop(vault);
    // A restart: no index. The first list reads the whole log.
    let mut vault = open();
    let time = |vault: &mut HeldVault, at: u64| {
        let start = Instant::now();
        let list = vault.incidents(at).expect("lists");
        (start.elapsed(), list.len())
    };
    let (cold, found) = time(&mut vault, NOW + 400);
    let (warm, _) = time(&mut vault, NOW + 410);
    vault
        .append_log(vec![summary(ENTRIES + 1, NOW + 420)], NOW + 420)
        .expect("appends");
    let (one, _) = time(&mut vault, NOW + 430);
    println!("incident list over {ENTRIES} log entries ({found} incident):");
    println!("  first, after a restart: {cold:?}");
    println!("  index current:          {warm:?} (limit {LIMIT_WARM:?})");
    println!("  one new entry:          {one:?} (limit {LIMIT_WARM:?})");
    if found == 1 && warm <= LIMIT_WARM && one <= LIMIT_WARM {
        ExitCode::SUCCESS
    } else {
        println!("a bound is missed");
        ExitCode::FAILURE
    }
}

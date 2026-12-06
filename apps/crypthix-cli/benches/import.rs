//! Target (U2): `secrets import` of 1,000 small secret files takes at most 30 s, with the
//! Argon2id derivation left out (the vault is opened before the clock starts).
//!
//! Each file is a few hundred bytes. The time covers reading, the commits, the read-back of
//! every object, the overwrite with a sync and the removal. Run it with `cargo bench -p
//! crypthix-cli --bench import`; it exits non-zero when the target is missed.

#![allow(clippy::print_stderr, reason = "the measurement is the output")]
#![allow(
    clippy::unwrap_used,
    reason = "a benchmark that cannot start has nothing to report"
)]
#![cfg(target_os = "linux")]

use std::process::ExitCode;
use std::time::{Duration, Instant};

use crypthix_cli::init::{InitParams, init_into};
use crypthix_cli::secrets_import::{Target, import};
use crypthix_cli::session::{Trust, open_vault};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{RealFs, VaultDir};

const FILES: usize = 1_000;
const LIMIT: Duration = Duration::from_secs(30);

fn main() -> ExitCode {
    let base = std::env::var_os("CRYPTHIX_PERF_DIR")
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from)
        .join(format!("import-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let vault_dir = base.join("vault");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let dir = VaultDir::create(&vault_dir).unwrap();
    let backend = dir.backend();
    let secret =
        Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned()).unwrap();
    let made = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &secret,
            kdf: KdfParams::new(KdfParams::MIN_M_COST, KdfParams::MIN_T_COST, 1).unwrap(),
            now: 1_700_000_000,
        },
    )
    .unwrap();
    let lock = dir.lock_writer().unwrap();
    let fs = RealFs::new(vault_dir);
    let mut opened = open_vault(
        &backend,
        &fs,
        &made.vault_id,
        &Credential::Passphrase(&secret),
        &Trust::Strict,
    )
    .unwrap();
    let files: Vec<_> = (0..FILES)
        .map(|n| {
            let path = home.join(format!("secret-{n}.env"));
            std::fs::write(&path, format!("TOKEN_{n}={}\n", "x".repeat(200))).unwrap();
            path
        })
        .collect();
    let mut target = Target {
        backend: &backend,
        fs: &fs,
        opened: &mut opened,
        lock: &lock,
    };
    let start = Instant::now();
    let outcome = import(
        &mut target,
        &home,
        &files,
        1_700_000_001,
        &mut |_| Ok(()),
        &mut std::io::sink(),
        &mut std::io::sink(),
    )
    .unwrap();
    let took = start.elapsed();
    let _ = std::fs::remove_dir_all(&base);
    eprintln!(
        "import of {FILES} files: {took:?} (limit {LIMIT:?}), imported {}",
        outcome.imported
    );
    if outcome.imported == FILES && took <= LIMIT {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

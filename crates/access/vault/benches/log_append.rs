//! Measurement (E12 target 1): signing and writing one genome log entry adds at most 5 % to a
//! commit of one 4 KiB file. Run with `cargo bench -p crypthix-vault --bench log_append` (release
//! build); prints the measurement and exits non-zero when the target is missed. Measured
//! 2026-12-06: 11.97 % in a quiet run (11.8 to 12.7 % over runs), MISSED: the segment's check,
//! its two syncs and its read-back (FS-87, FS-88) are what the entry costs, and none is dropped.
//!
//! The entry's append is timed alone, on the real local backend with its syncs, as the same
//! `Log::append` the commit calls (the orphan segments it leaves are harmless, FS-87), and the
//! commit is timed whole, the append included, so the added share is `append / (commit - append)`.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

use std::fs::{self, File};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_log::{EntrySigner, Log, LogKeys, Stamp, put_details};
use crypthix_store::{LocalBackend, RealFs, VaultDir};
use crypthix_types::id::{ObjectId, RootSeq, VaultId};
use crypthix_vault::held::{HeldVault, PutJob};
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::log::CertLookup;
use crypthix_vault::session::{Trust, hex, open_vault};

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";
const ROUNDS: usize = 15;
/// The target: at most this many percent added.
const LIMIT_PERCENT: f64 = 5.0;

fn median(mut sample: Vec<Duration>) -> Duration {
    sample.sort();
    sample[sample.len() / 2]
}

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

fn main() {
    let root =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("logb-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("folder");
    let (path, vault_id) = make(&root);
    // The append alone.
    let appends = {
        let dir = VaultDir::open(&path).expect("dir");
        let backend: LocalBackend<RealFs> = dir.backend();
        let opened = open_vault(
            &backend,
            &RealFs::new(path.clone()),
            &vault_id,
            &Credential::Passphrase(&pass()),
            &Trust::Strict,
        )
        .expect("open");
        let lookup = CertLookup::of(&opened.ctx);
        let key = opened.ctx.unlocked.log_key.as_ref().expect("a log key");
        let log = Log::new(
            &backend,
            LogKeys {
                vault_id: opened.ctx.vault_id,
                key,
            },
            &lookup,
        );
        let signer = EntrySigner {
            key: &opened.ctx.signer,
            device_id: opened.ctx.device_id,
        };
        let object = ObjectId::try_from_bytes([7; 16]).expect("id");
        let drafts = [crypthix_log::Draft {
            kind: crypthix_log::KIND_PUT,
            details: put_details(&object, 1).expect("details"),
        }];
        let mut tail = opened.log_tail.expect("a tail");
        let mut appends = Vec::new();
        for round in 0..ROUNDS {
            let stamp = Stamp {
                time: NOW + 1 + round as u64,
                root_seq: RootSeq::try_new(2).expect("seq"),
            };
            let start = Instant::now();
            let done = log.append(&signer, &tail, stamp, &drafts).expect("append");
            appends.push(start.elapsed());
            tail = done.tail;
        }
        appends
    };

    // The commit of one 4 KiB file, the append included.
    let mut vault = HeldVault::open(
        &path,
        &vault_id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .expect("held");
    let mut commits = Vec::new();
    for round in 0..ROUNDS {
        let file = Path::new(&root).join(format!("src-{round}"));
        let bytes: Vec<u8> = (0..4096_usize)
            .map(|i| u8::try_from((i * (round + 3)) % 251).expect("byte"))
            .collect();
        fs::write(&file, bytes).expect("source");
        let job = PutJob {
            path: IndexPath::try_new(format!("f/{round}").as_bytes()).expect("path"),
            class: ObjectClass::Ordinary,
            source: File::open(&file).expect("open"),
        };
        let start = Instant::now();
        vault
            .commit_group(vec![job], NOW + 100 + round as u64)
            .expect("commit");
        commits.push(start.elapsed());
    }
    drop(vault);
    let append = median(appends);
    let commit = median(commits);
    let without = commit.saturating_sub(append);
    let added = 100.0 * append.as_secs_f64() / without.as_secs_f64();
    println!("one signed entry appended: {append:?} (median of {ROUNDS})");
    println!("commit of one 4 KiB file with its entry: {commit:?} (median of {ROUNDS})");
    println!("added by the entry: {added:.2} % (target at most {LIMIT_PERCENT} %)");
    let _ = fs::remove_dir_all(&root);
    if added > LIMIT_PERCENT {
        println!("target 1 MISSED");
        std::process::exit(1);
    }
    println!("target 1 met");
}

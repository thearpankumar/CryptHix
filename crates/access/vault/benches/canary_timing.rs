//! Measurement (A6 target, M-23, T-23): a canary answers `getattr` and `read` as fast as a real
//! file of the same size and place, and the guard's work on a touch of a canary adds only
//! microseconds. Run with `cargo bench -p crypthix-vault --bench canary_timing` (release build);
//! prints the measurement and exits non-zero when a bound is missed.
//!
//! A canary is a real file of the vault, so the vault answers for it with the same code as for
//! any file. The bench puts a real twin (same size, same folder) beside each canary and times the
//! two in turn; the twin is made with the canary's own bytes, mode and time, so this part checks
//! that the vault's code does not treat a canary differently (a lookup, which the mount answers
//! with `fs_stat` as it does a `getattr`, is the same call), not that a canary's attributes
//! look like a real file's: the planner's tests do that. The second part times the guard alone,
//! not the daemon's decider, which a benchmark of this crate cannot reach: the hash every touch
//! costs, the suppressed path of a touch that a cool-down holds back, and the admitted path of a
//! first alert (a new program each time, so the score, the limiter's bucket and the alert are
//! made) against a read of another path through the same steps.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

use std::fs::{self, File};
use std::io::Cursor;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_guard::{CanaryRegistry, Guard, Subject, Touch};
use crypthix_keys::Credential;
use crypthix_store::{RealFs, VaultDir};
use crypthix_types::id::VaultId;
use crypthix_vault::fs::{FsChange, FsKind};
use crypthix_vault::held::{HeldVault, PutJob};
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::hex;

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";
const ROUNDS: usize = 400;
const TOUCHES: u32 = 200_000;
/// The most a canary's median `getattr` or `read` may differ from its twin's, in percent.
const LIMIT_PERCENT: f64 = 25.0;
/// The most the guard adds to a touch of a canary over a touch of another path, in nanoseconds.
const LIMIT_GUARD_NS: f64 = 5_000.0;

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

fn time<T>(mut f: impl FnMut() -> T) -> Duration {
    let start = Instant::now();
    std::hint::black_box(f());
    start.elapsed()
}

/// The percent by which `a` differs from `b`.
fn percent(a: Duration, b: Duration) -> f64 {
    (a.as_secs_f64() - b.as_secs_f64()).abs() / b.as_secs_f64().max(1e-9) * 100.0
}

fn subject() -> Subject {
    Subject {
        program: [3; 32],
        device: 1,
        inode: 2,
        start_ticks: 3,
        tree: None,
    }
}

/// Nanoseconds for a new guard's first touch by a new program of `hash`: for a canary this is
/// the admitted path (score, bucket, alert), for another path it is the lookup alone.
fn first_touch(canary: &[u8; 32], hash: &[u8; 32]) -> f64 {
    const GUARDS: u32 = 20_000;
    let runs: Vec<Duration> = (0..9_u32)
        .map(|_| {
            time(|| {
                for n in 0..GUARDS {
                    let mut guard = Guard::new();
                    guard.set_canaries(&[*canary]);
                    let mut who = subject();
                    who.inode = u64::from(n);
                    std::hint::black_box(guard.touch(who, hash, Touch::Read, NOW));
                }
            })
        })
        .collect();
    median(runs).as_secs_f64() * 1e9 / f64::from(GUARDS)
}

/// Nanoseconds per call of `touch` on `hash`, as the median of several runs. One program makes
/// every touch, so after the first the limiter's cool-down holds the alert back.
fn per_touch(hash: &[u8; 32], touch: Touch, guard: &mut Guard) -> f64 {
    let runs: Vec<Duration> = (0..9_u32)
        .map(|run| {
            time(|| {
                for n in 0..TOUCHES {
                    let at = NOW + u64::from(run) * 1000 + u64::from(n / 1000);
                    std::hint::black_box(guard.touch(subject(), hash, touch, at));
                }
            })
        })
        .collect();
    median(runs).as_secs_f64() * 1e9 / f64::from(TOUCHES)
}

/// The medians of `getattr` and `read` of the canaries and of their twins, how many canaries
/// there are, and the folder the vault was made in.
fn vault_part() -> ([Duration; 4], usize, PathBuf) {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("canary-timing-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("folder");
    let (path, vault_id) = make(&root);
    let mut vault = HeldVault::open(
        &path,
        &vault_id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .expect("open");
    let jobs = (0..80)
        .map(|i| {
            let file = root.join(format!("src{i}"));
            fs::write(&file, vec![b'x'; 300 + i * 53]).expect("source");
            PutJob {
                path: IndexPath::try_new(format!("proj{}/src/f{i}.rs", i % 4).as_bytes())
                    .expect("path"),
                class: ObjectClass::Ordinary,
                source: File::open(&file).expect("open"),
            }
        })
        .collect();
    vault.commit_group(jobs, NOW).expect("puts");
    vault.place_canaries(NOW + 1).expect("places");
    let set = vault.latest_canaries().expect("reads").expect("a set");
    let mut registry = CanaryRegistry::new();
    for hash in &set.hashes {
        registry.insert_hash(*hash, crypthix_guard::canary::CanaryKind::Document);
    }
    let mut all = Vec::new();
    walk(&vault, b"", &mut all);
    let canaries: Vec<Vec<u8>> = all
        .iter()
        .filter(|p| registry.kind_of(p).is_some())
        .cloned()
        .collect();
    // A real twin for each canary: the same size, in the same folder.
    let mut pairs = Vec::new();
    let mut changes = Vec::new();
    for (n, canary) in canaries.iter().enumerate() {
        let stat = vault.fs_stat(canary).expect("stat").expect("exists");
        let twin = [canary.as_slice(), format!(".twin{n}").as_bytes()].concat();
        let bytes = vault
            .fs_read(canary, 0, 1 << 20)
            .expect("reads")
            .as_slice()
            .to_vec();
        changes.push(FsChange::Put {
            path: twin.clone(),
            secret: stat.secret,
            mode: stat.mode.unwrap_or(0o644),
            mtime_ns: stat.mtime_ns.unwrap_or(0),
            source: Box::new(Cursor::new(bytes)),
        });
        pairs.push((canary.clone(), twin));
    }
    vault.fs_commit(changes, NOW + 2).expect("twins");
    let (mut stat_c, mut stat_t, mut read_c, mut read_t) = (vec![], vec![], vec![], vec![]);
    for round in 0..ROUNDS {
        let (canary, twin) = &pairs[round % pairs.len()];
        // Alternate which goes first so a warm cache favours neither.
        let order = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for which in order {
            let target = if which == 0 { canary } else { twin };
            let (s, r) = (
                time(|| vault.fs_stat(target)),
                time(|| vault.fs_read(target, 0, 1 << 20)),
            );
            if which == 0 {
                stat_c.push(s);
                read_c.push(r);
            } else {
                stat_t.push(s);
                read_t.push(r);
            }
        }
    }
    let medians = [
        median(stat_c),
        median(stat_t),
        median(read_c),
        median(read_t),
    ];
    (medians, pairs.len(), root)
}

/// Nanoseconds per touch: the hash every touch pays, a read of another path, a lookup of a canary,
/// a suppressed read of a canary, and the first alert of a canary against the same steps for
/// another path.
fn guard_part() -> [f64; 6] {
    let mut guard = Guard::new();
    let canary_hash = Guard::hash_of(b"proj0/.env");
    guard.set_canaries(&[canary_hash]);
    let other = Guard::hash_of(b"proj0/main.rs");
    let plain = per_touch(&other, Touch::Read, &mut guard);
    let looked = per_touch(&canary_hash, Touch::Look, &mut guard);
    let hit = per_touch(&canary_hash, Touch::Read, &mut guard);
    let hashing = {
        let runs: Vec<Duration> = (0..9)
            .map(|_| {
                time(|| {
                    for _ in 0..TOUCHES {
                        std::hint::black_box(Guard::hash_of(b"proj0/src/lib.rs"));
                    }
                })
            })
            .collect();
        median(runs).as_secs_f64() * 1e9 / f64::from(TOUCHES)
    };
    let first_other = first_touch(&canary_hash, &other);
    let first_canary = first_touch(&canary_hash, &canary_hash);
    [hashing, plain, looked, hit, first_other, first_canary]
}

fn main() -> ExitCode {
    let ([sc, st, rc, rt], canaries, root) = vault_part();
    println!("canaries {canaries} (each with a real twin of its size)");
    println!(
        "getattr  canary {sc:?}  twin {st:?}  differ {:.1} %",
        percent(sc, st)
    );
    println!(
        "read     canary {rc:?}  twin {rt:?}  differ {:.1} %",
        percent(rc, rt)
    );
    let [hashing, plain, looked, hit, first_other, first_canary] = guard_part();
    println!("guard    hash of a path {hashing:.0} ns (paid by every touch)");
    println!(
        "guard    read of another path {plain:.0} ns, lookup of a canary {looked:.0} ns, read of a canary {hit:.0} ns"
    );
    println!(
        "guard    a suppressed read of a canary adds {:.0} ns over another path",
        hit - plain
    );
    println!(
        "guard    the first alert of a canary {first_canary:.0} ns, a first read of another \
         path {first_other:.0} ns, adds {:.0} ns",
        first_canary - first_other
    );
    let _ = fs::remove_dir_all(&root);
    let missed = percent(sc, st) > LIMIT_PERCENT
        || percent(rc, rt) > LIMIT_PERCENT
        || hit - plain > LIMIT_GUARD_NS
        || first_canary - first_other > LIMIT_GUARD_NS
        || looked - plain > LIMIT_GUARD_NS;
    if missed {
        println!("target missed: limits are {LIMIT_PERCENT} % and {LIMIT_GUARD_NS} ns");
        return ExitCode::FAILURE;
    }
    println!("target met: within {LIMIT_PERCENT} % and {LIMIT_GUARD_NS} ns");
    ExitCode::SUCCESS
}

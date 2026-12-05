//! Measurement for OQ-15: what small commits store and cost under the pack size classes of
//! FS-59 (256 KiB to 16 MiB), and whether a packing window or a compaction threshold would help.
//! Run with `cargo bench -p crypthix-vault --bench small_commits` (release build); it prints its
//! tables and exits non-zero when a target is missed.
//!
//! Every commit is the production `HeldVault::commit_group` on the real local backend with its
//! syncs, read-back and final check. Bytes stored are the sizes of the shard files the commit
//! added. A window is simulated on a virtual clock (the waiting is added, not slept; the commits
//! are real and timed), so a run takes seconds.
#![cfg(target_os = "linux")]
#![expect(
    clippy::print_stdout,
    clippy::cast_precision_loss,
    reason = "a measurement prints its tables, and its sizes are far below 2^52"
)]

#[path = "small_commits/verdict.rs"]
mod verdict;

use std::fs::{self, File};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{RealFs, VaultDir};
use crypthix_vault::held::{HeldVault, PutJob};
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::hex;

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";
const KIB: u64 = 1024;

/// Target 1: a commit of 100 files of 1 to 64 KiB (about 3.2 MiB of data) stores at most this
/// many bytes: the FS-59 grouping puts the files of a commit in shared packs.
const TARGET_GROUP_100_BYTES: u64 = 8 * 1024 * KIB;
/// Target 2: the same commit takes at most this long (195 ms measured, 3 times that).
const TARGET_GROUP_100_TIME: Duration = Duration::from_millis(600);
/// Target 3: no put waits longer than this for its acknowledgement when files arrive 1 ms apart
/// and nothing is held back (the rule of FS-59: no timed window; 423 ms measured, 3.5 times
/// that).
const TARGET_MAX_ACK: Duration = Duration::from_millis(1500);

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn sizes(count: usize, seed: u64) -> Vec<u64> {
    let mut rng = Rng(seed);
    (0..count)
        .map(|_| KIB + rng.next() % (63 * KIB + 1))
        .collect()
}

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn shard_totals(store: &Path) -> (u64, usize) {
    let mut total = (0, 0);
    let Ok(dirs) = fs::read_dir(store.join("store/shards")) else {
        return total;
    };
    for dir in dirs.flatten() {
        for file in fs::read_dir(dir.path()).into_iter().flatten().flatten() {
            total.0 += file.metadata().map_or(0, |m| m.len());
            total.1 += 1;
        }
    }
    total
}

struct Rig {
    vault: HeldVault,
    path: PathBuf,
    scratch: PathBuf,
    clock: u64,
    counter: usize,
}

impl Rig {
    fn new(root: &Path) -> Self {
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
        let vault = HeldVault::open(
            &path,
            &made.vault_id,
            &Credential::Passphrase(&pass()),
            Duration::from_secs(1),
        )
        .expect("held");
        let scratch = root.join("src");
        fs::create_dir_all(&scratch).expect("scratch");
        Self {
            vault,
            path,
            scratch,
            clock: NOW + 10,
            counter: 0,
        }
    }

    /// One commit of files of `lengths` bytes; returns (bytes added, packs added, time).
    fn commit(&mut self, lengths: &[u64]) -> (u64, usize, Duration) {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ self.counter as u64);
        let mut jobs = Vec::new();
        for length in lengths {
            self.counter += 1;
            let file = self.scratch.join(format!("f{}", self.counter));
            let bytes: Vec<u8> = (0..*length)
                .map(|_| u8::try_from(rng.next() & 0xff).expect("byte"))
                .collect();
            fs::write(&file, bytes).expect("source");
            jobs.push(PutJob {
                path: IndexPath::try_new(format!("d/{}", self.counter).as_bytes()).expect("path"),
                class: ObjectClass::Ordinary,
                source: File::open(&file).expect("open"),
            });
        }
        let before = shard_totals(&self.path);
        self.clock += 1;
        let start = Instant::now();
        self.vault.commit_group(jobs, self.clock).expect("commit");
        let took = start.elapsed();
        let after = shard_totals(&self.path);
        (after.0 - before.0, after.1 - before.1, took)
    }
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

const HEADER: &str = "files     data MiB    packs stored MiB       time";

/// One commit of 1, 10 and 100 files; returns the bytes and the time of the 100-file commit.
fn group_section(rig: &mut Rig) -> (u64, Duration) {
    println!("== files of 1 to 64 KiB, one commit for all of them (the group commit) ==");
    println!("{HEADER}");
    let mut group_100 = (0, Duration::ZERO);
    for count in [1_usize, 10, 100] {
        let lengths = sizes(count, 7 + count as u64);
        let data: u64 = lengths.iter().sum();
        let (bytes, packs, took) = rig.commit(&lengths);
        println!(
            "{count:>5} {:>12.2} {packs:>8} {:>10.2} {took:>10.2?}",
            mib(data),
            mib(bytes)
        );
        if count == 100 {
            group_100 = (bytes, took);
        }
    }
    group_100
}

fn per_file_section(rig: &mut Rig) {
    println!("== the same files, one commit for each file (what the mount does per file) ==");
    println!("{HEADER}");
    for count in [1_usize, 10, 100] {
        let lengths = sizes(count, 100 + count as u64);
        let data: u64 = lengths.iter().sum();
        let (mut bytes, mut packs, mut took) = (0, 0, Duration::ZERO);
        for length in &lengths {
            let one = rig.commit(&[*length]);
            bytes += one.0;
            packs += one.1;
            took += one.2;
        }
        println!(
            "{count:>5} {:>12.2} {packs:>8} {:>10.2} {took:>10.2?}",
            mib(data),
            mib(bytes)
        );
    }
}

/// The windows; returns the longest wait with no window and files 1 ms apart.
fn window_section(rig: &mut Rig) -> Duration {
    println!(
        "== packing window: 100 files, one arriving every gap, a commit starts `window` after the first waiting file =="
    );
    println!(
        "{:>6} {:>8} {:>8} {:>10} {:>12} {:>12} {:>12}",
        "gap", "window", "commits", "stored MiB", "mean ack", "max ack", "total"
    );
    let lengths = sizes(100, 4242);
    let mut ack_at_zero = Duration::ZERO;
    for gap_ms in [1_u64, 10, 50] {
        for window_ms in [0_u64, 5, 20, 100, 500] {
            let outcome = windowed(rig, &lengths, gap_ms, window_ms);
            println!(
                "{:>4}ms {:>6}ms {:>8} {:>10.2} {:>12.2?} {:>12.2?} {:>12.2?}",
                gap_ms,
                window_ms,
                outcome.commits,
                mib(outcome.bytes),
                outcome.mean_ack,
                outcome.max_ack,
                outcome.total
            );
            if gap_ms == 1 && window_ms == 0 {
                ack_at_zero = outcome.max_ack;
            }
        }
    }
    ack_at_zero
}

fn fill_section(rig: &mut Rig) {
    println!("== how full a pack is when a commit is small (the compaction threshold) ==");
    println!(
        "a threshold T compacts a pack whose live share is below T; a pack below T when written is rewritten at the first sweep for nothing"
    );
    println!(
        "{:>6} {:>14} {:>14} {:>10} {:>10} {:>10}",
        "files", "data per pack", "share of pack", "T=25 %", "T=50 %", "T=75 %"
    );
    for count in [1_usize, 10, 100] {
        let lengths = sizes(count, 900 + count as u64);
        let data: u64 = lengths.iter().sum();
        let (bytes, packs, _) = rig.commit(&lengths);
        let per_pack = data / u64::try_from(packs.max(1)).expect("small");
        let share = 100.0 * data as f64 / bytes as f64;
        let verdict = |t: f64| if share < t { "rewritten" } else { "kept" };
        println!(
            "{count:>6} {:>11.1} KiB {share:>13.1} % {:>10} {:>10} {:>10}   ({packs} packs, {:.2} MiB stored)",
            per_pack as f64 / 1024.0,
            verdict(25.0),
            verdict(50.0),
            verdict(75.0),
            mib(bytes)
        );
    }
}

fn main() {
    let root =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("smallc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("folder");
    let mut rig = Rig::new(&root);
    let mut missed = Vec::new();
    let group_100 = group_section(&mut rig);
    per_file_section(&mut rig);
    let ack_at_zero = window_section(&mut rig);
    fill_section(&mut rig);

    println!(
        "target: 100 files in one commit store at most {:.0} MiB: {:.2} MiB",
        mib(TARGET_GROUP_100_BYTES),
        mib(group_100.0)
    );
    if group_100.0 > TARGET_GROUP_100_BYTES {
        missed.push("group commit bytes");
    }
    println!(
        "target: that commit takes at most {TARGET_GROUP_100_TIME:?}: {:?}",
        group_100.1
    );
    if group_100.1 > TARGET_GROUP_100_TIME {
        missed.push("group commit time");
    }
    println!(
        "target: the longest wait for an acknowledgement with no window and a 1 ms gap is at most {TARGET_MAX_ACK:?}: {ack_at_zero:?}"
    );
    if ack_at_zero > TARGET_MAX_ACK {
        missed.push("acknowledgement wait");
    }
    drop(rig);
    let _ = fs::remove_dir_all(&root);
    if missed.is_empty() {
        println!("targets met");
    } else {
        println!("targets MISSED: {}", missed.join(", "));
    }
    std::process::exit(verdict::exit_code(&missed));
}

struct Windowed {
    commits: usize,
    bytes: u64,
    mean_ack: Duration,
    max_ack: Duration,
    total: Duration,
}

/// Puts arrive `gap_ms` apart. A commit starts `window_ms` after the first put that waits (zero:
/// at once, and the puts that arrive while it runs share the next one, FS-59), takes every put
/// that has arrived by then and ends after its real time; each put is acknowledged when its
/// commit ends.
fn windowed(rig: &mut Rig, lengths: &[u64], gap_ms: u64, window_ms: u64) -> Windowed {
    let gap = Duration::from_millis(gap_ms);
    let window = Duration::from_millis(window_ms);
    let arrival = |n: usize| gap * u32::try_from(n).expect("small");
    let (mut next, mut clock) = (0_usize, Duration::ZERO);
    let (mut commits, mut bytes) = (0, 0);
    let (mut acks, mut worst) = (Duration::ZERO, Duration::ZERO);
    while next < lengths.len() {
        clock = clock.max(arrival(next));
        let start = clock + window;
        let mut end = next;
        while end < lengths.len() && arrival(end) <= start {
            end += 1;
        }
        let (added, _, took) = rig.commit(&lengths[next..end]);
        clock = start + took;
        for n in next..end {
            let wait = clock.saturating_sub(arrival(n));
            acks += wait;
            worst = worst.max(wait);
        }
        commits += 1;
        bytes += added;
        next = end;
    }
    Windowed {
        commits,
        bytes,
        mean_ack: acks / u32::try_from(lengths.len()).expect("small"),
        max_ack: worst,
        total: clock,
    }
}

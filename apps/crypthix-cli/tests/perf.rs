//! The measured targets of the item (release build, a real disk, nothing else running):
//! `cargo test --release -p crypthix-cli --test perf -- --ignored --nocapture --test-threads=1`
//! with `CRYPTHIX_PERF_DIR` naming the folder on the disk to measure. Argon2id is left out of
//! the times by unlocking with the recovery text, which runs no key derivation. Last measured
//! 2026-12-06 (quiet): init without Argon2id 90 ms against 1 s, met. The vault of 100,000 files
//! (about 40 minutes to build) was not built that day, so its `status` and `verify` targets were
//! not measured again; the Phase 1 values stand.
#![cfg(target_os = "linux")]
#![allow(clippy::print_stderr, reason = "a measurement prints its table")]

mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{BIN, target_dir, template, vault};
use crypthix_cli::flow;
use crypthix_cli::init::{InitParams, init_into};
use crypthix_cli::session::{Trust, open_vault};
use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::{Credential, measure_derivation};
use crypthix_store::VaultDir;

/// Runs the program and samples its peak resident memory (`VmHWM`) until it exits.
fn sampled(store: &Path, args: &[&str], stdin: &str) -> (i32, Duration, u64, String) {
    let started = Instant::now();
    let mut child = Command::new(BIN)
        .arg("--store")
        .arg(store)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starts");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes())
        .expect("writes");
    let pid = child.id();
    let mut peak = 0_u64;
    let status = loop {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let kib = text
            .lines()
            .find_map(|l| l.strip_prefix("VmHWM:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok());
        peak = peak.max(kib.unwrap_or(0));
        if let Some(status) = child.try_wait().expect("polls") {
            break status;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let elapsed = started.elapsed();
    let mut err = String::new();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut err)
        .expect("reads");
    (status.code().expect("code"), elapsed, peak, err)
}

fn write_noise(path: &Path, bytes: u64) {
    let mut file =
        std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(path).expect("creates"));
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut block = vec![0_u8; 1 << 20];
    let mut left = bytes;
    while left > 0 {
        for chunk in block.as_chunks_mut::<8>().0 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *chunk = state.to_le_bytes();
        }
        let n = usize::try_from(left.min(1 << 20)).expect("fits");
        file.write_all(&block[..n]).expect("writes");
        left -= n as u64;
    }
    file.into_inner().expect("flush").sync_all().expect("syncs");
}

fn mib(kib: u64) -> f64 {
    f64::from(u32::try_from(kib).unwrap_or(u32::MAX)) / 1024.0
}

#[test]
#[ignore = "slow: a real disk, 1 and 4 GiB files"]
fn put_and_get_of_large_files() {
    let store = vault("perf-big");
    // The recovery text unlocks with no key derivation, so the peak memory is the command's own.
    let sheet = format!("{}\n", template().1);
    let dir = target_dir("perf-files");
    let tiny = dir.join("tiny");
    std::fs::write(&tiny, b"tiny").expect("writes");
    let (code, _, base, err) = sampled(
        &store,
        &["--recovery", "put", tiny.to_str().expect("utf8"), "tiny"],
        &sheet,
    );
    assert_eq!(code, 0, "{err}");
    let one = dir.join("one.bin");
    write_noise(&one, 1 << 30);
    let (code, put1_time, put1, err) = sampled(
        &store,
        &["--recovery", "put", one.to_str().expect("utf8"), "one"],
        &sheet,
    );
    assert_eq!(code, 0, "{err}");
    let four = dir.join("four.bin");
    write_noise(&four, 4 << 30);
    let (code, put4_time, put4, err) = sampled(
        &store,
        &["--recovery", "put", four.to_str().expect("utf8"), "four"],
        &sheet,
    );
    assert_eq!(code, 0, "{err}");
    eprintln!(
        "target 2: baseline put {:.1} MiB peak; 1 GiB put {:.1} MiB peak (+{:.1}) in {:?}; 4 GiB put {:.1} MiB peak (+{:.1}) in {:?}",
        mib(base),
        mib(put1),
        mib(put1) - mib(base),
        put1_time,
        mib(put4),
        mib(put4) - mib(base),
        put4_time
    );
    // Target 2: a put of 1 GiB stays within 64 MiB above the process: met, and kept so.
    assert!(
        mib(put1) - mib(base) <= 64.0,
        "a 1 GiB put holds {:.1} MiB above the process",
        mib(put1) - mib(base)
    );
    // Target 2, "no growth from 1 to 4 GiB": NOT MET and cannot be in format 0. The signed
    // manifest holds the whole chunk list in one blob (FS-67), at least 79 bytes a chunk, so what
    // a put holds grows with the file (the caps of format spec 2.2); about 2.6 MiB a GiB is
    // measured, from the copies of that list in the chunk entries, the Merkle leaves, the
    // encoding and the sealed read-back. The bound below only stops it from growing further.
    let growth = mib(put4) - mib(put1);
    eprintln!("target 2: growth from 1 to 4 GiB {growth:.1} MiB (target 0: NOT MET, known)");
    assert!(growth <= 12.0, "growth from 1 to 4 GiB is {growth:.1} MiB");
    let out = dir.join("one.out");
    let (code, unlock_time, _, _) = sampled(&store, &["--recovery", "status"], &sheet);
    assert_eq!(code, 0);
    let copy_to = dir.join("one.copy");
    // Five of each, one after the other (a plain copy's time moves with the disk by tens of
    // percent), and the medians decide: one run of each is not a measurement.
    let mut ratios = Vec::new();
    let mut gets = Vec::new();
    let mut copies = Vec::new();
    for _ in 0..5 {
        let _ = std::fs::remove_file(&out);
        let (code, get_time, _, err) = sampled(
            &store,
            &["--recovery", "get", "one", out.to_str().expect("utf8")],
            &sheet,
        );
        assert_eq!(code, 0, "{err}");
        let _ = std::fs::remove_file(&copy_to);
        let started = Instant::now();
        // A plain read, write and fsync (`fs::copy` would clone the extents on this file system).
        let mut from = std::fs::File::open(&one).expect("opens");
        let mut to = std::fs::File::create(&copy_to).expect("creates");
        let mut block = vec![0_u8; 1 << 20];
        loop {
            let n = from.read(&mut block).expect("reads");
            if n == 0 {
                break;
            }
            to.write_all(&block[..n]).expect("writes");
        }
        to.sync_all().expect("syncs");
        let copy_time = started.elapsed();
        let get_net = get_time.saturating_sub(unlock_time);
        ratios.push(copy_time.as_secs_f64() / get_net.as_secs_f64());
        gets.push(get_net);
        copies.push(copy_time);
    }
    let mut sorted = ratios.clone();
    sorted.sort_by(f64::total_cmp);
    let ratio = sorted[2];
    eprintln!(
        "target 3: get of 1 GiB net of the unlock {gets:?}, plain copy with fsync {copies:?}, speed ratios {ratios:.2?}, median {ratio:.2} (target 0.5)"
    );
    // Chunks are fetched by some threads and opened by others, whichever pack they lie in
    // (`ObjectRead::read_ahead`).
    assert!(
        ratio >= 0.5,
        "get is at {ratio:.2} of a plain copy: {ratios:.2?}"
    );
    assert_eq!(std::fs::metadata(&out).expect("stats").len(), 1 << 30);
}

/// Builds the vault of 100,000 files: 25 commits of 4,000 files, each through the real flow.
fn fill(
    backend: &crypthix_store::LocalBackend<crypthix_store::RealFs>,
    fs: &crypthix_store::RealFs,
    vault_id: &crypthix_types::id::VaultId,
    sheet: &str,
    lock: &crypthix_store::WriterLock,
) {
    let batch = 4000_u32;
    let built = Instant::now();
    for round in 0..25_u32 {
        let opened = open_vault(
            backend,
            fs,
            vault_id,
            &Credential::Recovery(sheet),
            &Trust::Strict,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let changes: Vec<Change<'static>> = (0..batch)
            .map(|i| {
                let n = round * batch + i;
                Change::PutFile {
                    fs_attrs: None,
                    path: IndexPath::try_new(format!("d{:03}/f{n:06}", n % 500).as_bytes())
                        .expect("path"),
                    class: ObjectClass::Ordinary,
                    source: Box::new(std::io::Cursor::new(format!("file {n}").into_bytes())),
                }
            })
            .collect();
        flow::commit(
            &opened,
            lock,
            backend,
            fs,
            changes,
            1_700_000_000 + u64::from(round),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        eprintln!("round {round}: {:?}", built.elapsed());
    }
}

#[test]
#[ignore = "slow: builds a vault of 100,000 files"]
fn status_and_verify_in_a_vault_of_100000_files() {
    let store = target_dir("perf-100k");
    let folder = store.join("v");
    let dir = VaultDir::create(&folder).expect("creates");
    let backend = dir.backend();
    let secret =
        Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned()).expect("p");
    let started = Instant::now();
    let kdf = KdfParams::new(262_144, 3, 1).expect("floor");
    let made = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &secret,
            kdf,
            now: 1_700_000_000,
        },
    )
    .expect("init");
    let init_time = started.elapsed();
    let derive = measure_derivation(&kdf).expect("measures");
    eprintln!(
        "target 1: init_into with floor parameters {init_time:?}, one derivation {derive:?}, so without Argon2id about {:?}",
        init_time.saturating_sub(derive)
    );
    assert!(
        init_time.saturating_sub(derive) <= Duration::from_secs(1),
        "target 1: init without Argon2id takes {:?}",
        init_time.saturating_sub(derive)
    );
    let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).expect("words");
    let lock = dir.lock_writer().expect("locks");
    let vault_name = common::hex16(made.vault_id.as_bytes());
    std::fs::rename(&folder, store.join(&vault_name)).expect("renames");
    let real = VaultDir::open(&store.join(&vault_name)).expect("opens");
    drop(lock);
    let lock = real.lock_writer().expect("locks");
    let backend = real.backend();
    let fs = crypthix_store::RealFs::new(store.join(&vault_name));
    fill(&backend, &fs, &made.vault_id, &sheet, &lock);
    drop(lock);
    let recovery = format!("{sheet}\n");
    let (code, _, base, err) = sampled(
        &store,
        &["--recovery", "--vault", &vault_name, "status"],
        &recovery,
    );
    assert_eq!(code, 0, "{err}");
    let mut times = Vec::new();
    for _ in 0..5 {
        let (code, time, _, err) = sampled(
            &store,
            &["--recovery", "--vault", &vault_name, "status"],
            &recovery,
        );
        assert_eq!(code, 0, "{err}");
        times.push(time);
    }
    times.sort();
    eprintln!(
        "target 4: status on 100,000 files {times:?} (median {:?})",
        times[2]
    );
    assert!(
        times[2] <= Duration::from_millis(200),
        "target 4: status {:?}",
        times[2]
    );
    let (code, vtime, vpeak, err) = sampled(
        &store,
        &["--recovery", "--vault", &vault_name, "verify"],
        &recovery,
    );
    assert_eq!(code, 0, "{err}");
    eprintln!(
        "target 4: verify {vtime:?}, peak {:.1} MiB, status peak {:.1} MiB, above the process before it {:.1} MiB",
        mib(vpeak),
        mib(base),
        mib(vpeak) - mib(base)
    );
    assert!(
        mib(vpeak) <= 128.0,
        "target 4: verify peaks at {:.1} MiB",
        mib(vpeak)
    );
}

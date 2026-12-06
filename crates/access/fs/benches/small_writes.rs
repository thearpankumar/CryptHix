//! Measurement of what a write costs through the handlers, which commits a root for each close
//! (R-36 (6), OQ-15): creating small files one after another, and syncing a medium file again
//! and again. Targets, measured 2026-12-06 and met (create, write and close 1 KiB median 47 ms; fsync of 16 MiB after 1 byte median 166 ms): the median of creating,
//! writing and closing a 1 KiB file at most 250 ms, and the median of an `fsync` of a 16 MiB
//! file after a 1-byte change at most 2,000 ms. Run with `cargo bench -p crypthix-fs --bench
//! small_writes` (release build); prints the measurements and exits non-zero when a target is
//! missed. The setup is one commit through the engine.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use common::{Everything, config, make, open, owner};
use crypthix_fs::handlers::{Existing, FsCore, OpenFlags};
use crypthix_fs::vault_backend::VaultBackend;
use crypthix_vault::fs::FsChange;

const SMALL_TARGET_MILLIS: u128 = 250;
const SYNC_TARGET_MILLIS: u128 = 2_000;

fn median(mut times: Vec<u128>) -> u128 {
    times.sort_unstable();
    times[times.len() / 2]
}

fn main() {
    let (path, id) = make("small-writes");
    let mut vault = open(&path, &id);
    let medium: Vec<u8> = (0..16u32 << 20)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    vault
        .fs_commit(
            vec![FsChange::Put {
                path: b"medium".to_vec(),
                secret: false,
                mode: 0o644,
                mtime_ns: 1,
                source: Box::new(Cursor::new(medium)),
            }],
            common::NOW,
        )
        .expect("setup");
    let fs = FsCore::new(
        VaultBackend::new(Arc::new(Mutex::new(Some(vault))), || common::NOW),
        Everything,
        config(),
    );
    let who = owner();
    let mut small = Vec::new();
    for n in 0..20 {
        let started = Instant::now();
        let (_, opened) = fs
            .create(
                &who,
                1,
                format!("small{n}").as_bytes(),
                0o644,
                Existing::Refuse,
            )
            .expect("create");
        fs.write(&who, opened.fh, 0, &[b'x'; 1024]).expect("write");
        fs.release(opened.fh).expect("release");
        small.push(started.elapsed().as_millis());
    }
    let small = median(small);
    let entry = fs.lookup(&who, 1, b"medium").expect("lookup");
    let opened = fs
        .open(
            &who,
            entry.ino,
            OpenFlags {
                write: true,
                truncate: false,
            },
        )
        .expect("open");
    let mut synced = Vec::new();
    for n in 0..5u64 {
        fs.write(&who, opened.fh, n, b"y").expect("write");
        let started = Instant::now();
        fs.flush(&who, opened.fh).expect("fsync");
        synced.push(started.elapsed().as_millis());
    }
    fs.release(opened.fh).expect("release");
    let synced = median(synced);
    println!("create, write 1 KiB, close: median {small} ms of 20 (target {SMALL_TARGET_MILLIS})");
    println!(
        "fsync of a 16 MiB file after 1 byte: median {synced} ms of 5 (target {SYNC_TARGET_MILLIS})"
    );
    if small > SMALL_TARGET_MILLIS || synced > SYNC_TARGET_MILLIS {
        println!("MISSED");
        std::process::exit(1);
    }
}

//! Measurement: sequential write and read of a 1 GiB ordinary file through a mounted vault reach
//! at least half of the engine's own throughput, measured in the same run (A1 targets 1 and 2).
//! It needs a kernel mount, so it runs in the virtual machine (`tests/bench/run-vm.sh tests/bench/mount_io.py <binary>`; measured 2026-12-06: write 0.29 and read 0.14 of the engine's throughput, target 0.5, MISSED): mount a vault of the
//! current user at a directory, then
//! `CRYPTHIX_BENCH_MOUNT=<that directory> cargo bench -p crypthix-fs --bench mount_io`.
//! Prints the measurement and exits non-zero when a target is missed or no mount is given.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::io::{Cursor, Read, Write};
use std::path::PathBuf;
use std::time::Instant;

use common::{fill, make, open};
use crypthix_vault::fs::FsChange;

const GIB: usize = 1 << 30;
const STEP: usize = 1 << 20;

/// Bytes that do not compress, the same every run.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_be_bytes()[0]
        })
        .collect()
}

struct Stream {
    block: Vec<u8>,
    left: usize,
}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = out.len().min(self.left).min(self.block.len());
        out[..n].copy_from_slice(&self.block[..n]);
        self.left -= n;
        Ok(n)
    }
}

fn mib_per_second(bytes: usize, seconds: f64) -> f64 {
    f64::from(u32::try_from(bytes >> 20).unwrap_or(u32::MAX)) / seconds
}

fn main() {
    let Some(mount) = std::env::var_os("CRYPTHIX_BENCH_MOUNT").map(PathBuf::from) else {
        println!("no mount given: run this in the virtual machine with CRYPTHIX_BENCH_MOUNT set");
        std::process::exit(2);
    };
    let block = noise(STEP);
    // The engine's own throughput, on a vault of its own: one commit of one file.
    let (path, id) = make("mount-io");
    let mut vault = open(&path, &id);
    fill(&mut vault, "warm", 1);
    let started = Instant::now();
    vault
        .fs_commit(
            vec![FsChange::Put {
                path: b"big".to_vec(),
                secret: false,
                mode: 0o644,
                mtime_ns: 1,
                source: Box::new(Stream {
                    block: block.clone(),
                    left: GIB,
                }),
            }],
            common::NOW + 9,
        )
        .expect("commit");
    let engine_write = mib_per_second(GIB, started.elapsed().as_secs_f64());
    let started = Instant::now();
    let mut offset = 0u64;
    while offset < GIB as u64 {
        let got = vault.fs_read(b"big", offset, STEP).expect("read");
        offset += got.as_slice().len() as u64;
    }
    let engine_read = mib_per_second(GIB, started.elapsed().as_secs_f64());
    drop(vault);
    let _ = Cursor::new(Vec::<u8>::new());
    // The same through the mount.
    let target = mount.join("bench-big");
    let started = Instant::now();
    let mut file = std::fs::File::create(&target).expect("create");
    for _ in 0..GIB / STEP {
        file.write_all(&block).expect("write");
    }
    file.sync_all().expect("sync");
    drop(file);
    let mount_write = mib_per_second(GIB, started.elapsed().as_secs_f64());
    let started = Instant::now();
    let mut file = std::fs::File::open(&target).expect("open");
    let mut buffer = vec![0u8; STEP];
    let mut total = 0usize;
    while let Ok(n) = file.read(&mut buffer) {
        if n == 0 {
            break;
        }
        total += n;
    }
    assert_eq!(total, GIB, "the whole file reads back");
    let mount_read = mib_per_second(GIB, started.elapsed().as_secs_f64());
    println!(
        "write: engine {engine_write:.0} MiB/s, mount {mount_write:.0} MiB/s ({:.2} of the engine)",
        mount_write / engine_write
    );
    println!(
        "read:  engine {engine_read:.0} MiB/s, mount {mount_read:.0} MiB/s ({:.2} of the engine)",
        mount_read / engine_read
    );
    let missed = mount_write < engine_write / 2.0 || mount_read < engine_read / 2.0;
    if missed {
        println!("MISSED: the mount must reach half of the engine's throughput");
        std::process::exit(1);
    }
}

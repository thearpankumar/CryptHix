//! Measurement (E11 target 2): restoring one 1 MiB file from a snapshot takes at most 1.2 times
//! reading the same file from the current tree.
//!
//! Run with `cargo bench -p crypthix-snapshot --bench restore_file` (a release build). The file
//! is put, a snapshot is taken, the file is put again with other bytes, and then the restore of
//! that path (a read of the old file, its comparison with the current one, and a commit) is timed
//! against `read_file` of the current file. Prints the measurement and exits non-zero when the
//! target is missed. Not measured yet: this is run at the end of the phase, with the other long
//! measurements.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::fs;
use std::io::Cursor;
use std::time::{Duration, Instant};

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::write::Change;
use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::flow;
use crypthix_vault::read::read_file;
use crypthix_vault::snapshot::{At, RestoreScope, create, restore};

use common::{NOW, Session, content, make, scratch};

const SIZE: usize = 1 << 20;
const ROUNDS: usize = 7;
/// The target: at most this many times the read.
const RATIO: f64 = 1.2;

fn median(mut sample: Vec<Duration>) -> Duration {
    sample.sort();
    sample[sample.len() / 2]
}

fn put(made: &common::Made, seed: usize, now: u64) {
    let session = Session::open(made);
    let change = Change::PutFile {
        fs_attrs: None,
        path: IndexPath::try_new(b"big/file").expect("path"),
        class: ObjectClass::Ordinary,
        source: Box::new(Cursor::new(content(seed, SIZE))),
    };
    flow::commit(
        &session.opened,
        &session.lock,
        &session.backend,
        &session.fs,
        vec![change],
        now,
    )
    .expect("commits");
}

fn main() {
    let root = scratch("restorefile");
    let made = make(&root);
    let mut reads = Vec::new();
    let mut restores = Vec::new();
    for round in 0..ROUNDS {
        let now = NOW + 10 * round as u64;
        put(&made, 1, now + 1);
        let mut session = Session::open(&made);
        let snapshot = create(
            &mut session.opened,
            &session.lock,
            &session.backend,
            &session.fs,
            now + 2,
            SnapshotOrigin::Hand,
        )
        .expect("a snapshot");
        drop(session);
        put(&made, 2 + round, now + 3);
        let mut session = Session::open(&made);
        // The read of the current file, as a `get` does it.
        let start = Instant::now();
        let mut sink = Vec::new();
        read_file(&session.backend, &session.opened, "big/file", &mut sink).expect("reads");
        reads.push(start.elapsed());
        assert_eq!(sink.len(), SIZE);
        let start = Instant::now();
        let done = restore(
            &mut session.opened,
            &session.lock,
            &session.backend,
            &session.fs,
            now + 4,
            At::Seq(snapshot.seq),
            RestoreScope::Path("big/file"),
        )
        .expect("restores");
        restores.push(start.elapsed());
        assert_eq!(done.changes, 1, "the restore changed the file");
    }
    let (read, restore_time) = (median(reads), median(restores));
    let ratio = restore_time.as_secs_f64() / read.as_secs_f64();
    println!("read of 1 MiB from the current tree: {read:?} (median of {ROUNDS})");
    println!("restore of 1 MiB from a snapshot: {restore_time:?} (median of {ROUNDS})");
    println!("restore / read: {ratio:.2} (target at most {RATIO})");
    let _ = fs::remove_dir_all(&root);
    if ratio > RATIO {
        println!("target 2 MISSED");
        std::process::exit(1);
    }
    println!("target 2 met");
}

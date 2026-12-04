//! The file I/O of a put, crashed at every step and with every kind of lost or torn unsynced
//! write below the backend (M-44, FS-87): a file is there whole or not at all, a root never
//! names a shard that is missing or partial, and the number of fsyncs is a fixed function of
//! what is written.
//! The local backend is the Linux file backend (no-replace links, folder fsyncs), so this runs
//! on Linux only, like the store's other tests of it.
#![cfg(target_os = "linux")]

mod common;

use common::sim_fs::{IMAGES, Image, SimFs};
use common::{root, shard, slot};
use crypthix_store::LocalBackend;
use crypthix_types::backend::{Backend, ByteRange, PutMode, PutOutcome, ReadMode};
use crypthix_types::store_key::StoreKey;

fn backend(fs: SimFs) -> LocalBackend<SimFs> {
    LocalBackend::new(fs)
}

fn read(b: &LocalBackend<SimFs>, key: &StoreKey) -> Option<Vec<u8>> {
    b.get(key, ByteRange::prefix(1 << 20), ReadMode::Uncached)
        .ok()
}

const SHARD_BYTES: &[u8] = b"the shard bytes, long enough to tear in half";

#[test]
fn fsyncs_are_a_fixed_function_of_the_files_written() {
    let b = backend(SimFs::with_layout());
    let counts = |b: &LocalBackend<SimFs>| b.fs().counts();
    let before = counts(&b);
    // A shard in a new fan-out folder: its file, the folder `shards/`, and the new folder.
    assert_eq!(
        b.put(&shard(0x10, 1), SHARD_BYTES, PutMode::IfAbsent),
        Ok(PutOutcome::Created)
    );
    let after = counts(&b);
    assert_eq!(after.file_syncs - before.file_syncs, 1);
    assert_eq!(after.dir_syncs - before.dir_syncs, 2);
    // A shard in a folder that exists: its file and its folder.
    let _ = b.put(&shard(0x10, 2), SHARD_BYTES, PutMode::IfAbsent);
    let again = counts(&b);
    assert_eq!(
        (
            again.file_syncs - after.file_syncs,
            again.dir_syncs - after.dir_syncs
        ),
        (1, 1)
    );
    // A root and a replaced slot: one file and one folder each.
    let _ = b.put(&root(1), b"root", PutMode::IfAbsent);
    let _ = b.put(&root(1), b"root", PutMode::IfAbsent);
    let last = counts(&b);
    assert_eq!(
        (
            last.file_syncs - again.file_syncs,
            last.dir_syncs - again.dir_syncs
        ),
        (2, 2),
        "a refused put still made its temporary file durable and syncs the folder, so that \"it \
         exists\" is only answered once the name is durable"
    );
    // The formula for a commit of `s` shards in `f` new folders, `k` key files and a root.
    let fsyncs = |s: u64, f: u64, k: u64| 2 * (s + k + 1) + f;
    let fresh = backend(SimFs::with_layout());
    for (first, rest) in [(0x01, 1), (0x01, 2), (0x02, 3)] {
        let _ = fresh.put(&shard(first, rest), SHARD_BYTES, PutMode::IfAbsent);
    }
    let _ = fresh.put(&root(1), b"root", PutMode::IfAbsent);
    let total = fresh.fs().counts();
    assert_eq!(total.file_syncs + total.dir_syncs, fsyncs(3, 2, 0));
}

#[test]
fn a_crashed_create_leaves_no_file_or_the_whole_file_in_every_image() {
    let dry = backend(SimFs::with_layout());
    let _ = dry.put(&shard(0x10, 1), SHARD_BYTES, PutMode::IfAbsent);
    let total = dry.fs().ops();
    for crash in 0..=total {
        for image in IMAGES {
            let fs = SimFs::with_layout();
            fs.crash_after(crash);
            let b = backend(fs);
            let _ = b.put(&shard(0x10, 1), SHARD_BYTES, PutMode::IfAbsent);
            let after = backend(b.fs().image(image));
            match read(&after, &shard(0x10, 1)) {
                None => {}
                Some(bytes) => assert_eq!(
                    bytes, SHARD_BYTES,
                    "crash after {crash} steps, image {image:?}: a partial shard"
                ),
            }
        }
    }
}

#[test]
fn a_root_that_survives_a_crash_names_shards_that_survive_whole() {
    // The root's bytes are the shard's: a root visible without the whole shard is the failure.
    let workload = |b: &LocalBackend<SimFs>| {
        let _ = b.put(&shard(0x10, 1), SHARD_BYTES, PutMode::IfAbsent)?;
        let _ = b.put(&shard(0x20, 2), SHARD_BYTES, PutMode::IfAbsent)?;
        b.put(&root(1), SHARD_BYTES, PutMode::IfAbsent).map(|_| ())
    };
    let dry = backend(SimFs::with_layout());
    workload(&dry).expect("dry run");
    let total = dry.fs().ops();
    for crash in 0..=total {
        for image in IMAGES {
            let fs = SimFs::with_layout();
            fs.crash_after(crash);
            let b = backend(fs);
            let _ = workload(&b);
            let after = backend(b.fs().image(image));
            if let Some(root_bytes) = read(&after, &root(1)) {
                assert_eq!(
                    root_bytes, SHARD_BYTES,
                    "crash {crash}, {image:?}: a torn root"
                );
                for key in [shard(0x10, 1), shard(0x20, 2)] {
                    assert_eq!(
                        read(&after, &key).as_deref(),
                        Some(SHARD_BYTES),
                        "crash {crash}, {image:?}: the root names a missing or partial shard"
                    );
                }
            }
        }
    }
}

#[test]
fn a_crashed_replace_leaves_the_old_file_or_the_new_one() {
    let slot = slot(7);
    let setup = || {
        let fs = SimFs::with_layout();
        fs.plant(&format!("store/{slot}"), b"old slot bytes");
        fs
    };
    let dry = backend(setup());
    let _ = dry
        .put(&slot, b"the new slot", PutMode::Replace)
        .expect("replaces");
    let total = dry.fs().ops();
    for crash in 0..=total {
        for image in IMAGES {
            let fs = setup();
            fs.crash_after(crash);
            let b = backend(fs);
            let _ = b.put(&slot, b"the new slot", PutMode::Replace);
            let after = backend(b.fs().image(image));
            let bytes = read(&after, &slot);
            assert!(
                bytes.as_deref() == Some(&b"old slot bytes"[..])
                    || bytes.as_deref() == Some(&b"the new slot"[..]),
                "crash {crash}, {image:?}: {bytes:?}"
            );
        }
    }
}

#[test]
fn a_temporary_file_left_by_a_crash_does_not_block_the_next_put() {
    let fs = SimFs::with_layout();
    fs.crash_after(3);
    let b = backend(fs);
    let _ = b.put(&shard(0x10, 1), SHARD_BYTES, PutMode::IfAbsent);
    let after = backend(b.fs().image(Image::KeptTorn));
    assert!(
        after
            .fs()
            .names()
            .iter()
            .any(|n| n.starts_with("device/tmp/")),
        "the crash left a temporary file"
    );
    assert_eq!(
        after.put(&shard(0x10, 1), SHARD_BYTES, PutMode::IfAbsent),
        Ok(PutOutcome::Created)
    );
    assert_eq!(read(&after, &shard(0x10, 1)).as_deref(), Some(SHARD_BYTES));
}

#[test]
fn a_failed_put_never_replaces_a_complete_file() {
    let b = backend(SimFs::with_layout());
    let _ = b.put(&shard(0x10, 1), SHARD_BYTES, PutMode::IfAbsent);
    b.fs().crash_after(2);
    let _ = b.put(&shard(0x10, 1), b"other", PutMode::IfAbsent);
    let after = backend(b.fs().image(Image::Lost));
    assert_eq!(read(&after, &shard(0x10, 1)).as_deref(), Some(SHARD_BYTES));
}

#[test]
fn a_delete_costs_no_fsync_and_a_lost_one_only_leaves_garbage() {
    // A deleted shard that reappears after a crash is garbage again: the next mark lists it
    // (it is stored and no root references it). Nothing a root needs is ever deleted here, so
    // a delete needs no folder fsync, and a sweep of 100,000 shards makes none.
    let b = backend(SimFs::with_layout());
    let key = shard(0x10, 1);
    let _ = b.put(&key, SHARD_BYTES, PutMode::IfAbsent);
    let before = b.fs().counts();
    assert_eq!(
        b.delete(&key),
        Ok(crypthix_types::backend::DeleteOutcome::Deleted)
    );
    let after = b.fs().counts();
    assert_eq!(
        (
            after.file_syncs - before.file_syncs,
            after.dir_syncs - before.dir_syncs
        ),
        (0, 0)
    );
    for image in IMAGES {
        let restarted = backend(b.fs().image(image));
        let found = read(&restarted, &key);
        assert!(
            found.is_none() || found.as_deref() == Some(SHARD_BYTES),
            "{image:?}"
        );
    }
}

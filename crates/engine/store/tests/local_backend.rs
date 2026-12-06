//! The local backend on the real file system: the Backend contract, file modes, names (FS-87,
//! FS-92).
#![cfg(target_os = "linux")]

mod common;

use std::ops::ControlFlow;
use std::os::unix::fs::PermissionsExt;

use common::{root, scratch, shard, slot};
use crypthix_store::{LocalBackend, RealFs};
use crypthix_types::backend::{Backend, BackendError, ByteRange, DeleteOutcome, ListEntry};
use crypthix_types::backend::{PutMode, PutOutcome, ReadMode};
use crypthix_types::store_key::StorePrefix;

fn backend(name: &str) -> (LocalBackend<RealFs>, std::path::PathBuf) {
    let dir = scratch(name);
    for sub in [
        "store/configs",
        "store/roots",
        "store/keys",
        "store/devices",
        "store/shards",
        "device/tmp",
    ] {
        std::fs::create_dir_all(dir.join(sub)).expect("layout");
    }
    (LocalBackend::new(RealFs::new(dir.clone())), dir)
}

fn all() -> ByteRange {
    ByteRange::prefix(1 << 20)
}

#[test]
fn a_put_is_read_back_and_never_replaced() {
    let (b, _) = backend("put-get");
    let key = shard(0xab, 7);
    assert_eq!(
        b.put(&key, b"hello", PutMode::IfAbsent),
        Ok(PutOutcome::Created)
    );
    assert_eq!(
        b.get(&key, all(), ReadMode::Cached).as_deref(),
        Ok(&b"hello"[..])
    );
    assert_eq!(
        b.get(&key, all(), ReadMode::Uncached).as_deref(),
        Ok(&b"hello"[..])
    );
    assert_eq!(
        b.put(&key, b"other", PutMode::IfAbsent),
        Ok(PutOutcome::AlreadyExists)
    );
    assert_eq!(
        b.get(&key, all(), ReadMode::Cached).as_deref(),
        Ok(&b"hello"[..])
    );
    assert_eq!(b.stat(&key).map(|m| m.map(|m| m.len())), Ok(Some(5)));
}

#[test]
fn ranges_are_bounded_and_missing_is_not_found() {
    let (b, _) = backend("range");
    let key = root(3);
    let _ = b.put(&key, b"0123456789", PutMode::IfAbsent).expect("put");
    let range = ByteRange::new(2, 4).expect("range");
    assert_eq!(
        b.get(&key, range, ReadMode::Cached).as_deref(),
        Ok(&b"2345"[..])
    );
    let past = ByteRange::new(8, 100).expect("range");
    assert_eq!(
        b.get(&key, past, ReadMode::Cached).as_deref(),
        Ok(&b"89"[..])
    );
    assert_eq!(
        b.get(&root(4), all(), ReadMode::Cached),
        Err(BackendError::NotFound)
    );
    assert_eq!(b.stat(&root(4)), Ok(None));
}

#[test]
fn replace_swaps_the_whole_file_of_a_slot() {
    let (b, _) = backend("replace");
    let key = slot(9);
    let _ = b.put(&key, b"one", PutMode::Replace).expect("creates");
    let _ = b.put(&key, b"two!", PutMode::Replace).expect("replaces");
    assert_eq!(
        b.get(&key, all(), ReadMode::Cached).as_deref(),
        Ok(&b"two!"[..])
    );
}

#[test]
fn files_and_folders_are_private_and_in_the_layout_of_the_spec() {
    let (b, dir) = backend("modes");
    let key = shard(0xcd, 1);
    let _ = b.put(&key, b"x", PutMode::IfAbsent).expect("put");
    let name = key.to_string();
    let file = dir.join("store").join(&name);
    let mode =
        |p: &std::path::Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(&file), 0o600, "files are 0600");
    assert_eq!(
        mode(file.parent().expect("parent")),
        0o700,
        "fan-out folders are 0700"
    );
    assert_eq!(
        std::fs::read_dir(dir.join("device/tmp"))
            .expect("tmp")
            .count(),
        0,
        "no temporary file is left behind"
    );
}

#[test]
fn a_symlink_in_the_store_is_not_followed() {
    let (b, dir) = backend("symlink");
    let target = dir.join("elsewhere");
    std::fs::write(&target, b"secret").expect("target");
    let key = root(5);
    std::os::unix::fs::symlink(&target, dir.join("store").join(key.to_string())).expect("link");
    assert_eq!(
        b.get(&key, all(), ReadMode::Cached),
        Err(BackendError::NotRegularFile)
    );
}

#[test]
fn listing_reports_canonical_names_flags_the_others_and_skips_strangers() {
    let (b, dir) = backend("list");
    let _ = b.put(&root(1), b"a", PutMode::IfAbsent).expect("put");
    let _ = b.put(&root(2), b"bb", PutMode::IfAbsent).expect("put");
    let _ = b
        .put(&shard(0x11, 2), b"c", PutMode::IfAbsent)
        .expect("put");
    std::fs::write(dir.join("store/roots/notes.txt"), b"x").expect("stranger");
    std::fs::write(dir.join("store/roots/1.chx"), b"x").expect("short root name");
    let mut files = 0;
    let mut odd = 0;
    b.list(StorePrefix::Roots, &mut |entry| {
        match entry {
            ListEntry::File { .. } => files += 1,
            ListEntry::NonCanonical => odd += 1,
            _ => {}
        }
        ControlFlow::Continue(())
    })
    .expect("lists");
    assert_eq!((files, odd), (2, 1));
    let mut shards = 0;
    b.list(StorePrefix::Shards, &mut |entry| {
        shards += usize::from(matches!(entry, ListEntry::File { .. }));
        ControlFlow::Continue(())
    })
    .expect("lists");
    assert_eq!(shards, 1);
    let mut seen = 0;
    b.list(StorePrefix::Roots, &mut |_| {
        seen += 1;
        ControlFlow::Break(())
    })
    .expect("lists");
    assert_eq!(seen, 1, "a break stops the listing");
}

#[test]
fn delete_removes_the_name_and_says_when_there_was_none() {
    let (b, _) = backend("delete");
    let key = shard(0x22, 3);
    let _ = b.put(&key, b"x", PutMode::IfAbsent).expect("put");
    assert_eq!(b.delete(&key), Ok(DeleteOutcome::Deleted));
    assert_eq!(b.stat(&key), Ok(None));
    assert_eq!(b.delete(&key), Ok(DeleteOutcome::NotFound));
}

#[test]
fn the_backend_declares_what_it_does() {
    let (b, _) = backend("caps");
    let caps = b.capabilities();
    assert!(caps.contains(crypthix_types::backend::Capabilities::ATOMIC_CREATE));
    assert!(caps.contains(crypthix_types::backend::Capabilities::UNCACHED_READ));
}

#[test]
fn an_uncached_get_asks_the_file_system_to_bypass_its_caches() {
    use common::counting_fs::CountingFs;
    use std::sync::atomic::Ordering;
    let dir = scratch("uncached");
    for sub in ["store/roots", "device/tmp"] {
        std::fs::create_dir_all(dir.join(sub)).expect("layout");
    }
    let b = LocalBackend::new(CountingFs::new(RealFs::new(dir)));
    let key = root(1);
    let _ = b.put(&key, b"hello", PutMode::IfAbsent).expect("put");
    let _ = b.get(&key, all(), ReadMode::Cached).expect("reads");
    assert_eq!(b.fs().uncached.load(Ordering::Relaxed), 0);
    let _ = b.get(&key, all(), ReadMode::Uncached).expect("reads");
    assert_eq!(b.fs().uncached.load(Ordering::Relaxed), 1);
}

#[test]
fn a_replace_is_durable_when_it_returns() {
    use common::sim_fs::{Image, SimFs};
    let b = LocalBackend::new(SimFs::with_layout());
    let key = slot(7);
    let _ = b.put(&key, b"old", PutMode::Replace).expect("creates");
    let _ = b.put(&key, b"newer", PutMode::Replace).expect("replaces");
    let after = LocalBackend::new(b.fs().image(Image::Lost));
    assert_eq!(
        after.get(&key, all(), ReadMode::Cached).as_deref(),
        Ok(&b"newer"[..])
    );
}

#[test]
fn a_symlink_under_a_real_name_is_reported_and_is_not_a_file_of_the_store() {
    let (b, dir) = backend("symlink-list");
    let target = dir.join("elsewhere");
    std::fs::write(&target, b"secret").expect("target");
    let key = root(5);
    std::os::unix::fs::symlink(&target, dir.join("store").join(key.to_string())).expect("link");
    let (mut files, mut odd) = (0, 0);
    b.list(StorePrefix::Roots, &mut |entry| {
        match entry {
            ListEntry::File { .. } => files += 1,
            ListEntry::NonCanonical => odd += 1,
            _ => {}
        }
        ControlFlow::Continue(())
    })
    .expect("lists");
    assert_eq!((files, odd), (0, 1));
    assert_eq!(b.stat(&key), Err(BackendError::NotRegularFile));
}

#[test]
fn a_file_over_the_cap_of_its_type_is_refused_before_anything_is_written() {
    let (b, dir) = backend("too-big");
    let key = root(9);
    let cap = usize::try_from(key.max_file_len()).expect("fits");
    let refused = b.put(&key, &vec![0u8; cap + 1], PutMode::IfAbsent);
    assert_eq!(
        refused,
        Err(BackendError::Io(std::io::ErrorKind::InvalidInput))
    );
    assert_eq!(
        std::fs::read_dir(dir.join("device/tmp"))
            .expect("tmp")
            .count(),
        0
    );
    assert_eq!(b.stat(&key), Ok(None));
    let _ = b
        .put(&key, &vec![0u8; cap], PutMode::IfAbsent)
        .expect("the cap itself is stored");
}

#[test]
fn only_a_share_slot_is_replaced_and_every_other_file_is_written_once() {
    // FS-87, FS-80: a root, config, shard, key file or device file is never replaced, so a
    // replace of one is refused and the old file stays (M-44: no bypass of the link CAS).
    use crypthix_types::id::{ConfigSeq, DeviceId, DeviceSetSeq, Epoch, KeyringGen};
    use crypthix_types::store_key::StoreKey;
    let (b, _) = backend("replace-refused");
    let keys = [
        root(3),
        shard(0x41, 2),
        StoreKey::Config(ConfigSeq::try_new(1).expect("non-zero")),
        StoreKey::Keyring(KeyringGen::try_new(1).expect("non-zero")),
        StoreKey::Epoch(Epoch::try_new(1).expect("non-zero")),
        StoreKey::VaultSigningKey,
        StoreKey::DeviceCertificate(DeviceId::try_from_bytes([5; 16]).expect("non-zero")),
        StoreKey::DeviceSet(DeviceSetSeq::try_new(1).expect("non-zero")),
    ];
    for key in &keys {
        let _ = b.put(key, b"first", PutMode::IfAbsent).expect("creates");
        assert_eq!(
            b.put(key, b"second", PutMode::Replace),
            Err(BackendError::Unsupported),
            "{key}"
        );
        assert_eq!(
            b.get(key, all(), ReadMode::Cached).as_deref(),
            Ok(&b"first"[..]),
            "{key}: the old file stays"
        );
    }
}

#[test]
fn only_a_shard_and_a_slot_are_deleted_a_root_and_the_other_files_never_are() {
    // FS-80: a root sequence is never reused, so a delete of one must not succeed.
    let (b, _) = backend("delete-refused");
    let key = root(4);
    let _ = b.put(&key, b"signed root", PutMode::IfAbsent).expect("put");
    assert_eq!(b.delete(&key), Err(BackendError::Unsupported));
    assert_eq!(
        b.put(&key, b"another root", PutMode::IfAbsent),
        Ok(PutOutcome::AlreadyExists),
        "the sequence is not free again"
    );
    assert_eq!(
        b.get(&key, all(), ReadMode::Cached).as_deref(),
        Ok(&b"signed root"[..])
    );
    // A share slot is deleted (a TPM slot taken away), once; the second delete finds nothing.
    let _ = b.put(&slot(1), b"a slot", PutMode::IfAbsent).expect("put");
    assert_eq!(b.delete(&slot(1)), Ok(DeleteOutcome::Deleted));
    assert_eq!(b.delete(&slot(1)), Ok(DeleteOutcome::NotFound));
    assert!(b.get(&slot(1), all(), ReadMode::Cached).is_err());
}

#[test]
fn a_failed_folder_fsync_of_roots_is_never_a_committed_root() {
    // fsyncgate: the link landed, the fsync of `roots/` failed with EIO. The put reports the
    // error, and the backend then refuses everything, so a caller that reads the root back to
    // tell a lost reply from a lost race cannot take the root for durable. A retry of the
    // fsync would report success without a promise.
    use common::failing_sync_fs::FailingSyncFs;
    use std::sync::atomic::Ordering;
    let dir = scratch("sync-fails");
    for sub in ["store/roots", "store/shards", "device/tmp"] {
        std::fs::create_dir_all(dir.join(sub)).expect("layout");
    }
    let b = LocalBackend::new(FailingSyncFs::new(RealFs::new(dir), "store/roots"));
    let key = root(1);
    assert!(matches!(
        b.put(&key, b"signed root", PutMode::IfAbsent),
        Err(BackendError::Io(_))
    ));
    assert!(b.has_failed());
    b.fs().fail_sync.store(false, Ordering::Relaxed);
    assert!(
        b.get(&key, all(), ReadMode::Uncached).is_err(),
        "no read-back"
    );
    assert!(b.stat(&key).is_err());
    assert!(
        b.put(&key, b"signed root", PutMode::IfAbsent).is_err(),
        "no AlreadyExists"
    );
    assert!(b.put(&shard(0x42, 1), b"x", PutMode::IfAbsent).is_err());
    assert!(b.delete(&shard(0x42, 1)).is_err());
}

#[test]
fn a_put_that_finds_the_name_taken_syncs_the_folder_before_it_says_so() {
    // The name may come from an earlier put whose fsync never ran: "it exists" is answered only
    // once the folder is durable.
    use common::counting_fs::CountingFs;
    use std::sync::atomic::Ordering;
    let dir = scratch("exists-syncs");
    for sub in ["store/roots", "device/tmp"] {
        std::fs::create_dir_all(dir.join(sub)).expect("layout");
    }
    let b = LocalBackend::new(CountingFs::new(RealFs::new(dir)));
    let key = root(1);
    let _ = b.put(&key, b"one", PutMode::IfAbsent).expect("creates");
    let before = b.fs().dir_syncs.load(Ordering::Relaxed);
    assert_eq!(
        b.put(&key, b"two", PutMode::IfAbsent),
        Ok(PutOutcome::AlreadyExists)
    );
    assert_eq!(b.fs().dir_syncs.load(Ordering::Relaxed) - before, 1);
}

#[test]
fn a_read_has_no_room_to_spare() {
    // R-27: a pack read by growing a vector holds up to twice its bytes for a while.
    let (b, _) = backend("capacity");
    let key = shard(0x43, 1);
    let bytes = vec![7u8; 3_000_001];
    let _ = b.put(&key, &bytes, PutMode::IfAbsent).expect("put");
    let read = b
        .get(&key, ByteRange::prefix(1 << 24), ReadMode::Uncached)
        .expect("reads");
    assert_eq!(read.len(), bytes.len());
    assert_eq!(read.capacity(), read.len());
}

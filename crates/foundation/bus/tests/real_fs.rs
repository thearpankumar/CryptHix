//! The queue's real file operations, and a queue on the real disk.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

use common::{TestClock, open, publish_one};
use crypthix_bus::{Bus, BusError, QueueFs, RealQueueFs};

/// A fresh empty folder under the target directory (on disk, not in RAM).
fn folder(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("queue-{name}"));
    drop(fs::remove_dir_all(&dir));
    fs::create_dir_all(&dir).expect("makes the folder");
    dir
}

#[test]
fn create_read_rename_remove_list() {
    let dir = folder("basic");
    let real = RealQueueFs::new(&dir).expect("opens");
    real.create_synced("a.tmp", b"hello").expect("creates");
    let mode = fs::metadata(dir.join("a.tmp"))
        .expect("exists")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        real.create_synced("a.tmp", b"again")
            .expect_err("exists")
            .kind(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(real.read("a.tmp", 100).expect("reads"), b"hello");
    assert_eq!(
        real.read("a.tmp", 2).expect("reads"),
        b"he",
        "at most max_len bytes"
    );
    real.rename("a.tmp", "a.chx").expect("renames");
    real.sync_dir().expect("syncs");
    assert_eq!(
        real.read("a.tmp", 1).expect_err("gone").kind(),
        ErrorKind::NotFound
    );
    let mut listed = Vec::new();
    real.list(&mut |name, len| {
        listed.push((name.to_owned(), len));
        true
    })
    .expect("lists");
    assert_eq!(listed, [("a.chx".to_owned(), 5)]);
    assert!(real.remove("a.chx").expect("removes"));
    assert!(!real.remove("a.chx").expect("no error for a missing file"));
}

#[test]
fn only_regular_files_are_read_or_listed() {
    let dir = folder("regular");
    let real = RealQueueFs::new(&dir).expect("opens");
    real.create_synced("real", b"x").expect("creates");
    symlink(dir.join("real"), dir.join("link")).expect("symlink");
    fs::create_dir(dir.join("sub")).expect("folder");
    fs::hard_link(dir.join("real"), dir.join("twin")).expect("link");
    for name in ["link", "sub"] {
        let error = real.read(name, 10).expect_err("refused");
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{name}");
    }
    let mut listed = Vec::new();
    real.list(&mut |name, _| {
        listed.push(name.to_owned());
        true
    })
    .expect("lists");
    listed.sort();
    assert_eq!(listed, ["real", "twin"], "no symlink, no folder");
}

#[test]
fn a_list_stops_when_asked() {
    let dir = folder("stop");
    let real = RealQueueFs::new(&dir).expect("opens");
    for n in 0..5 {
        real.create_synced(&format!("f{n}"), b"x").expect("creates");
    }
    let mut seen = 0;
    real.list(&mut |_, _| {
        seen += 1;
        seen < 2
    })
    .expect("lists");
    assert_eq!(seen, 2);
}

#[test]
fn many_files_are_all_made_and_one_taken_name_fails() {
    let dir = folder("many");
    let real = RealQueueFs::new(&dir).expect("opens");
    let files: Vec<(String, Vec<u8>)> = (0..50).map(|n| (format!("f{n}"), vec![n; 300])).collect();
    real.create_synced_many(&files).expect("creates");
    for (name, bytes) in &files {
        assert_eq!(&real.read(name, 1000).expect("reads"), bytes);
    }
    let again = [("g1".to_owned(), vec![1]), ("f3".to_owned(), vec![2])];
    assert_eq!(
        real.create_synced_many(&again).expect_err("taken").kind(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        real.read("f3", 1000).expect("reads"),
        vec![3; 300],
        "f3 is untouched"
    );
    real.create_synced_many(&[]).expect("nothing to do");
}

#[test]
fn the_folder_lock_is_exclusive_and_ends_with_its_holder() {
    let dir = folder("lock");
    let first = RealQueueFs::new(&dir).expect("opens");
    assert!(first.lock().expect("locks"));
    let second = RealQueueFs::new(&dir).expect("opens");
    assert!(!second.lock().expect("answers"), "held by the first");
    drop(first);
    assert!(second.lock().expect("locks"), "free once the first is gone");
}

#[test]
fn a_missing_folder_is_an_error() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("queue-does-not-exist");
    assert!(RealQueueFs::new(&dir).is_err());
}

#[test]
fn a_queue_on_the_real_disk_survives_a_reopen_and_a_second_opener_is_locked_out() {
    let dir = folder("queue");
    let clock = TestClock::at(1_000);
    let (queue, _) = open(RealQueueFs::new(&dir).expect("opens"), &clock);
    let second = common::open_with(
        RealQueueFs::new(&dir).expect("opens"),
        &clock,
        crypthix_bus::QueueLimits::default(),
    );
    assert!(matches!(second, Err(BusError::Locked)));
    publish_one(&queue, 1, 1);
    publish_one(&queue, 1, 2);
    let first = queue.receive(1).expect("receives").deliveries.remove(0);
    drop(queue);
    let (queue, report) = open(RealQueueFs::new(&dir).expect("opens"), &clock);
    assert_eq!((report.queued, report.in_flight), (1, 1));
    let again = queue.receive(10).expect("receives");
    let seqs: Vec<u64> = again.deliveries.iter().map(|d| d.job.seq.get()).collect();
    assert_eq!(seqs, [1, 2]);
    assert!(again.deliveries[0].redelivered && !again.deliveries[1].redelivered);
    assert_eq!(again.deliveries[0].job, first.job);
    let tokens: Vec<_> = again.deliveries.iter().map(|d| d.token).collect();
    queue.acknowledge(&tokens).expect("acknowledges");
    let left: Vec<String> = fs::read_dir(&dir)
        .expect("lists")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(left.len(), 1, "one replay mark and no lock file: {left:?}");
}

#[test]
fn the_folder_lock_cannot_be_freed_by_removing_files_in_the_folder() {
    // A lock on a file would be gone once someone unlinks it, and a second process could lock
    // a fresh one and open the same jobs and marks. The lock is on the folder.
    let dir = folder("lock-unlinked");
    let first = RealQueueFs::new(&dir).expect("opens");
    assert!(first.lock().expect("locks"));
    first.create_synced("x.chx", b"x").expect("creates");
    for entry in fs::read_dir(&dir).expect("lists") {
        fs::remove_file(entry.expect("entry").path()).expect("removes");
    }
    let second = RealQueueFs::new(&dir).expect("opens");
    assert!(
        !second.lock().expect("answers"),
        "still held after every file in the folder was removed"
    );
    assert_eq!(
        fs::read_dir(&dir).expect("lists").count(),
        0,
        "the lock puts no file in the folder"
    );
}

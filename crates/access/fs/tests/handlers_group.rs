//! Group commit (R-36 (6)): files that were written and closed wait in staging and land as one
//! root; `fsync`, `fsyncdir`, the unmount, the window and the byte bound end the wait.

mod common;

use std::cell::Cell;
use std::sync::atomic::Ordering;

use common::{BLOCK, ROOT, Rig, config, owner, rig_with};
use crypthix_fs::decision::{Operation, Verdict};
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{Existing, FsConfig, GroupCommit, MAX_GROUP_FILES, OpenFlags};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(common::NOW) };
}

thread_local! {
    static WALL: Cell<u64> = const { Cell::new(common::NOW) };
}

fn wall() -> u64 {
    WALL.with(Cell::get)
}

fn now() -> u64 {
    NOW.with(Cell::get)
}

fn advance(ns: u64) {
    NOW.with(|n| n.set(n.get() + ns));
}

const WINDOW: u64 = 1_000_000_000;

fn grouped(held_blocks: u64) -> Rig {
    grouped_files(held_blocks, 0)
}

fn grouped_files(held_blocks: u64, held_files: usize) -> Rig {
    NOW.with(|n| n.set(common::NOW));
    WALL.with(|n| n.set(common::NOW));
    rig_with(FsConfig {
        clock: wall,
        group: GroupCommit {
            window_ns: WINDOW,
            held_bytes: held_blocks * BLOCK as u64,
            held_files,
            clock: now,
        },
        ..config()
    })
}

/// Creates `name` in the root with `data`, closes it as a program does (flush, release), and
/// returns the open handle's number for a later fsync of another file.
fn write_and_close(rig: &Rig, name: &str, data: &[u8]) {
    let (_, opened) = rig
        .fs
        .create(&owner(), ROOT, name.as_bytes(), 0o644, Existing::Refuse)
        .expect("create");
    rig.fs.write(&owner(), opened.fh, 0, data).expect("write");
    rig.fs.flush(&owner(), opened.fh).expect("flush");
    rig.fs.release(opened.fh).expect("release");
}

#[test]
fn closed_files_wait_and_one_fsync_lands_them_all_in_one_root() {
    let rig = grouped(64);
    for name in ["a", "b", "c"] {
        write_and_close(&rig, name, name.as_bytes());
    }
    assert_eq!(rig.backend.commit_count(), 0, "nothing landed yet");
    assert!(!rig.backend.exists("a"));
    let (_, opened) = rig
        .fs
        .create(&owner(), ROOT, b"d", 0o644, Existing::Refuse)
        .expect("create");
    rig.fs.write(&owner(), opened.fh, 0, b"d").expect("write");
    rig.fs.fsync(&owner(), opened.fh).expect("fsync");
    assert_eq!(rig.backend.commit_count(), 1, "one root for the four files");
    assert_eq!(rig.backend.last_commit().len(), 4);
    for name in ["a", "b", "c", "d"] {
        assert_eq!(rig.backend.file(name), Some(name.as_bytes().to_vec()));
    }
    // Nothing is left to commit: a second fsync is no root.
    rig.fs.fsync(&owner(), opened.fh).expect("fsync");
    assert_eq!(rig.backend.commit_count(), 1);
}

#[test]
fn the_window_ends_the_wait_and_not_before() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"a");
    advance(WINDOW - 1);
    rig.fs.tick().expect("tick");
    assert_eq!(rig.backend.commit_count(), 0, "one nanosecond short");
    advance(1);
    rig.fs.tick().expect("tick");
    assert_eq!(rig.backend.commit_count(), 1);
    assert_eq!(rig.backend.file("a"), Some(b"a".to_vec()));
    // The window runs from the first waiting file: a file closed later waits a new window.
    write_and_close(&rig, "b", b"b");
    advance(WINDOW - 1);
    rig.fs.tick().expect("tick");
    assert_eq!(rig.backend.commit_count(), 1);
}

#[test]
fn the_window_is_counted_from_the_oldest_waiting_file() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"a");
    advance(WINDOW / 2);
    write_and_close(&rig, "b", b"b");
    advance(WINDOW / 2);
    rig.fs.tick().expect("tick");
    assert_eq!(rig.backend.commit_count(), 1, "a has waited the window");
    assert_eq!(rig.backend.last_commit().len(), 2, "b goes with it");
}

#[test]
fn a_request_after_the_window_commits_without_a_timer() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"a");
    advance(WINDOW);
    write_and_close(&rig, "b", b"b");
    assert_eq!(rig.backend.commit_count(), 1);
    assert!(rig.backend.exists("a"));
}

#[test]
fn the_byte_bound_ends_the_wait() {
    let rig = grouped(2);
    write_and_close(&rig, "a", b"a");
    assert_eq!(rig.backend.commit_count(), 0, "one block held, bound two");
    write_and_close(&rig, "b", b"b");
    assert_eq!(
        rig.backend.commit_count(),
        1,
        "two blocks held reach the bound"
    );
    assert_eq!(rig.backend.last_commit().len(), 2);
}

#[test]
fn a_hundred_creates_make_at_most_two_roots() {
    // The staging bound of 64 blocks is what a mount sets for about 64 MiB.
    let rig = grouped(64);
    for n in 0..100 {
        write_and_close(&rig, &format!("f{n:03}"), b"small");
    }
    let (_, opened) = rig
        .fs
        .create(&owner(), ROOT, b"last", 0o644, Existing::Refuse)
        .expect("create");
    rig.fs.fsync(&owner(), opened.fh).expect("fsync");
    assert!(
        rig.backend.commit_count() <= 2,
        "{} roots for 101 files",
        rig.backend.commit_count()
    );
    assert!(rig.backend.exists("f000") && rig.backend.exists("f099"));
}

#[test]
fn a_secret_file_commits_at_close_with_what_waits() {
    let rig = grouped(64);
    write_and_close(&rig, "plain", b"p");
    assert_eq!(rig.backend.commit_count(), 0);
    write_and_close(&rig, ".env", b"SECRET=1");
    assert_eq!(rig.backend.commit_count(), 1, "a secret does not wait");
    assert_eq!(rig.backend.file(".env"), Some(b"SECRET=1".to_vec()));
    assert!(rig.backend.exists("plain"));
}

#[test]
fn fsyncdir_and_the_unmount_commit_the_group() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"a");
    rig.fs.sync_all(&owner()).expect("fsyncdir");
    assert_eq!(rig.backend.commit_count(), 1);
    write_and_close(&rig, "b", b"b");
    assert_eq!(rig.fs.flush_all(), 0);
    assert_eq!(rig.backend.commit_count(), 2);
    assert!(rig.backend.exists("b"));
}

#[test]
fn another_user_cannot_sync() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"a");
    assert_eq!(rig.fs.sync_all(&common::stranger()), Err(Errno::EACCES));
    assert_eq!(rig.backend.commit_count(), 0);
}

#[test]
fn a_failed_group_keeps_every_file_and_the_next_fsync_retries() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"a");
    write_and_close(&rig, "b", b"b");
    rig.backend.down.store(true, Ordering::SeqCst);
    assert_eq!(rig.fs.sync_all(&owner()), Err(Errno::EIO));
    assert!(!rig.backend.exists("a") && !rig.backend.exists("b"));
    rig.backend.down.store(false, Ordering::SeqCst);
    rig.fs.sync_all(&owner()).expect("retry");
    assert_eq!(rig.backend.file("a"), Some(b"a".to_vec()));
    assert_eq!(rig.backend.file("b"), Some(b"b".to_vec()));
}

#[test]
fn a_failed_group_is_not_retried_by_every_request_before_a_new_window() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"a");
    advance(WINDOW);
    rig.backend.fail_next.store(true, Ordering::SeqCst);
    assert_eq!(rig.fs.tick(), Err(Errno::EIO));
    let calls = rig.backend.commit_count();
    rig.fs.tick().expect("too early to try again");
    assert_eq!(rig.backend.commit_count(), calls);
    advance(WINDOW);
    rig.fs.tick().expect("tries again");
    assert!(rig.backend.exists("a"));
}

#[test]
fn a_waiting_file_is_read_listed_and_statted_from_memory() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"hello");
    let calls = rig.backend.backend_calls();
    let attr = rig
        .fs
        .getattr(&owner(), rig.ino("a"))
        .expect("getattr of a waiting file");
    assert_eq!(attr.size, 5);
    let fh = rig.open("a", false);
    assert_eq!(rig.read_all(fh, 16), b"hello");
    rig.fs.release(fh).expect("release");
    let dir = rig.fs.opendir(&owner(), ROOT).expect("opendir");
    let names: Vec<_> = rig
        .fs
        .readdir(&owner(), dir, 0, 100)
        .expect("readdir")
        .into_iter()
        .map(|i| i.name)
        .collect();
    assert!(names.contains(&b"a".to_vec()));
    assert_eq!(rig.backend.commit_count(), 0);
    assert!(rig.backend.backend_calls() >= calls);
}

#[test]
fn a_file_written_again_while_it_waits_lands_with_its_last_content() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"first");
    let ino = rig.ino("a");
    let opened = rig
        .fs
        .open(
            &owner(),
            ino,
            OpenFlags {
                write: true,
                truncate: true,
            },
        )
        .expect("open");
    rig.fs
        .write(&owner(), opened.fh, 0, b"second")
        .expect("write");
    rig.fs.release(opened.fh).expect("release");
    rig.fs.sync_all(&owner()).expect("sync");
    assert_eq!(rig.backend.file("a"), Some(b"second".to_vec()));
    assert_eq!(rig.backend.commit_count(), 1);
}

#[test]
fn a_waiting_file_that_is_removed_is_never_committed() {
    let rig = grouped(64);
    write_and_close(&rig, "gone", b"x");
    write_and_close(&rig, "kept", b"y");
    rig.fs.unlink(&owner(), ROOT, b"gone").expect("unlink");
    rig.fs.sync_all(&owner()).expect("sync");
    assert!(!rig.backend.exists("gone"));
    assert!(rig.backend.exists("kept"));
    assert_eq!(rig.backend.last_commit().len(), 1);
}

#[test]
fn a_waiting_file_renamed_to_a_free_name_costs_no_root() {
    // A program writes a temporary file and renames it: nothing of the vault changes.
    let rig = grouped(64);
    write_and_close(&rig, "tmp1", b"data");
    rig.fs
        .rename(&owner(), ROOT, b"tmp1", ROOT, b"final", 0)
        .expect("rename");
    assert_eq!(rig.backend.commit_count(), 0, "no root for the rename");
    rig.fs.sync_all(&owner()).expect("sync");
    assert_eq!(rig.backend.file("final"), Some(b"data".to_vec()));
    assert!(!rig.backend.exists("tmp1"));
    assert_eq!(rig.backend.commit_count(), 1);
}

#[test]
fn a_waiting_file_renamed_onto_a_file_of_the_vault_still_replaces_it() {
    let rig = grouped(64);
    rig.backend.put_file("old", b"old", false);
    write_and_close(&rig, "tmp", b"new");
    rig.fs
        .rename(&owner(), ROOT, b"tmp", ROOT, b"old", 0)
        .expect("rename");
    rig.fs.sync_all(&owner()).expect("sync");
    assert_eq!(rig.backend.file("old"), Some(b"new".to_vec()));
    assert!(!rig.backend.exists("tmp"));
}

#[test]
fn a_denied_rename_of_a_waiting_file_stays_denied() {
    let rig = grouped(64);
    write_and_close(&rig, "tmp", b"x");
    rig.policy
        .rule("locked", &[Operation::Rename], Verdict::Deny);
    assert_eq!(
        rig.fs.rename(&owner(), ROOT, b"tmp", ROOT, b"locked", 0),
        Err(Errno::EACCES)
    );
}

#[test]
fn chmod_and_touch_of_a_waiting_file_ride_with_it() {
    use crypthix_fs::attr::SetAttr;
    let rig = grouped(64);
    write_and_close(&rig, "a", b"a");
    let set = SetAttr {
        mode: Some(0o600),
        size: None,
        mtime_ns: Some(Some(42)),
    };
    rig.fs
        .setattr(&owner(), rig.ino("a"), &set)
        .expect("setattr");
    assert_eq!(rig.backend.commit_count(), 0, "no root of its own");
    rig.fs.sync_all(&owner()).expect("sync");
    assert_eq!(rig.backend.commit_count(), 1);
    assert_eq!(rig.backend.last_commit(), vec!["put:a:ordinary:600:42:1"]);
}

#[test]
fn with_the_window_at_zero_a_close_commits_at_once() {
    let rig = rig_with(config());
    write_and_close(&rig, "a", b"a");
    assert_eq!(rig.backend.commit_count(), 1);
}

#[test]
fn the_file_count_bound_ends_the_wait() {
    let rig = grouped_files(64, 3);
    write_and_close(&rig, "a", b"a");
    write_and_close(&rig, "b", b"b");
    assert_eq!(rig.backend.commit_count(), 0, "two files wait, bound three");
    write_and_close(&rig, "c", b"c");
    assert_eq!(
        rig.backend.commit_count(),
        1,
        "the third file reaches the bound"
    );
    assert_eq!(rig.backend.last_commit().len(), 3);
}

/// How many files each root of the backend holds, when `files` empty files were closed and the
/// mount was synced, with the backend refusing a root of more than `MAX_GROUP_FILES` changes.
fn roots_for(files: usize) -> Vec<usize> {
    let rig = grouped_files(64 * 1024, 0);
    rig.backend
        .max_changes
        .store(MAX_GROUP_FILES, Ordering::SeqCst);
    for n in 0..files {
        let (_, opened) = rig
            .fs
            .create(
                &owner(),
                ROOT,
                format!("f{n:05}").as_bytes(),
                0o644,
                Existing::Refuse,
            )
            .expect("create");
        rig.fs.release(opened.fh).expect("release");
    }
    rig.fs.sync_all(&owner()).expect("sync");
    let roots = rig.backend.commits.lock().expect("not poisoned");
    roots.iter().map(Vec::len).collect()
}

#[test]
fn a_group_of_exactly_the_slice_is_one_root() {
    assert_eq!(roots_for(MAX_GROUP_FILES), vec![MAX_GROUP_FILES]);
}

#[test]
fn a_group_one_file_over_the_slice_is_two_roots_and_loses_nothing() {
    assert_eq!(roots_for(MAX_GROUP_FILES + 1), vec![MAX_GROUP_FILES, 1]);
}

#[test]
fn a_file_the_vault_refuses_does_not_take_the_others_with_it() {
    let rig = grouped(64);
    for name in ["a", "b", "c", "bad", "d", "e"] {
        write_and_close(&rig, name, name.as_bytes());
    }
    *rig.backend.poison.lock().expect("not poisoned") = Some(b"bad".to_vec());
    assert_eq!(rig.fs.sync_all(&owner()), Err(Errno::EIO));
    for name in ["a", "b", "c", "d", "e"] {
        assert_eq!(rig.backend.file(name), Some(name.as_bytes().to_vec()));
    }
    assert!(!rig.backend.exists("bad"));
    assert_eq!(rig.fs.failed_commits(), 1);
    // The refused file stays staged and is told to its own program at its next close.
    let ino = rig.fs.lookup(&owner(), ROOT, b"bad").expect("lookup").ino;
    let opened = rig
        .fs
        .open(&owner(), ino, OpenFlags::default())
        .expect("open");
    assert_eq!(rig.fs.flush(&owner(), opened.fh), Err(Errno::EIO));
    *rig.backend.poison.lock().expect("not poisoned") = None;
    rig.fs
        .sync_all(&owner())
        .expect("lands once the vault takes it");
    assert_eq!(rig.backend.file("bad"), Some(b"bad".to_vec()));
}

#[test]
fn a_vault_that_refuses_everything_is_tried_three_times_not_once_for_each_file() {
    let rig = grouped(64);
    for n in 0..40 {
        write_and_close(&rig, &format!("f{n}"), b"x");
    }
    rig.backend.down.store(true, Ordering::SeqCst);
    assert_eq!(rig.fs.sync_all(&owner()), Err(Errno::EIO));
    assert_eq!(
        rig.backend.attempts.load(Ordering::SeqCst),
        3,
        "whole, then two halves"
    );
    assert_eq!(rig.fs.failed_commits(), 40);
}

#[test]
fn a_file_still_open_is_not_committed_by_the_window_but_by_its_own_fsync() {
    let rig = grouped(64);
    let (_, open_file) = rig
        .fs
        .create(&owner(), ROOT, b"open", 0o644, Existing::Refuse)
        .expect("create");
    rig.fs
        .write(&owner(), open_file.fh, 0, b"half")
        .expect("write");
    write_and_close(&rig, "closed", b"c");
    advance(WINDOW);
    rig.fs.tick().expect("tick");
    assert!(
        rig.backend.exists("closed"),
        "the closed file waited the window"
    );
    assert!(
        !rig.backend.exists("open"),
        "a file a program still writes is not sealed"
    );
    rig.fs.fsync(&owner(), open_file.fh).expect("fsync");
    assert_eq!(rig.backend.file("open"), Some(b"half".to_vec()));
}

#[test]
fn a_sync_of_the_mount_takes_the_files_still_open_too() {
    let rig = grouped(64);
    let (_, open_file) = rig
        .fs
        .create(&owner(), ROOT, b"open", 0o644, Existing::Refuse)
        .expect("create");
    rig.fs
        .write(&owner(), open_file.fh, 0, b"half")
        .expect("write");
    rig.fs.sync_all(&owner()).expect("sync");
    assert_eq!(rig.backend.file("open"), Some(b"half".to_vec()));
}

#[test]
fn the_window_runs_on_its_own_clock_so_a_wall_clock_set_back_does_not_stretch_it() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"a");
    WALL.with(|n| n.set(n.get() - 3_600_000_000_000));
    advance(WINDOW);
    rig.fs.tick().expect("tick");
    assert!(
        rig.backend.exists("a"),
        "the window passed on the clock that never goes back"
    );
}

#[test]
fn due_in_counts_down_to_the_commit() {
    let rig = grouped(64);
    assert_eq!(rig.fs.due_in(), None, "nothing waits");
    write_and_close(&rig, "a", b"a");
    assert_eq!(rig.fs.due_in(), Some(WINDOW));
    advance(WINDOW / 4);
    assert_eq!(rig.fs.due_in(), Some(WINDOW - WINDOW / 4));
    advance(WINDOW);
    assert_eq!(rig.fs.due_in(), Some(0));
    rig.fs.tick().expect("tick");
    assert_eq!(rig.fs.due_in(), None);
}

#[test]
fn after_a_failure_due_in_counts_to_the_new_try() {
    let rig = grouped(64);
    write_and_close(&rig, "a", b"a");
    advance(WINDOW);
    rig.backend.down.store(true, Ordering::SeqCst);
    assert_eq!(rig.fs.tick(), Err(Errno::EIO));
    assert_eq!(
        rig.fs.due_in(),
        Some(WINDOW),
        "one window until the next try"
    );
}

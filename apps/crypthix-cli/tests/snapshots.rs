//! `crypthix snapshot list`, `snapshot create` and `restore` as a process, in direct mode: the
//! output, the exit codes and what a restore leaves in the vault (E11, FS-87).
#![cfg(target_os = "linux")]

mod common;

use std::path::Path;

use common::{pass, run, text, vault};

fn put(store: &Path, name: &str, bytes: &[u8]) {
    let src = store.join("input.bin");
    std::fs::write(&src, bytes).expect("writes");
    let done = run(store, &["put", src.to_str().expect("utf8"), name], &pass());
    assert_eq!(done.code, 0, "{}", done.err);
}

fn get(store: &Path, name: &str) -> Vec<u8> {
    let out = store.join("out.bin");
    let _ = std::fs::remove_file(&out);
    let done = run(
        store,
        &["get", "--force", name, out.to_str().expect("utf8")],
        &pass(),
    );
    assert_eq!(done.code, 0, "{}", done.err);
    std::fs::read(&out).expect("reads")
}

#[test]
fn snapshot_create_list_and_restore_a_file_a_folder_and_the_whole_vault() {
    let store = vault("snapshots");
    let listed = run(&store, &["snapshot", "list"], &pass());
    assert_eq!(listed.code, 0, "{}", listed.err);
    assert_eq!(text(&listed), "no snapshots\n");
    put(&store, "d/a", b"one");
    put(&store, "d/b", b"bee");
    let made = run(&store, &["snapshot", "create"], &pass());
    assert_eq!(made.code, 0, "{}", made.err);
    assert_eq!(text(&made), "snapshot 1 of root 3\n");
    let listed = text(&run(&store, &["snapshot", "list"], &pass()));
    assert!(
        listed.starts_with("snapshot 1  root 3  20")
            && listed.trim_end().ends_with(" UTC  by hand"),
        "{listed}"
    );
    put(&store, "d/a", b"two");
    put(&store, "d/c", b"new");
    // A file, by number.
    let done = run(&store, &["restore", "d/a", "--at", "1"], &pass());
    assert_eq!(done.code, 0, "{}", done.err);
    assert!(
        text(&done).starts_with("restored d/a from snapshot 1: 1 change"),
        "{}",
        text(&done)
    );
    assert_eq!(get(&store, "d/a"), b"one");
    // Nothing to do the second time.
    let again = run(&store, &["restore", "d/a", "--at", "1"], &pass());
    assert_eq!(again.code, 0, "{}", again.err);
    assert!(
        text(&again).contains("nothing to restore"),
        "{}",
        text(&again)
    );
    // A folder, by a time long after the snapshot: the newest at or before it is number 1. The
    // file the snapshot lacks goes away.
    let folder = run(&store, &["restore", "d", "--at", "2100-01-01"], &pass());
    assert_eq!(folder.code, 0, "{}", folder.err);
    let missing = store.join("gone");
    let gone = run(
        &store,
        &["get", "d/c", missing.to_str().expect("utf8")],
        &pass(),
    );
    assert_eq!(gone.code, 1, "d/c is not in snapshot 1: {}", gone.err);
    // The whole vault: the tree as it is now is kept as a pinned snapshot first.
    put(&store, "d/b", b"changed");
    let whole = run(
        &store,
        &["restore", "--all", "--at", "@4102444800"],
        &pass(),
    );
    assert_eq!(whole.code, 0, "{}", whole.err);
    assert!(
        text(&whole).contains("pinned snapshot 2"),
        "{}",
        text(&whole)
    );
    assert_eq!(get(&store, "d/b"), b"bee");
    let listed = text(&run(&store, &["snapshot", "list"], &pass()));
    assert_eq!(listed.lines().count(), 2, "{listed}");
    assert!(
        listed.lines().nth(1).expect("line").ends_with("  pinned"),
        "{listed}"
    );
    let log = text(&run(&store, &["log", "--all"], &pass()));
    assert!(log.contains("Snapshot") && log.contains("Restore"), "{log}");
}

#[test]
fn restore_refuses_a_missing_snapshot_a_time_before_every_snapshot_and_a_bad_when() {
    let store = vault("snapshots-refused");
    put(&store, "a", b"x");
    assert_eq!(run(&store, &["snapshot", "create"], &pass()).code, 0);
    let by_number = run(&store, &["restore", "a", "--at", "9"], &pass());
    assert_eq!(by_number.code, 1, "{}", by_number.err);
    let before = run(&store, &["restore", "a", "--at", "@1"], &pass());
    assert_eq!(before.code, 1, "{}", before.err);
    for bad in [
        &["restore", "a", "--at", "soon"][..],
        &["restore", "a"],
        &["restore", "--all"],
        &["snapshot", "delete"],
    ] {
        assert_eq!(run(&store, bad, &pass()).code, 2, "{bad:?}");
    }
    let nowhere = run(&store, &["restore", "nope", "--at", "1"], &pass());
    assert_eq!(nowhere.code, 1, "{}", nowhere.err);
}

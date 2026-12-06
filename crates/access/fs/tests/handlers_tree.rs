//! The tree: directories, removal, rename, links, listings, and files that are open while the
//! tree changes under them.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::too_many_lines,
    reason = "tests"
)]

mod common;

use common::{ROOT, Rig, owner, rig};
use crypthix_fs::backend::NodeKind;
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{Existing, OpenFlags, RENAME_EXCHANGE, RENAME_NOREPLACE};

fn names(rig: &Rig, dir: &str) -> Vec<String> {
    let ino = if dir.is_empty() { ROOT } else { rig.ino(dir) };
    let fh = rig.fs.opendir(&owner(), ino).expect("opendir");
    let items = rig.fs.readdir(&owner(), fh, 0, 10_000).expect("readdir");
    rig.fs.releasedir(fh);
    items
        .into_iter()
        .map(|e| String::from_utf8(e.name).unwrap())
        .collect()
}

#[test]
fn a_listing_is_the_children_in_order_with_dot_entries_and_pages_by_cookie() {
    let rig = rig();
    for n in 0..25 {
        rig.backend.put_file(&format!("d/f{n:02}"), b"x", false);
    }
    rig.backend.put_dir("d/sub");
    let dir = rig.ino("d");
    let fh = rig.fs.opendir(&owner(), dir).expect("opendir");
    let mut all = Vec::new();
    let mut cookie = 0;
    loop {
        let page = rig.fs.readdir(&owner(), fh, cookie, 7).expect("readdir");
        assert!(page.len() <= 7);
        let Some(last) = page.last() else { break };
        cookie = last.next;
        all.extend(page);
    }
    let seen: Vec<String> = all
        .iter()
        .map(|e| String::from_utf8(e.name.clone()).unwrap())
        .collect();
    assert_eq!(&seen[..2], [".", ".."]);
    let expected: Vec<String> = (0..25)
        .map(|n| format!("f{n:02}"))
        .chain(["sub".to_owned()])
        .collect();
    assert_eq!(&seen[2..], &expected[..]);
    assert_eq!(
        all.iter().find(|e| e.name == b"sub").unwrap().kind,
        NodeKind::Dir
    );
    // Past the end there is nothing; the listing is a snapshot, so a later change does not
    // move the cookies.
    rig.backend.put_file("d/f00a", b"y", false);
    assert!(rig.fs.readdir(&owner(), fh, cookie, 7).unwrap().is_empty());
    assert_eq!(rig.fs.readdir(&owner(), fh, 0, 3).unwrap().len(), 3);
    assert_eq!(
        rig.fs.readdir(&owner(), 999, 0, 3).map(|_| ()),
        Err(Errno::EBADF)
    );
    // A file is not a directory.
    assert_eq!(
        rig.fs.opendir(&owner(), rig.ino("d/f00")).map(|_| ()),
        Err(Errno::ENOTDIR)
    );
}

#[test]
fn mkdir_and_rmdir() {
    let rig = rig();
    let who = owner();
    let entry = rig.fs.mkdir(&who, ROOT, b"d").expect("mkdir");
    assert_eq!(entry.attr.kind, NodeKind::Dir);
    assert!(rig.backend.exists("d"));
    assert_eq!(rig.backend.last_commit(), ["mkdir:d"]);
    assert_eq!(
        rig.fs.mkdir(&who, ROOT, b"d").map(|_| ()),
        Err(Errno::EEXIST)
    );
    rig.backend.put_file("d/f", b"x", false);
    assert_eq!(rig.fs.rmdir(&who, ROOT, b"d"), Err(Errno::ENOTEMPTY));
    assert_eq!(rig.fs.unlink(&who, ROOT, b"d"), Err(Errno::EISDIR));
    rig.fs.unlink(&who, entry.ino, b"f").expect("unlink");
    rig.fs.rmdir(&who, ROOT, b"d").expect("rmdir");
    assert!(!rig.backend.exists("d"));
    assert_eq!(
        rig.fs.lookup(&who, ROOT, b"d").map(|_| ()),
        Err(Errno::ENOENT)
    );
    rig.backend.put_file("file", b"x", false);
    assert_eq!(rig.fs.rmdir(&who, ROOT, b"file"), Err(Errno::ENOTDIR));
    assert_eq!(rig.fs.rmdir(&who, ROOT, b"missing"), Err(Errno::ENOENT));
    assert_eq!(rig.fs.unlink(&who, ROOT, b"missing"), Err(Errno::ENOENT));
}

#[test]
fn a_directory_is_made_in_one_that_is_only_staged_after_its_file_is_flushed() {
    let rig = rig();
    let who = owner();
    let dir = rig.fs.mkdir(&who, ROOT, b"d").expect("mkdir").ino;
    let (_, opened) = rig
        .fs
        .create(&who, dir, b"f", 0o644, Existing::Refuse)
        .expect("create");
    rig.fs.write(&who, opened.fh, 0, b"data").unwrap();
    // The directory has a child that exists only in memory: it cannot be removed.
    assert_eq!(rig.fs.rmdir(&who, ROOT, b"d"), Err(Errno::ENOTEMPTY));
    rig.fs.release(opened.fh).unwrap();
    assert_eq!(rig.backend.file("d/f").unwrap(), b"data");
}

#[test]
fn unlink_removes_and_a_file_that_was_never_flushed_never_reaches_the_vault() {
    let rig = rig();
    let who = owner();
    rig.backend.put_file("f", b"x", false);
    rig.fs.unlink(&who, ROOT, b"f").expect("unlink");
    assert_eq!(rig.backend.last_commit(), ["remove:f"]);
    assert!(!rig.backend.exists("f"));
    let commits = rig.backend.commit_count();
    let (_, opened) = rig
        .fs
        .create(&who, ROOT, b"tmp", 0o644, Existing::Refuse)
        .expect("create");
    rig.fs.write(&who, opened.fh, 0, b"scratch").unwrap();
    rig.fs.unlink(&who, ROOT, b"tmp").expect("unlink");
    assert_eq!(
        rig.fs.lookup(&who, ROOT, b"tmp").map(|_| ()),
        Err(Errno::ENOENT)
    );
    // The descriptor still works, and closing it does not bring the file back.
    assert_eq!(
        rig.fs.read(&who, opened.fh, 0, 10).unwrap().as_slice(),
        b"scratch"
    );
    rig.fs.release(opened.fh).unwrap();
    assert!(!rig.backend.exists("tmp"));
    assert_eq!(rig.backend.commit_count(), commits);
}

#[test]
fn an_open_file_that_is_unlinked_stays_readable_and_writable_and_is_not_recreated() {
    let rig = rig();
    let who = owner();
    rig.backend.put_file("f", b"contents here", false);
    let fh = rig.open("f", true);
    rig.fs.unlink(&who, ROOT, b"f").expect("unlink");
    assert!(!rig.backend.exists("f"));
    assert_eq!(rig.fs.read(&who, fh, 0, 8).unwrap().as_slice(), b"contents");
    rig.fs.write(&who, fh, 0, b"CONTENTS").unwrap();
    assert_eq!(
        rig.fs.read(&who, fh, 0, 13).unwrap().as_slice(),
        b"CONTENTS here"
    );
    rig.fs.flush(&who, fh).unwrap();
    rig.fs.release(fh).unwrap();
    assert!(!rig.backend.exists("f"), "the removed path stays removed");
}

#[test]
fn rename_moves_a_file_and_replaces_one_in_the_same_commit() {
    let rig = rig();
    let who = owner();
    rig.backend.put_file("a", b"AAA", false);
    rig.backend.put_file("b", b"BBB", false);
    rig.backend.put_dir("d");
    rig.fs
        .rename(&who, ROOT, b"a", rig.ino("d"), b"a2", 0)
        .expect("rename");
    assert_eq!(rig.backend.last_commit(), ["rename:a:d/a2"]);
    assert_eq!(rig.backend.file("d/a2").unwrap(), b"AAA");
    assert!(!rig.backend.exists("a"));
    // Over an existing file: the old one goes and the new one arrives in one commit.
    let before = rig.backend.commit_count();
    rig.fs
        .rename(&who, rig.ino("d"), b"a2", ROOT, b"b", 0)
        .expect("replace");
    assert_eq!(rig.backend.commit_count(), before + 1);
    assert_eq!(rig.backend.last_commit(), ["remove:b", "rename:d/a2:b"]);
    assert_eq!(rig.backend.file("b").unwrap(), b"AAA");
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"missing", ROOT, b"x", 0),
        Err(Errno::ENOENT)
    );
}

#[test]
fn rename_flags_and_directory_targets() {
    let rig = rig();
    let who = owner();
    rig.backend.put_file("a", b"A", false);
    rig.backend.put_file("b", b"B", false);
    rig.backend.put_file("full/x", b"X", false);
    rig.backend.put_dir("empty");
    rig.backend.put_dir("dir");
    assert_eq!(
        rig.fs
            .rename(&who, ROOT, b"a", ROOT, b"b", RENAME_NOREPLACE),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"a", ROOT, b"b", RENAME_EXCHANGE),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"a", ROOT, b"b", 4),
        Err(Errno::EINVAL)
    );
    assert_eq!(rig.backend.file("b").unwrap(), b"B");
    // A directory over a non-empty one is refused; over an empty one it replaces it.
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"dir", ROOT, b"full", 0),
        Err(Errno::ENOTEMPTY)
    );
    rig.fs
        .rename(&who, ROOT, b"dir", ROOT, b"empty", 0)
        .expect("over an empty directory");
    assert!(rig.backend.exists("empty") && !rig.backend.exists("dir"));
    // A file over a directory and a directory over a file are refused.
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"a", ROOT, b"empty", 0),
        Err(Errno::EISDIR)
    );
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"empty", ROOT, b"a", 0),
        Err(Errno::ENOTDIR)
    );
    // Into itself.
    rig.backend.put_dir("p/q");
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"p", rig.ino("p"), b"inside", 0),
        Err(Errno::EINVAL)
    );
    // To itself is nothing.
    rig.fs
        .rename(&who, ROOT, b"a", ROOT, b"a", 0)
        .expect("same name");
    assert_eq!(rig.backend.file("a").unwrap(), b"A");
}

#[test]
fn renaming_a_directory_moves_what_is_open_and_known_below_it() {
    let rig = rig();
    let who = owner();
    rig.backend.put_file("old/sub/f", b"deep content", false);
    let fh = rig.open("old/sub/f", false);
    let f = rig.ino("old/sub/f");
    rig.fs
        .rename(&who, ROOT, b"old", ROOT, b"new", 0)
        .expect("rename");
    assert_eq!(rig.backend.file("new/sub/f").unwrap(), b"deep content");
    // The open handle and the inode follow the new path.
    assert_eq!(rig.fs.read(&who, fh, 0, 4).unwrap().as_slice(), b"deep");
    assert_eq!(rig.fs.getattr(&who, f).unwrap().size, 12);
    assert_eq!(
        rig.fs.lookup(&who, ROOT, b"old").map(|_| ()),
        Err(Errno::ENOENT)
    );
    assert_eq!(rig.ino("new/sub/f"), f);
}

#[test]
fn a_rename_takes_the_unflushed_content_below_it_in_the_same_commit() {
    let rig = rig();
    let who = owner();
    rig.backend.put_file("d/f", b"old", false);
    let fh = rig.open("d/f", true);
    rig.fs.write(&who, fh, 0, b"NEW").unwrap();
    let before = rig.backend.commit_count();
    rig.fs
        .rename(&who, ROOT, b"d", ROOT, b"e", 0)
        .expect("rename");
    assert_eq!(
        rig.backend.commit_count(),
        before + 1,
        "one commit, so one root"
    );
    assert_eq!(
        rig.backend.last_commit()[0],
        format!("put:d/f:ordinary:640:{}:3", common::NOW)
    );
    assert_eq!(rig.backend.last_commit()[1], "rename:d:e");
    assert_eq!(rig.backend.file("e/f").unwrap(), b"NEW");
    rig.fs.release(fh).unwrap();
    assert_eq!(
        rig.backend.commit_count(),
        before + 1,
        "nothing is left to commit"
    );
    // A failed commit changes nothing, in the vault or in the handlers.
    let rig = common::rig();
    rig.backend.put_file("d/f", b"old", false);
    let fh = rig.open("d/f", true);
    rig.fs.write(&who, fh, 0, b"NEW").unwrap();
    rig.backend
        .fail_next
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"d", ROOT, b"e", 0),
        Err(Errno::EIO)
    );
    assert!(rig.backend.exists("d/f") && !rig.backend.exists("e/f"));
    assert_eq!(rig.fs.read(&who, fh, 0, 3).unwrap().as_slice(), b"NEW");
    rig.fs
        .rename(&who, ROOT, b"d", ROOT, b"e", 0)
        .expect("the retry");
    assert_eq!(rig.backend.file("e/f").unwrap(), b"NEW");
}

#[test]
fn renaming_over_an_open_file_leaves_the_open_one_readable() {
    let rig = rig();
    let who = owner();
    rig.backend.put_file("target", b"the old target", false);
    rig.backend.put_file("src", b"source", false);
    let fh = rig.open("target", false);
    rig.fs
        .rename(&who, ROOT, b"src", ROOT, b"target", 0)
        .expect("rename");
    assert_eq!(rig.backend.file("target").unwrap(), b"source");
    assert_eq!(
        rig.fs.read(&who, fh, 0, 100).unwrap().as_slice(),
        b"the old target"
    );
    rig.fs.release(fh).unwrap();
    assert_eq!(rig.backend.file("target").unwrap(), b"source");
}

#[test]
fn a_new_file_that_is_renamed_before_its_flush_lands_under_its_new_name() {
    let rig = rig();
    let who = owner();
    let (_, opened) = rig
        .fs
        .create(&who, ROOT, b"file.tmp", 0o644, Existing::Refuse)
        .expect("create");
    rig.fs.write(&who, opened.fh, 0, b"payload").unwrap();
    rig.fs
        .rename(&who, ROOT, b"file.tmp", ROOT, b"file", 0)
        .expect("rename");
    assert_eq!(rig.backend.file("file").unwrap(), b"payload");
    assert!(!rig.backend.exists("file.tmp"));
    rig.fs.release(opened.fh).unwrap();
    assert_eq!(rig.backend.file("file").unwrap(), b"payload");
}

#[test]
fn links_are_made_read_and_never_followed() {
    let rig = rig();
    let who = owner();
    let entry = rig
        .fs
        .symlink(&who, ROOT, b"l", b"../../etc/target")
        .expect("symlink");
    assert_eq!(entry.attr.kind, NodeKind::Symlink);
    assert_eq!(entry.attr.size, 16);
    assert_eq!(
        rig.fs.readlink(&who, entry.ino).unwrap(),
        b"../../etc/target"
    );
    assert_eq!(
        rig.fs.symlink(&who, ROOT, b"l", b"x").map(|_| ()),
        Err(Errno::EEXIST)
    );
    rig.backend.put_file("f", b"x", false);
    assert_eq!(rig.fs.readlink(&who, rig.ino("f")), Err(Errno::EINVAL));
    assert_eq!(
        rig.fs
            .open(&who, entry.ino, OpenFlags::default())
            .map(|_| ()),
        Err(Errno::EINVAL)
    );
    rig.fs.unlink(&who, ROOT, b"l").expect("unlink a link");
}

#[test]
fn names_that_look_alike_are_different_entries() {
    let rig = rig();
    rig.backend.put_file("a-x", b"1", false);
    rig.backend.put_file("a.b", b"2", false);
    rig.backend.put_file("a/c", b"3", false);
    assert_eq!(names(&rig, ""), [".", "..", "a", "a-x", "a.b"]);
    assert_eq!(names(&rig, "a"), [".", "..", "c"]);
}

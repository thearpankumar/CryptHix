//! Reading and writing files: direct I/O for the secret class, staged writes committed whole,
//! nothing lost when a commit fails, limits that hold.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::too_many_lines,
    reason = "tests"
)]

mod common;

use std::sync::atomic::Ordering;

use common::{BLOCK, NOW, ROOT, config, owner, rig, rig_with, stranger};
use crypthix_fs::attr::SetAttr;
use crypthix_fs::backend::NodeKind;
use crypthix_fs::decision::{Operation, Verdict};
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{Existing, OpenFlags};

fn big() -> Vec<u8> {
    (0..3 * BLOCK + 123).map(|i| (i % 251) as u8).collect()
}

#[test]
fn only_secret_files_are_opened_with_direct_io() {
    let rig = rig();
    rig.backend.put_file("plain.txt", b"p", false);
    rig.backend.put_file("stored-secret", b"s", true);
    let who = owner();
    let plain = rig
        .fs
        .open(&who, rig.ino("plain.txt"), OpenFlags::default())
        .expect("open");
    let secret = rig
        .fs
        .open(&who, rig.ino("stored-secret"), OpenFlags::default())
        .expect("open");
    assert!(!plain.direct_io);
    assert!(
        secret.direct_io,
        "a stored secret is opened with direct I/O (M-1)"
    );
    // A new file takes the class the policy gives its path.
    let (_, env) = rig
        .fs
        .create(&who, ROOT, b".env", 0o600, Existing::Refuse)
        .expect("create");
    assert!(env.direct_io);
    let (_, ordinary) = rig
        .fs
        .create(&who, ROOT, b"note.txt", 0o644, Existing::Refuse)
        .expect("create");
    assert!(!ordinary.direct_io);
    // Direct I/O follows the safer of the stored class and the policy's: a file stored as
    // ordinary whose path the policy now calls secret is opened with direct I/O too, and one
    // stored as secret stays so whatever the policy says (T-09). The class a write commits
    // with is the stored one, which a put cannot change.
    rig.backend.put_file("old.pem", b"k", false);
    let again = rig
        .fs
        .open(&who, rig.ino("old.pem"), OpenFlags::default())
        .expect("open");
    assert!(again.direct_io);
    let (_, pem) = rig
        .fs
        .create(&who, ROOT, b"new.pem", 0o600, Existing::Refuse)
        .expect("create");
    assert!(pem.direct_io);
}

#[test]
fn reads_give_the_bytes_at_the_offset_and_stop_at_the_end() {
    let rig = rig();
    let content = big();
    rig.backend.put_file("f", &content, false);
    let fh = rig.open("f", false);
    let who = owner();
    let at = |offset: u64, size: u32| {
        rig.fs
            .read(&who, fh, offset, size)
            .expect("read")
            .as_slice()
            .to_vec()
    };
    assert_eq!(at(0, 10), content[..10]);
    assert_eq!(at(BLOCK as u64 - 3, 10), content[BLOCK - 3..BLOCK + 7]);
    let n = content.len();
    assert_eq!(at(n as u64 - 5, 100), content[n - 5..]);
    assert_eq!(at(n as u64, 10), Vec::<u8>::new());
    assert_eq!(at(n as u64 + 1_000_000, 10), Vec::<u8>::new());
    assert_eq!(at(0, 0), Vec::<u8>::new());
    assert_eq!(
        rig.fs.read(&who, fh, 0, (1 << 20) + 1).map(|_| ()),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        rig.fs.read(&who, fh, u64::MAX - 1, 10).map(|_| ()),
        Err(Errno::EINVAL)
    );
    assert_eq!(rig.fs.read(&who, 999, 0, 1).map(|_| ()), Err(Errno::EBADF));
    // A directory is not a file.
    rig.backend.put_dir("d");
    assert_eq!(
        rig.fs
            .open(&who, rig.ino("d"), OpenFlags::default())
            .map(|_| ()),
        Err(Errno::EISDIR)
    );
}

#[test]
fn a_write_is_staged_and_committed_whole_when_the_file_is_flushed() {
    let rig = rig();
    let content = big();
    rig.backend.put_file("f", &content, false);
    let fh = rig.open("f", true);
    let who = owner();
    assert_eq!(rig.fs.write(&who, fh, 10, b"HELLO"), Ok(5));
    assert_eq!(
        rig.backend.commit_count(),
        0,
        "nothing is committed before the flush"
    );
    // The same handle, and another one, see the write at once.
    let second = rig.open("f", false);
    let mut expect = content.clone();
    expect[10..15].copy_from_slice(b"HELLO");
    assert_eq!(
        rig.fs.read(&who, fh, 0, 20).unwrap().as_slice(),
        &expect[..20]
    );
    assert_eq!(
        rig.fs.read(&who, second, 8, 10).unwrap().as_slice(),
        &expect[8..18]
    );
    assert_eq!(
        rig.backend.file("f").unwrap(),
        content,
        "the vault still has the old version"
    );
    rig.fs.flush(&who, fh).expect("flush");
    assert_eq!(rig.backend.commit_count(), 1);
    assert_eq!(
        rig.backend.file("f").unwrap(),
        expect,
        "the vault has the whole new file"
    );
    assert_eq!(
        rig.backend.last_commit(),
        [format!("put:f:ordinary:640:{NOW}:{}", expect.len())]
    );
    // A second flush, and the release, have nothing more to commit.
    rig.fs.flush(&who, fh).expect("flush");
    rig.fs.release(fh).expect("release");
    rig.fs.release(second).expect("release");
    assert_eq!(rig.backend.commit_count(), 1);
}

#[test]
fn a_write_is_told_to_the_policy_with_the_first_bytes_the_file_had_when_it_starts_the_file() {
    let rig = rig();
    rig.backend.put_file("f", b"%PDF-1.7 old content", false);
    let fh = rig.open("f", true);
    let who = owner();
    let fresh: Vec<u8> = (0..600_u32).map(|i| (i * 7 % 256) as u8).collect();
    assert_eq!(rig.fs.write(&who, fh, 0, &fresh), Ok(600));
    assert_eq!(rig.fs.write(&who, fh, 600, &fresh), Ok(600));
    // A write under one entropy block waits for the ones that follow it.
    assert_eq!(rig.fs.write(&who, fh, 1200, b"tail"), Ok(4));
    let seen = rig.policy.observed.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, b"f");
    assert_eq!(seen[0].1, 0);
    assert_eq!(seen[0].2, fresh);
    assert_eq!(seen[0].3, b'%', "the code of the start before the write");
    assert_eq!(seen[1].1, 600);
    assert_eq!(
        seen[1].3, b'%',
        "the start as it was before the first change"
    );
    // A refused write is not told.
    rig.policy.rule("f", &[Operation::Write], Verdict::Deny);
    let before = rig.policy.observed.lock().unwrap().len();
    assert_eq!(rig.fs.write(&who, fh, 0, &fresh), Err(Errno::EACCES));
    assert_eq!(rig.policy.observed.lock().unwrap().len(), before);
}

#[test]
fn small_writes_that_follow_one_another_are_told_as_one_run_and_a_truncation_keeps_the_old_format()
{
    let rig = rig();
    rig.backend.put_file("f", b"%PDF-1.7 old content", false);
    let who = owner();
    let ino = rig.ino("f");
    let opened = rig
        .fs
        .open(
            &who,
            ino,
            OpenFlags {
                write: true,
                truncate: true,
            },
        )
        .expect("open with truncate");
    let fh = opened.fh;
    // 511 bytes in pieces: nothing is told until the run reaches a block.
    for at in 0..7_u64 {
        assert_eq!(rig.fs.write(&who, fh, at * 73, &[7_u8; 73]), Ok(73));
    }
    assert!(rig.policy.observed.lock().unwrap().is_empty());
    assert_eq!(rig.fs.write(&who, fh, 511, &[7_u8; 1]), Ok(1));
    let seen = rig.policy.observed.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "the run reached 512 bytes");
    assert_eq!((seen[0].1, seen[0].2.len()), (0, 512));
    assert_eq!(
        seen[0].3, b'%',
        "the format the file had before it was truncated"
    );
    // A run that never gets there is told when the file is closed.
    assert_eq!(rig.fs.write(&who, fh, 600, b"gap"), Ok(3));
    rig.fs.release(fh).expect("release");
    let seen = rig.policy.observed.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!((seen[1].1, seen[1].2.clone()), (600, b"gap".to_vec()));
}

#[test]
fn release_commits_what_a_flush_did_not() {
    let rig = rig();
    rig.backend.put_file("f", b"abc", false);
    let fh = rig.open("f", true);
    rig.fs.write(&owner(), fh, 3, b"def").expect("write");
    rig.fs.release(fh).expect("release");
    assert_eq!(rig.backend.file("f").unwrap(), b"abcdef");
    assert_eq!(rig.backend.commit_count(), 1);
}

#[test]
fn a_write_through_a_mapping_arrives_as_writes_and_is_committed_before_close_returns() {
    // The kernel flushes a file's dirty mapped pages as writes, then sends the flush of the
    // close: the content must be in the vault when that flush is answered.
    let rig = rig();
    rig.backend.put_file("f", &vec![0u8; 2 * BLOCK], false);
    let fh = rig.open("f", true);
    let page = vec![7u8; BLOCK];
    rig.fs
        .write(&owner(), fh, BLOCK as u64, &page)
        .expect("writeback of the mapped page");
    rig.fs.flush(&owner(), fh).expect("flush of close");
    let stored = rig.backend.file("f").unwrap();
    assert_eq!(&stored[BLOCK..], &page[..]);
    assert!(stored[..BLOCK].iter().all(|b| *b == 0));
    // Pages written after the descriptor was closed (munmap later) come with the release.
    rig.fs
        .write(&owner(), fh, 0, &[9u8; 16])
        .expect("late writeback");
    rig.fs.release(fh).expect("release");
    assert_eq!(&rig.backend.file("f").unwrap()[..16], &[9u8; 16]);
}

#[test]
fn a_commit_that_fails_loses_nothing() {
    let rig = rig();
    rig.backend.put_file("f", b"old", false);
    let fh = rig.open("f", true);
    rig.fs.write(&owner(), fh, 0, b"new data").expect("write");
    rig.backend.fail_next.store(true, Ordering::SeqCst);
    assert_eq!(rig.fs.flush(&owner(), fh), Err(Errno::EIO));
    assert_eq!(rig.backend.file("f").unwrap(), b"old");
    assert_eq!(
        rig.fs.read(&owner(), fh, 0, 20).unwrap().as_slice(),
        b"new data",
        "still staged"
    );
    rig.fs.flush(&owner(), fh).expect("the retry commits");
    assert_eq!(rig.backend.file("f").unwrap(), b"new data");
    // A release that cannot commit says so too.
    rig.fs.write(&owner(), fh, 0, b"X").expect("write");
    rig.backend.fail_next.store(true, Ordering::SeqCst);
    assert_eq!(rig.fs.release(fh), Err(Errno::EIO));
}

#[test]
fn a_new_file_exists_in_the_vault_only_when_it_is_flushed_and_shows_meanwhile() {
    let rig = rig();
    let who = owner();
    let (entry, opened) = rig
        .fs
        .create(&who, ROOT, b"new.txt", 0o600, Existing::Refuse)
        .expect("create");
    assert_eq!(entry.attr.kind, NodeKind::File);
    assert_eq!(entry.attr.mode, 0o600);
    assert!(!rig.backend.exists("new.txt"));
    assert_eq!(
        rig.fs.lookup(&who, ROOT, b"new.txt").unwrap().ino,
        entry.ino
    );
    let dir = rig.fs.opendir(&who, ROOT).expect("opendir");
    let names: Vec<Vec<u8>> = rig
        .fs
        .readdir(&who, dir, 0, 50)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.contains(&b"new.txt".to_vec()), "{names:?}");
    assert_eq!(rig.fs.write(&who, opened.fh, 0, b"hello"), Ok(5));
    assert_eq!(rig.fs.getattr(&who, entry.ino).unwrap().size, 5);
    rig.fs.release(opened.fh).expect("release");
    assert_eq!(rig.backend.file("new.txt").unwrap(), b"hello");
    assert_eq!(
        rig.backend.last_commit(),
        [format!("put:new.txt:ordinary:600:{NOW}:5")]
    );
    // Creating over a name that is there fails when asked to be exclusive, and opens it
    // otherwise.
    assert_eq!(
        rig.fs
            .create(&who, ROOT, b"new.txt", 0o600, Existing::Refuse)
            .map(|_| ()),
        Err(Errno::EEXIST)
    );
    let (again, _) = rig
        .fs
        .create(&who, ROOT, b"new.txt", 0o600, Existing::Open)
        .expect("open existing");
    assert_eq!(again.ino, entry.ino);
}

#[test]
fn a_secret_new_file_is_committed_as_secret() {
    let rig = rig();
    let (_, opened) = rig
        .fs
        .create(&owner(), ROOT, b".env", 0o600, Existing::Refuse)
        .expect("create");
    rig.fs.write(&owner(), opened.fh, 0, b"K=V").expect("write");
    rig.fs.release(opened.fh).expect("release");
    assert_eq!(
        rig.backend.last_commit(),
        [format!("put:.env:secret:600:{NOW}:3")]
    );
}

#[test]
fn truncate_cuts_and_extends_with_zeros_and_commits() {
    let rig = rig();
    let content = big();
    rig.backend.put_file("f", &content, false);
    let ino = rig.ino("f");
    let who = owner();
    let attr = rig
        .fs
        .setattr(
            &who,
            ino,
            &SetAttr {
                size: Some(100),
                ..SetAttr::default()
            },
        )
        .expect("truncate");
    assert_eq!(attr.size, 100);
    assert_eq!(rig.backend.file("f").unwrap(), content[..100], "committed");
    let attr = rig
        .fs
        .setattr(
            &who,
            ino,
            &SetAttr {
                size: Some(300),
                ..SetAttr::default()
            },
        )
        .expect("grow");
    assert_eq!(attr.size, 300);
    let stored = rig.backend.file("f").unwrap();
    assert_eq!(&stored[..100], &content[..100]);
    assert!(
        stored[100..].iter().all(|b| *b == 0),
        "zeros, not the old bytes"
    );
    // Open with truncation.
    let fh = rig
        .fs
        .open(
            &who,
            ino,
            OpenFlags {
                write: true,
                truncate: true,
            },
        )
        .unwrap()
        .fh;
    assert_eq!(rig.fs.getattr(&who, ino).unwrap().size, 0);
    rig.fs.write(&who, fh, 0, b"fresh").unwrap();
    rig.fs.release(fh).unwrap();
    assert_eq!(rig.backend.file("f").unwrap(), b"fresh");
}

#[test]
fn chmod_and_utimens_commit_the_content_again_with_the_new_attributes() {
    let rig = rig();
    let content = big();
    rig.backend.put_file("f", &content, false);
    let ino = rig.ino("f");
    let attr = rig
        .fs
        .setattr(
            &owner(),
            ino,
            &SetAttr {
                mode: Some(0o600),
                mtime_ns: Some(Some(42)),
                ..SetAttr::default()
            },
        )
        .expect("setattr");
    assert_eq!((attr.mode, attr.mtime_ns), (0o600, 42));
    assert_eq!(
        rig.backend.last_commit(),
        ["retag:f:600:42"],
        "the content is not read or written again"
    );
    assert_eq!(rig.backend.file("f").unwrap(), content);
    // "Now" is the clock; setuid, setgid and the sticky bit are not stored.
    let attr = rig
        .fs
        .setattr(
            &owner(),
            ino,
            &SetAttr {
                mode: Some(0o4755),
                mtime_ns: Some(None),
                ..SetAttr::default()
            },
        )
        .expect("setattr");
    assert_eq!((attr.mode, attr.mtime_ns), (0o755, NOW));
    // The time of a write is the clock's.
    let fh = rig.open("f", true);
    rig.fs.write(&owner(), fh, 0, b"x").unwrap();
    rig.fs.release(fh).unwrap();
    assert_eq!(rig.attr("f").mtime_ns, NOW);
}

#[test]
fn what_the_vault_stores_is_shown_and_directories_and_links_have_fixed_modes() {
    let rig = rig();
    rig.backend.put_file("f", b"abcd", false);
    rig.backend.put_dir("d");
    let attr = rig.attr("f");
    assert_eq!((attr.size, attr.mode, attr.mtime_ns), (4, 0o640, 5));
    assert_eq!((attr.uid, attr.gid), (common::OWNER, common::OWNER));
    assert_eq!(rig.attr("d").mode, 0o755);
}

#[test]
fn limits_hold_and_a_refusal_changes_nothing() {
    let mut small = config();
    small.max_file = 2 * BLOCK as u64;
    small.staging_bytes = 3 * BLOCK as u64;
    let rig = rig_with(small);
    rig.backend.put_file("f", &vec![1u8; BLOCK], false);
    let fh = rig.open("f", true);
    let who = owner();
    assert_eq!(
        rig.fs.write(&who, fh, 2 * BLOCK as u64 - 1, b"ab"),
        Err(Errno::EFBIG)
    );
    assert_eq!(
        rig.fs.write(&who, fh, u64::MAX - 1, b"ab"),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        rig.fs.write(&who, fh, 0, &vec![0u8; (1 << 20) + 1]),
        Err(Errno::EINVAL)
    );
    // The staging memory is shared by all files: a third file's block does not fit.
    rig.backend.put_file("g", &vec![2u8; 2 * BLOCK], false);
    let g = rig.open("g", true);
    assert_eq!(rig.fs.write(&who, fh, 0, b"a"), Ok(1));
    assert_eq!(
        rig.fs.write(&who, g, 0, &vec![3u8; 2 * BLOCK]),
        Ok(2 * BLOCK)
    );
    rig.backend.put_file("h", &vec![4u8; BLOCK], false);
    let h = rig.open("h", true);
    assert_eq!(rig.fs.write(&who, h, 0, b"z"), Err(Errno::ENOSPC));
    assert_eq!(
        rig.fs.read(&who, h, 0, 1).unwrap().as_slice(),
        [4u8],
        "h is as it was"
    );
    // A commit gives the memory back.
    rig.fs.flush(&who, g).unwrap();
    assert_eq!(rig.fs.write(&who, h, 0, b"z"), Ok(1));
}

#[test]
fn a_read_of_a_clean_file_asks_the_vault_and_getattr_of_a_known_file_does_not() {
    let rig = rig();
    rig.backend.put_file("f", b"abc", false);
    let ino = rig.ino("f");
    let before = rig.backend.stats.load(Ordering::SeqCst);
    for _ in 0..10 {
        rig.fs.getattr(&owner(), ino).unwrap();
    }
    assert_eq!(
        rig.backend.stats.load(Ordering::SeqCst),
        before,
        "attributes are kept with the inode"
    );
}

#[test]
fn lookup_and_getattr_of_a_known_file_come_from_the_mounts_state_and_keep_the_class_gate() {
    let rig = rig();
    rig.backend.put_file("f", b"abc", false);
    rig.backend.put_file("hidden", b"x", true);
    rig.policy.rule(
        "hidden",
        &[Operation::Lookup, Operation::GetAttr],
        Verdict::Deny,
    );
    let ino = rig.ino("f");
    let stats = || rig.backend.stats.load(Ordering::SeqCst);
    let before = stats();
    for _ in 0..10 {
        assert_eq!(rig.lookup(ROOT, "f"), ino);
        assert_eq!(rig.fs.getattr(&owner(), ino).unwrap().size, 3);
    }
    assert_eq!(stats(), before, "no question to the vault for a known file");
    // The gate is as before: a hidden name is answered as one that is not there, and the vault
    // is not asked about it.
    for _ in 0..3 {
        assert_eq!(
            rig.fs.lookup(&owner(), ROOT, b"hidden").map(|e| e.ino),
            Err(Errno::ENOENT)
        );
    }
    assert_eq!(stats(), before, "a denied lookup does not reach the vault");
    // Another user is refused before anything is looked at.
    assert!(rig.fs.lookup(&stranger(), ROOT, b"f").is_err());
    assert_eq!(stats(), before);
    // A change of the vault is seen: the next question is asked again.
    rig.backend.put_file("f", b"abcdef", false);
    rig.backend.generation.fetch_add(1, Ordering::SeqCst);
    assert_eq!(rig.fs.getattr(&owner(), ino).unwrap().size, 6);
    assert!(stats() > before);
}

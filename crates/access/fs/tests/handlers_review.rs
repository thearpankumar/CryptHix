//! What a review of the mount found, one test each: a listing is asked again for each page, a
//! path hidden from lookups is hidden from every request that names it, a rename cannot carry an
//! entry out of the reach of the rules or into the secret class, and the kernel's own requests
//! (write-back) are the opener's (M-1, M-23, T-02, T-03, T-09, T-65).

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "tests"
)]

mod common;

use common::{BLOCK, ROOT, Rig, config, owner, rig, rig_with};
use crypthix_fs::attr::SetAttr;
use crypthix_fs::decision::{Caller, Operation, Verdict};
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{Existing, OpenFlags};

fn names(rig: &Rig, dh: u64, who: &Caller) -> Vec<Vec<u8>> {
    rig.fs
        .readdir(who, dh, 0, 100)
        .expect("readdir")
        .into_iter()
        .map(|e| e.name)
        .collect()
}

#[test]
fn a_listing_is_asked_again_for_every_page_and_follows_the_policy_of_that_moment() {
    let rig = rig();
    rig.backend.put_file("docs/a.txt", b"a", false);
    rig.backend.put_file("docs/b.txt", b"b", false);
    let dir = rig.ino("docs");
    let who = owner();
    let dh = rig.fs.opendir(&who, dir).expect("opendir");
    let before = names(&rig, dh, &who);
    assert!(before.contains(&b"a.txt".to_vec()) && before.contains(&b"b.txt".to_vec()));
    // The policy changes after the directory was opened: the open handle shows what the policy
    // allows now, and a denied directory shows nothing.
    rig.policy
        .rule("docs/b.txt", &[Operation::List], Verdict::Deny);
    let after = names(&rig, dh, &who);
    assert!(after.contains(&b"a.txt".to_vec()));
    assert!(!after.contains(&b"b.txt".to_vec()), "{after:?}");
    rig.policy.clear_log();
    rig.fs.readdir(&who, dh, 0, 100).unwrap();
    assert!(
        rig.policy
            .asked()
            .contains(&("docs".to_owned(), Operation::List)),
        "the directory itself is asked"
    );
    let other = Rig {
        policy: rig.policy.clone(),
        ..rig
    };
    other.policy.rule("docs", &[Operation::List], Verdict::Deny);
    assert_eq!(
        other.fs.readdir(&who, dh, 0, 100).map(|_| ()),
        Err(Errno::EACCES),
        "a directory descriptor does not outlive the rule"
    );
}

#[test]
fn a_path_hidden_from_lookups_gets_one_answer_whether_or_not_it_exists() {
    let rig = rig();
    rig.backend.put_file("v/x", b"secret", false);
    rig.backend.put_dir("v/xd");
    rig.backend.put_file("v/elsewhere", b"", false);
    let dir = rig.ino("v");
    rig.policy.rule("v/x", &[Operation::Lookup], Verdict::Deny);
    rig.policy.rule("v/xd", &[Operation::Lookup], Verdict::Deny);
    rig.policy
        .rule("v/ghost", &[Operation::Lookup], Verdict::Deny);
    rig.policy
        .rule("v/ghostd", &[Operation::Lookup], Verdict::Deny);
    let who = owner();
    let fs = &rig.fs;
    // A file that is there and one that is not.
    for (there, missing) in [("x", "ghost"), ("xd", "ghostd")] {
        let (there, missing) = (there.as_bytes(), missing.as_bytes());
        assert_eq!(
            fs.create(&who, dir, there, 0o600, Existing::Refuse)
                .map(|_| ()),
            fs.create(&who, dir, missing, 0o600, Existing::Refuse)
                .map(|_| ()),
            "create with O_EXCL"
        );
        assert_eq!(
            fs.create(&who, dir, there, 0o600, Existing::Open)
                .map(|_| ()),
            fs.create(&who, dir, missing, 0o600, Existing::Open)
                .map(|_| ()),
            "create"
        );
        assert_eq!(
            fs.mkdir(&who, dir, there).map(|_| ()),
            fs.mkdir(&who, dir, missing).map(|_| ()),
            "mkdir"
        );
        assert_eq!(
            fs.symlink(&who, dir, there, b"t").map(|_| ()),
            fs.symlink(&who, dir, missing, b"t").map(|_| ()),
            "symlink"
        );
        assert_eq!(
            fs.unlink(&who, dir, there),
            fs.unlink(&who, dir, missing),
            "unlink"
        );
        assert_eq!(
            fs.rmdir(&who, dir, there),
            fs.rmdir(&who, dir, missing),
            "rmdir"
        );
        assert_eq!(
            fs.rename(&who, dir, b"elsewhere", dir, there, 0),
            fs.rename(&who, dir, b"elsewhere", dir, missing, 0),
            "rename onto it"
        );
        assert_eq!(
            fs.rename(&who, dir, there, dir, b"free", 0),
            fs.rename(&who, dir, missing, dir, b"free", 0),
            "rename from it"
        );
    }
    // Nothing of the hidden entries changed.
    assert_eq!(rig.backend.file("v/x").unwrap(), b"secret");
    assert!(rig.backend.exists("v/xd") && rig.backend.exists("v/elsewhere"));
    assert!(!rig.backend.exists("v/ghost") && !rig.backend.exists("v/free"));
}

#[test]
fn renaming_a_folder_cannot_carry_a_file_out_of_the_rules_that_name_it() {
    let rig = rig();
    rig.backend.put_file("secrets/.env", b"TOKEN=1", true);
    rig.backend.put_file("secrets/deep/key.pem", b"k", true);
    rig.backend.put_file("secrets/plain.txt", b"p", false);
    // The rule names the file and nothing says anything of the folder.
    rig.policy
        .rule("secrets/deep/key.pem", &[Operation::Rename], Verdict::Deny);
    let who = owner();
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"secrets", ROOT, b"pub", 0),
        Err(Errno::EACCES),
        "a denied file below the folder stops the move of the folder"
    );
    assert!(rig.backend.exists("secrets/.env") && !rig.backend.exists("pub/.env"));
    // The new path is asked too.
    let rig2 = common::rig();
    rig2.backend.put_file("secrets/.env", b"TOKEN=1", true);
    rig2.policy
        .rule("pub/.env", &[Operation::Rename], Verdict::Deny);
    assert_eq!(
        rig2.fs.rename(&who, ROOT, b"secrets", ROOT, b"pub", 0),
        Err(Errno::EACCES)
    );
    // With nothing against it the folder moves, and its secret file stays secret.
    let rig3 = common::rig();
    rig3.backend.put_file("secrets/.env", b"TOKEN=1", true);
    rig3.fs
        .rename(&who, ROOT, b"secrets", ROOT, b"pub", 0)
        .unwrap();
    assert!(rig3.backend.exists("pub/.env"));
    assert!(
        rig3.fs
            .open(&who, rig3.ino("pub/.env"), OpenFlags::default())
            .unwrap()
            .direct_io,
        "still direct I/O"
    );
}

#[test]
fn a_file_that_is_not_secret_cannot_be_renamed_onto_a_secret_path() {
    let rig = rig();
    rig.backend.put_file("note.txt", b"n", false);
    rig.backend.put_file("dir/inner.pem", b"i", false);
    rig.backend.put_file("keep/.env", b"s", true);
    let who = owner();
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"note.txt", ROOT, b".env", 0),
        Err(Errno::EACCES),
        "ordinary class on a path of the secret class"
    );
    assert_eq!(
        rig.fs.rename(&who, ROOT, b"dir", ROOT, b"moved", 0),
        Err(Errno::EACCES),
        "an ordinary file below the folder that is named like a key"
    );
    assert!(rig.backend.exists("note.txt") && rig.backend.exists("dir/inner.pem"));
    // The other way is fine: a secret file keeps its class at any path.
    let keep = rig.ino("keep");
    rig.fs
        .rename(&who, keep, b".env", ROOT, b"anywhere.txt", 0)
        .unwrap();
    assert!(rig.backend.exists("anywhere.txt"));
}

#[test]
fn a_request_with_no_process_is_the_openers_and_nobody_elses() {
    let rig = rig();
    rig.backend.put_file("a.txt", b"alpha", false);
    let fh = rig.open("a.txt", true);
    let kernel = Caller::kernel();
    // Write-back of a mapped page: no process, no user. The handle was opened by the owner.
    assert_eq!(rig.fs.write(&kernel, fh, 0, b"ALPHA").unwrap(), 5);
    assert_eq!(rig.fs.read(&kernel, fh, 0, 5).unwrap().as_slice(), b"ALPHA");
    rig.fs.flush(&owner(), fh).unwrap();
    assert_eq!(rig.backend.file("a.txt").unwrap(), b"ALPHA");
    // Not a handle: nothing to bind to.
    assert_eq!(
        rig.fs.write(&kernel, 9999, 0, b"x").map(|_| ()),
        Err(Errno::EBADF)
    );
    // The policy is asked about the opener, and a rule that came later applies.
    rig.policy.clear_log();
    rig.policy.rule("a.txt", &[Operation::Write], Verdict::Deny);
    assert_eq!(
        rig.fs.write(&kernel, fh, 0, b"x").map(|_| ()),
        Err(Errno::EACCES)
    );
    assert!(
        rig.policy
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|(path, op, uid)| path == b"a.txt"
                && *op == Operation::Write
                && *uid == owner().uid),
        "asked as the opener"
    );
    // Measured in a kernel: write-back for `msync` carries the calling process and user 0.
    let msync = Caller {
        pid: 139,
        uid: 0,
        gid: 0,
    };
    assert_eq!(rig.fs.read(&msync, fh, 0, 5).unwrap().as_slice(), b"ALPHA");
    // The owner's user with process 0, and any other user with it, are still refused, and so
    // is a handle that only reads.
    let no_process = Caller { pid: 0, ..owner() };
    assert_eq!(
        rig.fs.write(&no_process, fh, 0, b"x").map(|_| ()),
        Err(Errno::EACCES)
    );
    let foreign = Caller {
        pid: 0,
        uid: owner().uid + 1,
        gid: 0,
    };
    assert_eq!(
        rig.fs.read(&foreign, fh, 0, 1).map(|_| ()),
        Err(Errno::EACCES)
    );
    let reader = rig.open("a.txt", false);
    assert_eq!(
        rig.fs.write(&kernel, reader, 0, b"x").map(|_| ()),
        Err(Errno::EBADF)
    );
}

#[test]
fn a_file_the_vault_changed_behind_the_mount_is_shown_and_read_as_it_is_now() {
    // The daemon's own `put` commits to the same vault while the mount knows the file.
    let rig = rig();
    rig.backend.put_file("f", b"abc", false);
    let ino = rig.ino("f");
    let fh = rig.open("f", false);
    assert_eq!(rig.fs.getattr(&owner(), ino).unwrap().size, 3);
    rig.backend.put_file("f", b"a much longer content", false);
    assert_eq!(rig.fs.getattr(&owner(), ino).unwrap().size, 21);
    assert_eq!(rig.fs.lookup(&owner(), ROOT, b"f").unwrap().attr.size, 21);
    assert_eq!(
        rig.fs.read(&owner(), fh, 0, 100).unwrap().as_slice(),
        b"a much longer content",
        "a read is not cut at the length that was known"
    );
    // A write builds on the new length, not the old one.
    let w = rig.open("f", true);
    rig.fs.write(&owner(), w, 0, b"A").unwrap();
    rig.fs.flush(&owner(), w).unwrap();
    assert_eq!(rig.backend.file("f").unwrap(), b"A much longer content");
    // A file removed behind the mount is not there any more.
    rig.backend.remove_for_test("f");
    assert_eq!(
        rig.fs.getattr(&owner(), ino).map(|_| ()),
        Err(Errno::ENOENT)
    );
}

#[test]
fn setattr_is_an_attribute_read_first_and_a_change_is_a_write() {
    let rig = rig();
    rig.backend.put_file("v/f", b"abc", false);
    rig.backend.put_dir("v/d");
    let (f, d) = (rig.ino("v/f"), rig.ino("v/d"));
    let who = owner();
    let chmod = SetAttr {
        mode: Some(0o600),
        ..SetAttr::default()
    };
    // A caller refused the attributes gets them from no setattr, changing or not: the entry is
    // not there for it, as with getattr.
    rig.policy.rule("v/f", &[Operation::GetAttr], Verdict::Deny);
    rig.policy.rule("v/d", &[Operation::GetAttr], Verdict::Deny);
    for ino in [f, d] {
        assert_eq!(
            rig.fs.setattr(&who, ino, &SetAttr::default()),
            Err(Errno::ENOENT)
        );
        assert_eq!(rig.fs.setattr(&who, ino, &chmod), Err(Errno::ENOENT));
    }
    assert_eq!(rig.backend.commit_count(), 0);
    // Allowed to read them and not to write: no change is a read, a change is refused.
    let rig2 = self::rig();
    rig2.backend.put_file("f", b"abc", false);
    let f = rig2.ino("f");
    rig2.policy.rule("f", &[Operation::Write], Verdict::Deny);
    assert!(rig2.fs.setattr(&who, f, &SetAttr::default()).is_ok());
    assert_eq!(rig2.fs.setattr(&who, f, &chmod), Err(Errno::EACCES));
    rig2.policy.clear_log();
    let _ = rig2.fs.setattr(&who, f, &SetAttr::default());
    assert_eq!(rig2.policy.asked(), [("f".to_owned(), Operation::GetAttr)]);
}

#[test]
fn an_orphan_whose_content_could_not_be_kept_fails_and_never_shows_its_replacement() {
    let mut small = config();
    small.staging_bytes = 2 * BLOCK as u64;
    let rig = rig_with(small);
    let who = owner();
    rig.backend.put_file("f", &vec![b'o'; 4 * BLOCK], false);
    rig.backend
        .put_file("g", b"the file that replaced it", false);
    let old = rig.ino("f");
    let fh = rig.open("f", true);
    // Too large to load into the staging budget when the rename replaces it.
    rig.fs
        .rename(&who, ROOT, b"g", ROOT, b"f", 0)
        .expect("rename");
    assert_eq!(
        rig.fs.read(&who, fh, 0, 64).map(|b| b.as_slice().to_vec()),
        Err(Errno::EIO)
    );
    assert_eq!(rig.fs.write(&who, fh, 0, b"x"), Err(Errno::EIO));
    let truncate = SetAttr {
        size: Some(1),
        ..SetAttr::default()
    };
    assert_eq!(
        rig.fs.setattr(&who, old, &truncate).map(|_| ()),
        Err(Errno::EIO)
    );
    rig.fs.release(fh).unwrap();
    assert_eq!(
        rig.backend.file("f").unwrap(),
        b"the file that replaced it",
        "the new file is untouched"
    );
}

#[test]
fn an_orphan_keeps_its_content_across_a_flush() {
    let rig = rig();
    let who = owner();
    rig.backend.put_file("f", b"what it was", false);
    rig.backend.put_file("g", b"the replacement", false);
    let fh = rig.open("f", true);
    rig.fs
        .rename(&who, ROOT, b"g", ROOT, b"f", 0)
        .expect("rename");
    rig.fs.flush(&who, fh).expect("flush");
    assert_eq!(
        rig.fs.read(&who, fh, 0, 64).unwrap().as_slice(),
        b"what it was"
    );
    rig.fs.release(fh).unwrap();
    assert_eq!(rig.backend.file("f").unwrap(), b"the replacement");
}

#[test]
fn a_mode_or_time_set_on_an_orphan_never_reaches_the_file_that_replaced_it() {
    let rig = rig();
    let who = owner();
    rig.backend.put_file("f", b"what it was", false);
    rig.backend.put_file("g", b"the replacement", false);
    let old = rig.ino("f");
    let fh = rig.open("f", false);
    rig.fs
        .rename(&who, ROOT, b"g", ROOT, b"f", 0)
        .expect("rename");
    let before = rig.backend.commit_count();
    let set = SetAttr {
        mode: Some(0o600),
        mtime_ns: Some(Some(7)),
        ..SetAttr::default()
    };
    let attr = rig.fs.setattr(&who, old, &set).expect("setattr");
    assert_eq!(
        attr.mode & 0o777,
        0o600,
        "the descriptor sees its own change"
    );
    assert_eq!(rig.backend.commit_count(), before, "nothing is committed");
    rig.fs.release(fh).unwrap();
    assert_eq!(rig.backend.commit_count(), before);
    assert_eq!(rig.backend.file("f").unwrap(), b"the replacement");
}

//! Who may ask, and what is asked of the policy: the caller's user on every request (M-15,
//! T-10), every request through the decision, lookups and listings included (M-23), names
//! checked before the vault is touched (M-29), no extended attribute ever (OQ-14).

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::too_many_lines,
    reason = "tests"
)]

mod common;

use common::{ROOT, Rig, owner, rig, stranger};
use crypthix_fs::attr::SetAttr;
use crypthix_fs::decision::{Caller, Operation, Verdict};
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{Existing, OpenFlags, RENAME_NOREPLACE};

fn populated() -> Rig {
    let rig = rig();
    rig.backend.put_file("docs/a.txt", b"alpha", false);
    rig.backend.put_file("docs/.env", b"SECRET=1", true);
    rig.backend.put_file("top.txt", b"top", false);
    rig.backend.put_dir("empty");
    rig.backend.put_file("link-target", b"x", false);
    rig
}

#[test]
fn a_foreign_user_is_refused_on_every_request_before_anything_else() {
    let rig = populated();
    let dir = rig.ino("docs");
    let file = rig.ino("docs/a.txt");
    let fh = rig.open("docs/a.txt", true);
    let dh = rig.fs.opendir(&owner(), dir).expect("opendir");
    rig.policy.clear_log();
    let calls = rig.backend.backend_calls();
    let who = stranger();
    let refused = Err(Errno::EACCES);
    assert_eq!(rig.fs.lookup(&who, ROOT, b"docs").map(|_| ()), refused);
    assert_eq!(rig.fs.getattr(&who, file).map(|_| ()), refused);
    assert_eq!(
        rig.fs
            .setattr(
                &who,
                file,
                &SetAttr {
                    mode: Some(0o600),
                    ..SetAttr::default()
                }
            )
            .map(|_| ()),
        refused
    );
    assert_eq!(rig.fs.opendir(&who, dir).map(|_| ()), refused);
    assert_eq!(rig.fs.readdir(&who, dh, 0, 10).map(|_| ()), refused);
    assert_eq!(
        rig.fs.open(&who, file, OpenFlags::default()).map(|_| ()),
        refused
    );
    assert_eq!(
        rig.fs
            .create(&who, dir, b"n", 0o600, Existing::Open)
            .map(|_| ()),
        refused
    );
    assert_eq!(rig.fs.read(&who, fh, 0, 5).map(|_| ()), refused);
    assert_eq!(rig.fs.write(&who, fh, 0, b"x").map(|_| ()), refused);
    assert_eq!(rig.fs.flush(&who, fh), refused);
    assert_eq!(rig.fs.mkdir(&who, dir, b"d").map(|_| ()), refused);
    assert_eq!(rig.fs.unlink(&who, dir, b"a.txt"), refused);
    assert_eq!(rig.fs.rmdir(&who, ROOT, b"empty"), refused);
    assert_eq!(rig.fs.rename(&who, dir, b"a.txt", ROOT, b"b", 0), refused);
    assert_eq!(rig.fs.symlink(&who, dir, b"l", b"t").map(|_| ()), refused);
    assert_eq!(rig.fs.readlink(&who, file).map(|_| ()), refused);
    assert_eq!(rig.fs.getxattr(&who, file, b"user.x").map(|_| ()), refused);
    assert_eq!(rig.fs.listxattr(&who, file).map(|_| ()), refused);
    assert_eq!(rig.fs.setxattr(&who, file, b"user.x"), refused);
    assert_eq!(rig.fs.statfs(&who).map(|_| ()), refused);
    assert!(
        rig.policy.asked().is_empty(),
        "the policy is asked only about the owner"
    );
    assert_eq!(
        rig.backend.backend_calls(),
        calls,
        "the vault was not touched"
    );
}

#[test]
fn root_and_a_caller_with_no_process_are_refused_too() {
    let rig = populated();
    let root = Caller {
        pid: 1,
        uid: 0,
        gid: 0,
    };
    assert_eq!(
        rig.fs.lookup(&root, ROOT, b"docs").map(|_| ()),
        Err(Errno::EACCES)
    );
    // A request with no process behind it (write-back, a kernel thread) is not the owner's.
    let nobody = Caller {
        pid: 0,
        uid: common::OWNER,
        gid: common::OWNER,
    };
    assert_eq!(
        rig.fs.lookup(&nobody, ROOT, b"docs").map(|_| ()),
        Err(Errno::EACCES)
    );
    assert!(rig.policy.asked().is_empty());
}

#[test]
fn every_request_that_names_a_path_asks_the_policy() {
    let rig = populated();
    let who = owner();
    let file = rig.ino("docs/a.txt");
    let dir = rig.ino("docs");
    assert!(
        rig.policy
            .asked()
            .contains(&("docs/a.txt".to_owned(), Operation::Lookup))
    );
    rig.policy.clear_log();
    rig.fs.getattr(&who, file).expect("getattr");
    assert_eq!(
        rig.policy.asked(),
        [("docs/a.txt".to_owned(), Operation::GetAttr)]
    );
    rig.policy.clear_log();
    let fh = rig
        .fs
        .open(
            &who,
            file,
            OpenFlags {
                write: true,
                truncate: false,
            },
        )
        .expect("open")
        .fh;
    assert_eq!(
        rig.policy.asked(),
        [
            ("docs/a.txt".to_owned(), Operation::Read),
            ("docs/a.txt".to_owned(), Operation::Write)
        ]
    );
    // Not only at open: each read and each write asks again.
    rig.policy.clear_log();
    rig.fs.read(&who, fh, 0, 2).expect("read");
    rig.fs.write(&who, fh, 0, b"Z").expect("write");
    assert_eq!(
        rig.policy.asked(),
        [
            ("docs/a.txt".to_owned(), Operation::Read),
            ("docs/a.txt".to_owned(), Operation::Write)
        ]
    );
    rig.policy.clear_log();
    let dh = rig.fs.opendir(&who, dir).expect("opendir");
    rig.fs.readdir(&who, dh, 0, 10).expect("readdir");
    let asked = rig.policy.asked();
    assert!(
        asked.contains(&("docs".to_owned(), Operation::List)),
        "{asked:?}"
    );
    assert!(
        asked.contains(&("docs/a.txt".to_owned(), Operation::List)),
        "each child: {asked:?}"
    );
    assert!(asked.contains(&("docs/.env".to_owned(), Operation::List)));
    rig.policy.clear_log();
    rig.fs.getxattr(&who, file, b"user.x").unwrap_err();
    rig.fs.listxattr(&who, file).expect("list");
    assert_eq!(
        rig.policy.asked(),
        [
            ("docs/a.txt".to_owned(), Operation::GetXattr),
            ("docs/a.txt".to_owned(), Operation::GetXattr)
        ]
    );
    rig.policy.clear_log();
    rig.fs
        .rename(&who, dir, b"a.txt", ROOT, b"moved.txt", 0)
        .expect("rename");
    let asked = rig.policy.asked();
    assert!(
        asked.contains(&("docs/a.txt".to_owned(), Operation::Rename)),
        "{asked:?}"
    );
    assert!(
        asked.contains(&("moved.txt".to_owned(), Operation::Rename)),
        "{asked:?}"
    );
}

#[test]
fn a_denied_path_is_not_there_for_lookup_getattr_and_listing() {
    for verdict in [Verdict::Deny, Verdict::Ask] {
        let rig = populated();
        let allowed = rig.ino("docs/.env");
        rig.policy.rule("docs/.env", &[], verdict);
        let who = owner();
        let dir = rig.ino("docs");
        assert_eq!(
            rig.fs.lookup(&who, dir, b".env").map(|_| ()),
            Err(Errno::ENOENT),
            "{verdict:?}"
        );
        assert_eq!(
            rig.fs.getattr(&who, allowed).map(|_| ()),
            Err(Errno::ENOENT)
        );
        let dh = rig.fs.opendir(&who, dir).expect("opendir");
        let names: Vec<Vec<u8>> = rig
            .fs
            .readdir(&who, dh, 0, 100)
            .expect("readdir")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.contains(&b"a.txt".to_vec()));
        assert!(
            !names.contains(&b".env".to_vec()),
            "hidden from the listing: {names:?}"
        );
        // The same answer as a name that does not exist at all.
        assert_eq!(
            rig.fs.lookup(&who, dir, b"does-not-exist").map(|_| ()),
            rig.fs.lookup(&who, dir, b".env").map(|_| ())
        );
    }
}

#[test]
fn a_denied_directory_cannot_be_listed_and_denied_writes_and_opens_are_refused() {
    let rig = populated();
    let dir = rig.ino("docs");
    let file = rig.ino("docs/a.txt");
    rig.policy.rule("docs", &[Operation::List], Verdict::Deny);
    assert!(rig.fs.opendir(&owner(), dir).is_err());
    rig.policy
        .rule("docs/a.txt", &[Operation::Read], Verdict::Deny);
    assert_eq!(
        rig.fs
            .open(&owner(), file, OpenFlags::default())
            .map(|_| ()),
        Err(Errno::EACCES)
    );
    let rig = populated();
    let file = rig.ino("docs/a.txt");
    rig.policy
        .rule("docs/a.txt", &[Operation::Write], Verdict::Ask);
    assert_eq!(
        rig.fs
            .open(
                &owner(),
                file,
                OpenFlags {
                    write: true,
                    truncate: false
                }
            )
            .map(|_| ()),
        Err(Errno::EACCES)
    );
    assert!(
        rig.fs.open(&owner(), file, OpenFlags::default()).is_ok(),
        "reading is still allowed"
    );
    rig.policy.rule("docs", &[Operation::Create], Verdict::Deny);
    let dir = rig.ino("docs");
    assert_eq!(
        rig.fs
            .create(&owner(), dir, b"n", 0o600, Existing::Open)
            .map(|_| ()),
        Err(Errno::EACCES)
    );
    assert_eq!(
        rig.fs.mkdir(&owner(), dir, b"d").map(|_| ()),
        Err(Errno::EACCES)
    );
    assert!(!rig.backend.exists("docs/n"));
    rig.policy
        .rule("docs/a.txt", &[Operation::Remove], Verdict::Deny);
    assert_eq!(rig.fs.unlink(&owner(), dir, b"a.txt"), Err(Errno::EACCES));
    assert!(rig.backend.exists("docs/a.txt"));
}

#[test]
fn a_read_after_the_policy_changed_is_asked_again_and_refused() {
    let rig = populated();
    let fh = rig.open("docs/a.txt", false);
    assert_eq!(rig.read_all(fh, 5), b"alpha");
    rig.policy
        .rule("docs/a.txt", &[Operation::Read], Verdict::Deny);
    assert_eq!(
        rig.fs.read(&owner(), fh, 0, 5).map(|_| ()),
        Err(Errno::EACCES)
    );
    // The same descriptor in the hands of another program is the policy's question too: the
    // request names its own caller.
}

#[test]
fn bad_names_are_refused_before_the_vault_or_the_policy_hear_of_them() {
    let rig = populated();
    let who = owner();
    let dir = rig.ino("docs");
    rig.policy.clear_log();
    let calls = rig.backend.backend_calls();
    let long = vec![b'x'; 256];
    for name in [&b""[..], b".", b"..", b"a/b", b"a\0b", b"/"] {
        assert_eq!(
            rig.fs.lookup(&who, dir, name).map(|_| ()),
            Err(Errno::EINVAL),
            "{name:?}"
        );
        assert_eq!(
            rig.fs
                .create(&who, dir, name, 0o600, Existing::Open)
                .map(|_| ()),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            rig.fs.mkdir(&who, dir, name).map(|_| ()),
            Err(Errno::EINVAL)
        );
        assert_eq!(rig.fs.unlink(&who, dir, name), Err(Errno::EINVAL));
        assert_eq!(rig.fs.rmdir(&who, dir, name), Err(Errno::EINVAL));
        assert_eq!(
            rig.fs.symlink(&who, dir, name, b"t").map(|_| ()),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            rig.fs.rename(&who, dir, name, ROOT, b"ok", 0),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            rig.fs.rename(&who, dir, b"a.txt", ROOT, name, 0),
            Err(Errno::EINVAL)
        );
    }
    assert_eq!(
        rig.fs.lookup(&who, dir, &long).map(|_| ()),
        Err(Errno::ENAMETOOLONG)
    );
    assert_eq!(
        rig.fs
            .create(&who, dir, &long, 0o600, Existing::Open)
            .map(|_| ()),
        Err(Errno::ENAMETOOLONG)
    );
    assert_eq!(
        rig.fs
            .symlink(&who, dir, b"l", &vec![b'a'; 4097])
            .map(|_| ()),
        Err(Errno::ENAMETOOLONG)
    );
    assert_eq!(
        rig.fs.symlink(&who, dir, b"l", b"").map(|_| ()),
        Err(Errno::EINVAL)
    );
    assert!(rig.policy.asked().is_empty());
    assert_eq!(rig.backend.backend_calls(), calls);
    // A name of exactly 255 bytes is fine.
    let exact = vec![b'y'; 255];
    assert!(
        rig.fs
            .create(&who, dir, &exact, 0o600, Existing::Open)
            .is_ok()
    );
    let _ = RENAME_NOREPLACE;
}

#[test]
fn no_extended_attribute_exists_for_anyone_and_the_answer_never_depends_on_the_class() {
    let rig = populated();
    let secret = rig.ino("docs/.env");
    let plain = rig.ino("docs/a.txt");
    let who = owner();
    for ino in [secret, plain] {
        for name in [
            &b"user.crypthix.class"[..],
            b"security.selinux",
            b"user.canary",
            b"system.posix_acl_access",
        ] {
            assert_eq!(rig.fs.getxattr(&who, ino, name), Err(Errno::ENODATA));
        }
        assert_eq!(rig.fs.listxattr(&who, ino), Ok(Vec::new()));
        assert_eq!(
            rig.fs.setxattr(&who, ino, b"user.x"),
            Err(Errno::EOPNOTSUPP)
        );
    }
    // A denied program gets the very same answers: nothing about the file shows in them.
    rig.policy
        .rule("docs/.env", &[Operation::GetXattr], Verdict::Deny);
    assert_eq!(
        rig.fs.getxattr(&who, secret, b"user.crypthix.class"),
        Err(Errno::ENODATA)
    );
    assert_eq!(rig.fs.listxattr(&who, secret), Ok(Vec::new()));
    assert_eq!(
        rig.fs.getxattr(&who, plain, b""),
        Err(Errno::EINVAL),
        "a bad attribute name"
    );
    assert_eq!(
        rig.fs.getxattr(&who, plain, &[b'a'; 256]),
        Err(Errno::EINVAL)
    );
}

#[test]
fn an_inode_the_kernel_forgot_is_gone() {
    let rig = populated();
    let ino = rig.ino("top.txt");
    rig.fs.forget(ino, 1);
    assert_eq!(
        rig.fs.getattr(&owner(), ino).map(|_| ()),
        Err(Errno::ENOENT)
    );
    // Two lookups need two forgets.
    let ino = rig.ino("top.txt");
    let again = rig.ino("top.txt");
    assert_eq!(ino, again);
    rig.fs.forget(ino, 1);
    assert!(rig.fs.getattr(&owner(), ino).is_ok());
    rig.fs.forget(ino, 1);
    assert!(rig.fs.getattr(&owner(), ino).is_err());
    // The root is never forgotten.
    rig.fs.forget(ROOT, 100);
    assert!(rig.fs.getattr(&owner(), ROOT).is_ok());
}

#[test]
fn a_changed_policy_names_the_inodes_to_drop() {
    let rig = populated();
    let a = rig.ino("docs/a.txt");
    let top = rig.ino("top.txt");
    let named = rig.fs.policy_changed();
    assert!(named.contains(&a) && named.contains(&top), "{named:?}");
}

#[test]
fn an_open_that_is_asked_about_waits_for_the_answer_and_follows_it() {
    for (answer, opened) in [(Verdict::Allow, true), (Verdict::Deny, false)] {
        let rig = populated();
        let file = rig.ino("docs/a.txt");
        rig.policy.rule("docs/a.txt", &[], Verdict::Ask);
        rig.policy
            .answers
            .lock()
            .unwrap()
            .push((b"docs/a.txt".to_vec(), answer));
        let result = rig.fs.open(&owner(), file, OpenFlags::default());
        assert_eq!(result.is_ok(), opened, "{answer:?}");
        if !opened {
            assert_eq!(result.map(|_| ()), Err(Errno::EACCES));
        }
        let waited = rig.policy.waited.lock().unwrap().clone();
        assert_eq!(
            waited,
            vec![(b"docs/a.txt".to_vec(), Operation::Read)],
            "{answer:?}"
        );
    }
}

#[test]
fn a_waiting_open_does_not_hold_up_another_request() {
    let rig = populated();
    let file = rig.ino("docs/a.txt");
    let other = rig.ino("top.txt");
    rig.policy.rule("docs/a.txt", &[], Verdict::Ask);
    let (release, gate) = std::sync::mpsc::channel();
    *rig.policy.gate.lock().unwrap() = Some(gate);
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| rig.fs.open(&owner(), file, OpenFlags::default()));
        while rig.policy.parked.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }
        // The open is parked on the user: other requests of the mount are answered meanwhile.
        assert!(rig.fs.getattr(&owner(), other).is_ok());
        assert!(rig.fs.open(&owner(), other, OpenFlags::default()).is_ok());
        release.send(()).unwrap();
        assert_eq!(waiting.join().unwrap().map(|_| ()), Err(Errno::EACCES));
    });
}

#[test]
fn only_an_open_waits_and_a_metadata_request_that_is_asked_about_never_does() {
    let rig = populated();
    let dir = rig.ino("docs");
    rig.policy.rule("docs", &[], Verdict::Ask);
    let _ = rig.fs.lookup(&owner(), ROOT, b"docs");
    let _ = rig.fs.opendir(&owner(), dir);
    let _ = rig.fs.getattr(&owner(), dir);
    assert_eq!(rig.policy.waited.lock().unwrap().len(), 0);
}

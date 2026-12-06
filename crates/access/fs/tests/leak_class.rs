//! The handlers with the real policy's classes: the swap, backup and undo files of a secret, and
//! the bytecode of a secret source, are made and opened as secrets, with direct I/O and a secret
//! stored object (A9, M-137, T-187). The decision itself is the test double's; only the class is
//! the real policy's, mapped as the daemon maps it.

#![allow(clippy::unwrap_used, reason = "tests")]

mod common;

use common::{Node, ROOT, Real, Rig, Shared, Steered, config, owner};
use crypthix_fs::handlers::{Existing, FsCore, OpenFlags};
use crypthix_policy::rules::Policy;

fn rig(policy: Policy) -> (FsCore<Shared, Real>, Rig) {
    let plain = common::rig();
    let fs = FsCore::new(
        Shared(plain.backend.clone()),
        Real::new(Steered(plain.policy.clone()), policy),
        config(),
    );
    (fs, plain)
}

/// Makes the file at `dir`/`name`, writes `bytes`, closes it, and says whether it was opened
/// with direct I/O and whether it was stored as a secret.
fn made(fs: &FsCore<Shared, Real>, rig: &Rig, dir: &str, name: &str) -> (bool, bool) {
    let who = owner();
    let parent = if dir.is_empty() {
        ROOT
    } else {
        fs.mkdir(&who, ROOT, dir.as_bytes()).ok();
        fs.lookup(&who, ROOT, dir.as_bytes()).expect("dir").ino
    };
    let (_, opened) = fs
        .create(&who, parent, name.as_bytes(), 0o600, Existing::Refuse)
        .expect("create");
    fs.write(&who, opened.fh, 0, b"-----BEGIN KEY-----")
        .expect("write");
    fs.flush(&who, opened.fh).expect("flush");
    fs.release(opened.fh).expect("release");
    let path = if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    };
    let secret = matches!(
        rig.backend.node(&path),
        Some(Node::File { secret: true, .. })
    );
    (opened.direct_io, secret)
}

#[test]
fn the_copies_of_a_secret_are_made_and_opened_as_secrets_and_those_of_code_are_not() {
    let (fs, rig) = rig(Policy::default());
    for (dir, name) in [
        ("keys", "a.pem"),
        ("keys", ".a.pem.swp"),
        ("keys", "a.pem~"),
        ("keys", ".a.pem.un~"),
        ("keys", "#a.pem#"),
        ("", ".netrc.swp"),
        ("", ".netrc"),
        ("w", ".env.bak"),
    ] {
        assert_eq!(made(&fs, &rig, dir, name), (true, true), "{dir}/{name}");
    }
    for (dir, name) in [
        ("src", "main.rs"),
        ("src", ".main.rs.swp"),
        ("src", "main.rs~"),
    ] {
        assert_eq!(made(&fs, &rig, dir, name), (false, false), "{dir}/{name}");
    }
    // The file is opened again with the class the policy gives its name.
    let who = owner();
    let keys = fs.lookup(&who, ROOT, b"keys").expect("keys").ino;
    let swap = fs.lookup(&who, keys, b".a.pem.swp").expect("swap").ino;
    let again = fs.open(&who, swap, OpenFlags::default()).expect("open");
    assert!(
        again.direct_io,
        "a swap of a secret is opened with direct I/O"
    );
}

#[test]
fn a_policy_that_raises_a_source_to_secret_reaches_its_bytecode_in_the_mount() {
    let policy =
        Policy::parse(b"version = 1\n[[rule]]\npath = \"private/**/*.py\"\nclass = \"secret\"\n")
            .expect("policy");
    let (fs, rig) = rig(policy);
    assert_eq!(
        made(&fs, &rig, "private", "conf.py"),
        (true, true),
        "the source"
    );
    let who = owner();
    let private = fs.lookup(&who, ROOT, b"private").expect("dir").ino;
    fs.mkdir(&who, private, b"__pycache__").expect("mkdir");
    let (_, pyc) = fs
        .create(
            &who,
            fs.lookup(&who, private, b"__pycache__").expect("cache").ino,
            b"conf.cpython-312.pyc",
            0o644,
            Existing::Refuse,
        )
        .expect("create");
    assert!(pyc.direct_io, "bytecode of a secret source is a secret");
}

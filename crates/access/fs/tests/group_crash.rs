//! Crash test of the grouped commits (R-36 (6)): the mount is killed at every commit of a fixed
//! workload, before the commit lands and after it landed with its answer lost. A file whose
//! `fsync` (or the window's commit) returned is there whole after the restart; every other file
//! is absent or whole, never torn; and the files of one group are all there or none. What the
//! engine's commit does on a crash inside it (one root or the old one) is crash-tested in
//! `crypthix-vault` (`tree_change_crash`, `group_crash`).
//!
//! It uses its own backend and an injected clock and not `crypthix-testkit`: the testkit's
//! backends are the store's `Backend` (shards, roots), and what the mount hands over is the
//! `FsBackend` of this crate, one call for a whole group; the engine's own crash points inside
//! that call are the testkit's, in `crypthix-vault`.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use common::{BLOCK, MemBackend, ROOT, Shared, Steered, owner};
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_fs::backend::{Change, Child, FsBackend, Stat};
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{Existing, FsConfig, FsCore, GroupCommit, OpenFlags};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(common::NOW) };
}

fn now() -> u64 {
    NOW.with(Cell::get)
}

const WINDOW: u64 = 1_000_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// The process dies before the commit lands.
    Before,
    /// The commit lands and the process dies before it hears of it.
    After,
}

/// The vault, killed at one commit: from then on nothing lands and every call fails, as for a
/// dead process.
struct Crashing {
    inner: Shared,
    at: usize,
    mode: Mode,
    seen: AtomicUsize,
    dead: AtomicBool,
}

impl FsBackend for Crashing {
    fn generation(&self) -> Option<u64> {
        self.inner.generation()
    }

    fn stat(&self, path: &[u8]) -> Result<Option<Stat>, Errno> {
        self.inner.stat(path)
    }

    fn children(&self, dir: &[u8], after: Option<&[u8]>, max: usize) -> Result<Vec<Child>, Errno> {
        self.inner.children(dir, after, max)
    }

    fn read(&self, path: &[u8], offset: u64, len: usize) -> Result<SecretBuf, Errno> {
        self.inner.read(path, offset, len)
    }

    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.inner.readlink(path)
    }

    fn commit(&self, changes: Vec<Change<'_>>) -> Result<(), Errno> {
        if self.dead.load(Ordering::SeqCst) {
            return Err(Errno::EIO);
        }
        let n = self.seen.fetch_add(1, Ordering::SeqCst);
        if n != self.at {
            return self.inner.commit(changes);
        }
        self.dead.store(true, Ordering::SeqCst);
        if self.mode == Mode::After {
            self.inner.commit(changes)?;
        }
        Err(Errno::EIO)
    }
}

type Promises = RefCell<BTreeMap<String, Vec<u8>>>;

fn make(at: usize, mode: Mode) -> (FsCore<Crashing, Steered>, Arc<MemBackend>) {
    NOW.with(|n| n.set(common::NOW));
    let backend = MemBackend::new();
    let core = FsCore::new(
        Crashing {
            inner: Shared(backend.clone()),
            at,
            mode,
            seen: AtomicUsize::new(0),
            dead: AtomicBool::new(false),
        },
        Steered(common::Policy::new()),
        FsConfig {
            clock: now,
            group: GroupCommit {
                window_ns: WINDOW,
                held_bytes: 64 * BLOCK as u64,
                held_files: 0,
                clock: now,
            },
            ..common::config()
        },
    );
    (core, backend)
}

fn close_file(core: &FsCore<Crashing, Steered>, name: &str, data: &[u8]) -> u64 {
    let (_, opened) = core
        .create(&owner(), ROOT, name.as_bytes(), 0o644, Existing::Open)
        .expect("create");
    core.write(&owner(), opened.fh, 0, data).expect("write");
    core.flush(&owner(), opened.fh).expect("flush");
    opened.fh
}

/// The workload, stopped by the first failed durability call (the crash). `promised` holds what
/// was durable when each durability call returned.
fn workload(core: &FsCore<Crashing, Steered>, promised: &Promises) {
    let promise = |files: &[(&str, &[u8])]| {
        for (name, data) in files {
            promised
                .borrow_mut()
                .insert((*name).to_owned(), data.to_vec());
        }
    };
    let a1 = close_file(core, "a1", b"a1-v1");
    core.release(a1).expect("release");
    let a2 = close_file(core, "a2", b"a2-v1");
    core.release(a2).expect("release");
    let b = close_file(core, "b", b"b-v1");
    if core.fsync(&owner(), b).is_err() {
        return;
    }
    promise(&[("a1", b"a1-v1"), ("a2", b"a2-v1"), ("b", b"b-v1")]);
    core.release(b).expect("release");
    let c = close_file(core, "c", b"c-v1");
    core.release(c).expect("release");
    NOW.with(|n| n.set(n.get() + WINDOW));
    if core.tick().is_err() {
        return;
    }
    promise(&[("c", b"c-v1")]);
    // a1 is written again, with a new length.
    let ino = core.lookup(&owner(), ROOT, b"a1").expect("lookup").ino;
    let opened = core
        .open(
            &owner(),
            ino,
            OpenFlags {
                write: true,
                truncate: true,
            },
        )
        .expect("open");
    core.write(&owner(), opened.fh, 0, b"a1-version-two")
        .expect("write");
    core.release(opened.fh).expect("release");
    let d = close_file(core, "d", b"d-v1");
    core.release(d).expect("release");
    if core.sync_all(&owner()).is_err() {
        return;
    }
    promise(&[("a1", b"a1-version-two"), ("d", b"d-v1")]);
    let e = close_file(core, "e", b"e-v1");
    core.release(e).expect("release");
}

fn versions(name: &str) -> Vec<Vec<u8>> {
    match name {
        "a1" => vec![b"a1-v1".to_vec(), b"a1-version-two".to_vec()],
        other => vec![format!("{other}-v1").into_bytes()],
    }
}

fn check(backend: &MemBackend, promised: &BTreeMap<String, Vec<u8>>, what: &str) {
    for (name, data) in promised {
        // The promised content or a later version of it (a commit that landed with its answer
        // lost may be newer than the last promise).
        let known = versions(name);
        let from = known
            .iter()
            .position(|v| v == data)
            .expect("a known version");
        let found = backend.file(name);
        assert!(
            found.as_ref().is_some_and(|f| known[from..].contains(f)),
            "{what}: {name} was synced and is lost or torn: {found:?}"
        );
    }
    for name in ["a1", "a2", "b", "c", "d", "e"] {
        if let Some(found) = backend.file(name) {
            assert!(
                versions(name).contains(&found),
                "{what}: {name} is torn: {found:?}"
            );
        }
    }
    // One group lands whole: the files of the first fsync are all there or none.
    let first = ["a1", "a2", "b"].map(|n| backend.exists(n));
    assert!(
        first.iter().all(|p| *p) || first.iter().all(|p| !*p),
        "{what}: a group landed in part: {first:?}"
    );
}

#[test]
fn a_crash_at_every_commit_loses_no_synced_file_and_tears_none() {
    // A run with no crash: how many commits the workload makes, and that all land.
    let (core, backend) = make(usize::MAX, Mode::Before);
    let promised = Promises::default();
    workload(&core, &promised);
    assert_eq!(core.flush_all(), 0);
    let total = core_commits(&backend);
    assert!(total >= 3, "{total} commits");
    assert!(promised.borrow().contains_key("d"));
    for at in 0..=total {
        for mode in [Mode::Before, Mode::After] {
            let (core, backend) = make(at, mode);
            let promised = Promises::default();
            workload(&core, &promised);
            // The process is dead: nothing more is committed. What a restart finds is the
            // backend as it is.
            check(
                &backend,
                &promised.borrow(),
                &format!("commit {at} {mode:?}"),
            );
            drop(core);
        }
    }
}

fn core_commits(backend: &MemBackend) -> usize {
    backend.commit_count()
}

#[test]
fn files_that_were_never_synced_are_absent_after_a_crash_before_their_commit() {
    let (core, backend) = make(0, Mode::Before);
    let promised = Promises::default();
    workload(&core, &promised);
    assert!(promised.borrow().is_empty(), "the first fsync failed");
    for name in ["a1", "a2", "b", "c", "d", "e"] {
        assert!(!backend.exists(name), "{name} landed without a commit");
    }
}

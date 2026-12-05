//! Measurement: a hundred small files created and closed one after another through the
//! handlers, as the mount runs them (a group window of one second), land in at most two roots,
//! against one root for each close without the window (R-36 (6), R-85). Run with `cargo bench -p
//! crypthix-fs --bench mount_group_commit` (release build); prints the counts and exits
//! non-zero when the target is missed. The vault is a real one on disk; roots are counted at the
//! backend's `commit`.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use common::{Everything, config, make, open, owner};
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_fs::backend::{Change, Child, FsBackend, Stat};
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{Existing, FsConfig, FsCore, GroupCommit};
use crypthix_fs::vault_backend::VaultBackend;

const FILES: usize = 100;
const TARGET_ROOTS: usize = 2;

/// The vault's backend that counts the commits, each of which is one root.
struct Counting<B> {
    inner: B,
    roots: Arc<AtomicUsize>,
}

impl<B: FsBackend> FsBackend for Counting<B> {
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
        self.roots.fetch_add(1, Ordering::SeqCst);
        self.inner.commit(changes)
    }
}

/// Creates, writes and closes `FILES` small files, then ends the wait the way an unmount does;
/// returns the roots made and the time.
fn run(name: &str, group: GroupCommit) -> (usize, u128) {
    let (path, id) = make(name);
    let vault = open(&path, &id);
    let roots = Arc::new(AtomicUsize::new(0));
    let backend = Counting {
        inner: VaultBackend::new(Arc::new(Mutex::new(Some(vault))), || common::NOW),
        roots: Arc::clone(&roots),
    };
    let fs = FsCore::new(backend, Everything, FsConfig { group, ..config() });
    let who = owner();
    let started = Instant::now();
    for n in 0..FILES {
        let (_, opened) = fs
            .create(
                &who,
                1,
                format!("small{n:03}").as_bytes(),
                0o644,
                Existing::Refuse,
            )
            .expect("create");
        fs.write(&who, opened.fh, 0, &[b'x'; 1024]).expect("write");
        fs.flush(&who, opened.fh).expect("flush");
        fs.release(opened.fh).expect("release");
    }
    assert_eq!(fs.flush_all(), 0, "everything lands");
    let millis = started.elapsed().as_millis();
    (roots.load(Ordering::SeqCst), millis)
}

/// Nanoseconds since the first call, on the clock that never goes back.
fn real_clock() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn main() {
    let (single, single_ms) = run("group-off", GroupCommit::OFF);
    println!("without the window: {single} roots for {FILES} files, {single_ms} ms");
    // The shipped window and bounds (`crypthixd`'s `mountproc::GROUP`, pinned by its test), on a
    // real clock: the creates take far less than a second, so the unmount lands them.
    let (grouped, grouped_ms) = run(
        "group-on",
        GroupCommit {
            window_ns: 1_000_000_000,
            held_bytes: 64 << 20,
            held_files: 4096,
            clock: real_clock,
        },
    );
    println!("with the window: {grouped} roots for {FILES} files, {grouped_ms} ms");
    if grouped > TARGET_ROOTS {
        println!("MISSED: at most {TARGET_ROOTS} roots for {FILES} small creates");
        std::process::exit(1);
    }
}

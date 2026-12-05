//! The single-writer lock and the folder layout (FS-89, FS-92, FS-87 probe).
#![cfg(target_os = "linux")]

mod common;

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

use common::scratch;

/// A test that spawns a process while another holds a writer lock in this process can hand the
/// child a copy of the lock's descriptor until its `exec`, which keeps the lock held for a moment
/// after the holder dropped it. Tests that hold a lock or spawn take this, so none overlaps.
static LOCKS_AND_CHILDREN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    LOCKS_AND_CHILDREN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
use crypthix_store::{LockError, VaultDir};

#[test]
fn the_layout_is_the_one_of_the_spec_and_private() {
    let dir = scratch("layout");
    let vault = VaultDir::create(&dir.join("v")).expect("creates");
    for sub in [
        "store/configs",
        "store/roots",
        "store/keys",
        "store/devices",
        "store/log",
        "store/shards",
        "store/snapshots",
        "device/tmp",
        "device/queue",
        "device/cache",
        "config",
    ] {
        let path = vault.path().join(sub);
        let meta = std::fs::metadata(&path).unwrap_or_else(|_| panic!("{sub} exists"));
        assert!(meta.is_dir());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700, "{sub}");
    }
    assert!(
        std::fs::read_dir(vault.path().join("device/tmp"))
            .expect("tmp")
            .next()
            .is_none(),
        "the probe leaves nothing"
    );
    let again = VaultDir::create(vault.path());
    assert_eq!(
        again.expect_err("exists").kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert!(VaultDir::open(vault.path()).is_ok());
    assert_eq!(
        VaultDir::open(&dir.join("missing"))
            .expect_err("missing")
            .kind(),
        std::io::ErrorKind::NotFound
    );
}

#[test]
fn two_holders_never_exist_at_once() {
    let _serial = serial();
    let dir = scratch("lock");
    let vault = VaultDir::create(&dir.join("v")).expect("creates");
    let first = vault.lock_writer().expect("takes it");
    assert!(matches!(vault.lock_writer(), Err(LockError::Held)));
    let other = VaultDir::open(vault.path()).expect("opens");
    assert!(
        matches!(other.lock_writer(), Err(LockError::Held)),
        "also through another handle"
    );
    drop(first);
    let _again = vault.lock_writer().expect("free after a drop");
}

#[test]
fn a_lock_file_left_behind_does_not_block_and_another_process_is_kept_out() {
    let _serial = serial();
    let dir = scratch("lock-process");
    let vault = VaultDir::create(&dir.join("v")).expect("creates");
    let mut child = Command::new(std::env::current_exe().expect("exe"))
        .args([
            "--exact",
            "lock_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CRYPTHIX_LOCK_CHILD", vault.path())
        .stdout(Stdio::piped())
        .stdin(Stdio::null())
        .spawn()
        .expect("starts the child");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    loop {
        let line = lines
            .next()
            .expect("the child says it has the lock")
            .expect("line");
        if line.contains("CHILD-LOCKED") {
            break;
        }
    }
    assert!(
        matches!(vault.lock_writer(), Err(LockError::Held)),
        "a process cannot take the lock another process holds"
    );
    child.kill().expect("kills the child");
    child.wait().expect("reaped");
    assert!(
        vault.path().join("device/lock").exists(),
        "the file stays behind"
    );
    let _lock = vault
        .lock_writer()
        .expect("a crashed holder leaves no lock");
}

#[test]
#[ignore = "child of a_lock_file_left_behind_does_not_block_and_another_process_is_kept_out"]
#[expect(clippy::print_stdout, reason = "the parent test reads this line")]
fn lock_child() {
    let Some(path) = std::env::var_os("CRYPTHIX_LOCK_CHILD") else {
        return;
    };
    let vault = VaultDir::open(std::path::Path::new(&path)).expect("opens");
    let _lock = vault.lock_writer().expect("child takes it");
    println!("CHILD-LOCKED");
    std::thread::sleep(std::time::Duration::from_secs(120));
}

#[test]
fn a_lock_file_that_is_a_symlink_is_refused() {
    let dir = scratch("lock-symlink");
    let vault = VaultDir::create(&dir.join("v")).expect("creates");
    let target = dir.join("elsewhere");
    std::fs::write(&target, b"").expect("target");
    std::os::unix::fs::symlink(&target, vault.path().join("device/lock")).expect("symlink");
    assert!(matches!(vault.lock_writer(), Err(LockError::Io(_))));
}

#[test]
fn taking_the_lock_removes_temporary_files_a_crash_left() {
    let _serial = serial();
    let dir = scratch("lock-tmp");
    let vault = VaultDir::create(&dir.join("v")).expect("creates");
    std::fs::write(vault.path().join("device/tmp/stray.tmp"), b"half a shard").expect("stray");
    let _lock = vault.lock_writer().expect("takes it");
    assert!(
        std::fs::read_dir(vault.path().join("device/tmp"))
            .expect("tmp")
            .next()
            .is_none()
    );
}

/// A commit that starts while a rotation (or any writer) holds the lock waits for it for a
/// bounded time and then is refused with `Held`, which the caller can retry (FS-89, E7). No
/// assertion here bounds a time from above: a loaded machine may be slow, never early.
#[test]
fn a_writer_waits_for_the_lock_until_the_holder_lets_go_and_never_panics_on_a_huge_wait() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    let _serial = serial();
    let dir = scratch("wait");
    let vault = VaultDir::create(&dir.join("v")).expect("creates");
    for wait in [Duration::MAX, Duration::from_secs(u64::MAX / 4)] {
        let first = vault.lock_writer().expect("locks");
        let started = AtomicBool::new(false);
        let got = std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                started.store(true, Ordering::SeqCst);
                vault.lock_writer_for(wait).map(|_| ())
            });
            while !started.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            std::thread::sleep(Duration::from_millis(100));
            assert!(!handle.is_finished(), "it is still waiting for the holder");
            drop(first);
            handle.join().expect("joins")
        });
        assert_eq!(got.map_err(|e| e.to_string()), Ok(()));
    }
}

#[test]
fn a_wait_that_ends_is_refused_with_held_and_never_early() {
    use std::time::{Duration, Instant};
    let _serial = serial();
    let dir = scratch("wait-held");
    let vault = VaultDir::create(&dir.join("v")).expect("creates");
    let held = vault.lock_writer().expect("locks");
    let started = Instant::now();
    let refused = vault.lock_writer_for(Duration::from_millis(400));
    let waited = started.elapsed();
    assert!(matches!(refused, Err(LockError::Held)));
    assert!(waited >= Duration::from_millis(400), "{waited:?}");
    // No wait at all is the plain try.
    assert!(matches!(
        vault.lock_writer_for(Duration::ZERO),
        Err(LockError::Held)
    ));
    drop(held);
    assert!(vault.lock_writer_for(Duration::ZERO).is_ok());
}

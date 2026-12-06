//! The mount's timer thread (R-87): it commits the group when the window has passed with no
//! request to do it, counts a commit that fails, and ends when the mount does. This is a real
//! thread on a real clock, so it waits for the thread with a bounded poll; every other test of
//! the window uses an injected clock and calls `tick` by hand.
#![cfg(target_os = "linux")]

mod common;

use std::sync::OnceLock;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::{Rig, config, owner, rig_with};
use crypthix_fs::fuse::{FuseFs, start_timer};
use crypthix_fs::handlers::{Existing, FsConfig, GroupCommit};

fn real_clock() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Polls `done` for at most ten seconds.
fn wait_for(mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    false
}

fn close_file(fs: &FuseFs<common::Shared, common::Steered>, name: &str) {
    let core = fs.core();
    let (_, opened) = core
        .create(
            &owner(),
            common::ROOT,
            name.as_bytes(),
            0o644,
            Existing::Refuse,
        )
        .expect("create");
    core.write(&owner(), opened.fh, 0, name.as_bytes())
        .expect("write");
    core.flush(&owner(), opened.fh).expect("flush");
    core.release(opened.fh).expect("release");
}

#[test]
fn the_timer_commits_a_quiet_mount_counts_a_failure_and_ends_with_the_mount() {
    let Rig { fs, backend, .. } = rig_with(FsConfig {
        group: GroupCommit {
            window_ns: 40_000_000,
            held_bytes: u64::MAX,
            held_files: 0,
            clock: real_clock,
        },
        ..config()
    });
    let fuse = FuseFs::new(fs);
    let timer = start_timer(&fuse).expect("timer");
    close_file(&fuse, "a");
    assert!(
        wait_for(|| backend.exists("a")),
        "the timer committed with no request to do it"
    );
    assert_eq!(backend.commit_count(), 1);
    backend.down.store(true, Ordering::SeqCst);
    close_file(&fuse, "b");
    assert!(
        wait_for(|| fuse.core().failed_commits() > 0),
        "a failed commit is counted"
    );
    assert!(!backend.exists("b"));
    backend.down.store(false, Ordering::SeqCst);
    assert!(
        wait_for(|| backend.exists("b")),
        "the next window tries again and lands the file"
    );
    drop(fuse);
    timer
        .join()
        .expect("the timer ends when the mount is dropped");
}

#[test]
fn with_the_window_at_zero_the_timer_ends_at_once() {
    let Rig { fs, .. } = rig_with(config());
    let fuse = FuseFs::new(fs);
    start_timer(&fuse)
        .expect("timer")
        .join()
        .expect("nothing to wait for");
}

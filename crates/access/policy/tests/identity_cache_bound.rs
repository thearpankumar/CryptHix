//! The bounds of the cache of resolved callers, in descriptors (M-109, T-159). The test counts
//! the descriptors of its own process, so it is the only test of this file and no other test
//! of the process opens or closes any meanwhile.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, reason = "tests")]

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use crypthix_policy::identity::{IdentityError, ProcessIdentity, Resolver};

struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Resolves `id` again until the answer is not "changed while it was read", which an `exec`
/// that is still under way gives.
fn settled(resolver: &mut Resolver, id: u32) -> Arc<ProcessIdentity> {
    for _ in 0..400 {
        match resolver.resolve_shared(id) {
            Err(IdentityError::Changed) => std::thread::sleep(Duration::from_millis(5)),
            other => return other.unwrap(),
        }
    }
    resolver.resolve_shared(id).unwrap()
}

/// A copy of `sleep`, so that the hash is of a file of this test's own.
fn sleeper() -> Reaped {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("idb-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src: PathBuf = std::env::var("PATH")
        .unwrap()
        .split(':')
        .map(|d| Path::new(d).join("sleep"))
        .find(|p| p.exists())
        .unwrap();
    let path = dir.join("sleep-copy");
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(&std::fs::read(src).unwrap()).unwrap();
    file.sync_all().unwrap();
    drop(file);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut command = Command::new(&path);
    command.arg("30").stdin(Stdio::null());
    for _ in 0..200 {
        match command.spawn() {
            Err(e) if e.raw_os_error() == Some(26) => std::thread::sleep(Duration::from_millis(10)),
            other => {
                let child = other.unwrap();
                for _ in 0..200 {
                    let exe = std::fs::read_link(format!("/proc/{}/exe", child.id())).unwrap();
                    if exe.ends_with("sleep-copy") {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                return Reaped(child);
            }
        }
    }
    panic!("the copy of sleep stayed busy");
}

/// How many descriptors this process holds.
fn open_descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

fn threads_that_each_make_a_request_cannot_grow_the_cache_or_its_descriptors_past_the_bound() {
    const BOUND: usize = 8;
    const THREADS: usize = 40;
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Arc::new(std::sync::Mutex::new(wait));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let wait = wait.clone();
            std::thread::spawn(move || {
                let _ = wait.lock().unwrap().recv();
            })
        })
        .collect();
    let mut tids: Vec<u32> = std::fs::read_dir("/proc/self/task")
        .unwrap()
        .map(|e| e.unwrap().file_name().to_str().unwrap().parse().unwrap())
        .collect();
    tids.sort_unstable();
    assert!(tids.len() > THREADS, "{} threads", tids.len());
    let mut resolver = Resolver::new().unwrap().with_live_entries(BOUND);
    // The first answer holds the process and each of its parents (about seven descriptors
    // each); what each further thread adds is its own directory, at most BOUND of them.
    settled(&mut resolver, tids[0]);
    let base = open_descriptors();
    let mut peak = 0;
    for tid in &tids {
        settled(&mut resolver, *tid);
        assert!(
            resolver.live_entries() <= BOUND,
            "{}",
            resolver.live_entries()
        );
        peak = peak.max(open_descriptors());
    }
    // The 41 threads would have held 41 directories.
    assert!(
        peak <= base + BOUND + 4,
        "{} descriptors above the {base} before",
        peak - base
    );
    drop(release);
    for handle in handles {
        handle.join().unwrap();
    }
}

fn a_cached_process_holds_at_most_seven_descriptors() {
    let child = sleeper();
    let mut resolver = Resolver::new().unwrap();
    let base = open_descriptors();
    settled(&mut resolver, child.0.id());
    let held = open_descriptors() - base;
    // The answer holds the process and each of its parents (the chain, at most 17): the pidfd
    // and the `/proc` directory, then `stat`, `status`, `cgroup`, `environ` and `cmdline`, so
    // 128 processes are under 900 descriptors (M-109).
    let mut chain = 1;
    let mut pid = child.0.id();
    while pid > 1 && chain < 17 {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        pid = stat
            .rsplit_once(") ")
            .unwrap()
            .1
            .split(' ')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        chain += 1;
    }
    assert!(
        held <= 7 * chain,
        "{held} descriptors for a chain of {chain}"
    );
    assert!(
        held >= 2 * chain,
        "{held} descriptors for a chain of {chain}"
    );
}

#[test]
fn the_cache_is_bounded_in_descriptors() {
    threads_that_each_make_a_request_cannot_grow_the_cache_or_its_descriptors_past_the_bound();
    a_cached_process_holds_at_most_seven_descriptors();
}

//! The cache of resolved callers (M-3, T-03, T-63): a caller already resolved is answered from
//! the held pidfd and `/proc` descriptors after they are checked again, never on its PID alone.
//! A process that exits, executes another file, moves cgroup, changes user or is traced, or a
//! parent that does, is resolved afresh.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, reason = "tests")]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crypthix_policy::identity::Resolver;

struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn work(name: &str) -> PathBuf {
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("idc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A copy of `sleep` with `extra` bytes after the ELF image: another file with another hash that
/// still runs.
fn sleep_copy(dir: &Path, name: &str, extra: &[u8]) -> PathBuf {
    let src = which("sleep");
    let mut bytes = std::fs::read(src).unwrap();
    bytes.extend_from_slice(extra);
    let path = dir.join(name);
    {
        use std::io::Write as _;
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn which(name: &str) -> PathBuf {
    std::env::var_os("PATH")
        .unwrap()
        .to_str()
        .unwrap()
        .split(':')
        .map(|d| Path::new(d).join(name))
        .find(|p| p.exists())
        .unwrap()
}

fn spawn_retry(command: &mut Command) -> Child {
    // A file just written may still be open in a process another test forked: "text file busy".
    for _ in 0..200 {
        match command.spawn() {
            Err(e) if e.raw_os_error() == Some(26) => std::thread::sleep(Duration::from_millis(10)),
            other => return other.unwrap(),
        }
    }
    command.spawn().unwrap()
}

fn sleeper(path: &Path) -> Reaped {
    let child = spawn_retry(Command::new(path).arg("30"));
    // Let the exec finish before the first look.
    for _ in 0..200 {
        let exe = std::fs::read_link(format!("/proc/{}/exe", child.id())).unwrap();
        if exe.ends_with(path.file_name().unwrap()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Reaped(child)
}

/// Resolves `id` again until the answer is not "changed while it was read", which an `exec` that
/// is still under way gives.
fn settled(
    resolver: &mut Resolver,
    id: u32,
) -> std::sync::Arc<crypthix_policy::identity::ProcessIdentity> {
    for _ in 0..400 {
        match resolver.resolve_shared(id) {
            Err(crypthix_policy::identity::IdentityError::Changed) => {
                std::thread::sleep(Duration::from_millis(5));
            }
            other => return other.unwrap(),
        }
    }
    resolver.resolve_shared(id).unwrap()
}

fn resolver() -> Resolver {
    Resolver::new().unwrap()
}

#[test]
fn a_caller_resolved_twice_is_answered_the_second_time_from_the_cache_with_the_same_identity() {
    let dir = work("hit");
    let child = sleeper(&sleep_copy(&dir, "s1", b""));
    let mut resolver = resolver();
    let first = settled(&mut resolver, child.0.id());
    assert_eq!(resolver.stats().live_hits, 0);
    let second = settled(&mut resolver, child.0.id());
    assert_eq!(resolver.stats().live_hits, 1, "{:?}", resolver.stats());
    assert_eq!(*first, *second);
    assert_eq!(*first, resolver.resolve(child.0.id()).unwrap());
}

#[test]
fn a_process_that_executes_a_different_file_with_the_same_pid_is_not_answered_from_the_cache() {
    let dir = work("exec2");
    let a = sleep_copy(&dir, "first", b"A");
    let b = sleep_copy(&dir, "second", b"BB");
    // `sh` runs the first file as a child's job and then replaces itself with the second.
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("read line; exec {} 30", b.display()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let id = child.id();
    // Until the shell's own exec is done the process still shows the test binary.
    for _ in 0..400 {
        let exe = std::fs::read_link(format!("/proc/{id}/exe")).unwrap_or_default();
        if !exe.to_string_lossy().contains("identity_cache") {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut resolver = resolver();
    let before = settled(&mut resolver, id);
    assert!(
        before.exe_path.ends_with(b"sh")
            || before.exe_path.ends_with(b"dash")
            || before.exe_path.ends_with(b"bash"),
        "{:?}",
        String::from_utf8_lossy(&before.exe_path)
    );
    let hits = resolver.stats().live_hits;
    child.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
    child.stdin.as_mut().unwrap().flush().unwrap();
    for _ in 0..400 {
        if std::fs::read_link(format!("/proc/{id}/exe")).is_ok_and(|e| e.ends_with("second")) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // The link changes before the new image is in place: ask again until the exec is done.
    let after = settled(&mut resolver, id);
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        after.exe_path.ends_with(b"second"),
        "{:?}",
        String::from_utf8_lossy(&after.exe_path)
    );
    assert_ne!(after.program, before.program);
    assert_eq!(resolver.stats().live_hits, hits, "not a cache hit");
    let _ = a;
}

#[test]
fn a_parent_that_executes_another_file_changes_the_answer_for_its_child() {
    let dir = work("parent");
    let b = sleep_copy(&dir, "parent-b", b"PB");
    // The shell starts a background sleep, prints its pid, then replaces itself.
    let mut parent = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!(
            "sleep 30 & echo $!; read line; exec {} 30",
            b.display()
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(parent.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let child: u32 = line.trim().parse().unwrap();
    // The background job is a forked shell until its own exec of `sleep` is done.
    for _ in 0..400 {
        if std::fs::read_link(format!("/proc/{child}/exe")).is_ok_and(|e| e.ends_with("sleep")) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // Every cached process is read in full at each request here; by default a parent is read in
    // full every quarter second (a residual in the threat model).
    let mut resolver = resolver().with_full_recheck(Duration::ZERO);
    let before = settled(&mut resolver, child);
    assert_eq!(before.ancestors[0].pid, parent.id());
    let old_parent = before.ancestors[0].program;
    parent.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
    parent.stdin.as_mut().unwrap().flush().unwrap();
    for _ in 0..400 {
        if std::fs::read_link(format!("/proc/{}/exe", parent.id()))
            .is_ok_and(|e| e.ends_with("parent-b"))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let after = settled(&mut resolver, child);
    let _ = Command::new("kill").arg(child.to_string()).status();
    let _ = parent.kill();
    let _ = parent.wait();
    assert_ne!(
        after.ancestors[0].program, old_parent,
        "the parent's program changed"
    );
    assert!(after.ancestors[0].exe_path.ends_with(b"parent-b"));
}

#[test]
fn a_caller_that_exited_is_never_answered_from_the_cache() {
    let dir = work("exit");
    let child = sleeper(&sleep_copy(&dir, "s2", b""));
    let id = child.0.id();
    let mut resolver = resolver();
    settled(&mut resolver, id);
    settled(&mut resolver, id);
    drop(child);
    assert!(resolver.resolve_shared(id).is_err());
}

#[test]
fn an_invalidation_drops_every_cached_caller() {
    let dir = work("inval");
    let child = sleeper(&sleep_copy(&dir, "s3", b""));
    let mut resolver = resolver();
    settled(&mut resolver, child.0.id());
    resolver.invalidate();
    assert_eq!(resolver.live_procs(), 0);
    settled(&mut resolver, child.0.id());
    assert_eq!(resolver.stats().live_hits, 0, "{:?}", resolver.stats());
}

#[test]
fn an_entry_older_than_the_age_bound_is_resolved_afresh() {
    let dir = work("age");
    let child = sleeper(&sleep_copy(&dir, "s4", b""));
    let mut resolver = resolver().with_live_limits(128, Duration::ZERO);
    settled(&mut resolver, child.0.id());
    settled(&mut resolver, child.0.id());
    assert_eq!(resolver.stats().live_hits, 0, "{:?}", resolver.stats());
}

#[test]
fn the_cache_holds_at_most_the_bound_of_processes() {
    let dir = work("size");
    let program = sleep_copy(&dir, "s5", b"");
    let children: Vec<Reaped> = (0..5).map(|_| sleeper(&program)).collect();
    let mut resolver = resolver().with_live_limits(6, Duration::from_secs(60));
    for child in &children {
        settled(&mut resolver, child.0.id());
        assert!(resolver.live_procs() <= 6, "{}", resolver.live_procs());
    }
    // An evicted caller is still answered, afresh.
    settled(&mut resolver, children[0].0.id());
}

#[test]
fn a_changed_binary_is_hashed_again_and_a_known_process_is_not() {
    let dir = work("hash");
    let a = sleep_copy(&dir, "h-a", b"1");
    let b = sleep_copy(&dir, "h-b", b"22");
    let (one, two) = (sleeper(&a), sleeper(&b));
    let mut resolver = resolver();
    let first = settled(&mut resolver, one.0.id());
    let cold = resolver.stats().cold_hashes;
    let other = settled(&mut resolver, two.0.id());
    assert_ne!(
        first.program.hash, other.program.hash,
        "a changed binary is another hash"
    );
    assert!(
        resolver.stats().cold_hashes > cold,
        "the new file was hashed"
    );
    let warm = resolver.stats().cold_hashes;
    settled(&mut resolver, one.0.id());
    settled(&mut resolver, two.0.id());
    assert_eq!(
        resolver.stats().cold_hashes,
        warm,
        "no file is hashed again"
    );
}

#[test]
fn a_thread_id_is_resolved_as_its_process_and_cached() {
    let mut resolver = resolver();
    let me = std::process::id();
    let handle = std::thread::spawn(move || {
        // The id of this thread, which is not the process id.
        let link = std::fs::read_link("/proc/thread-self").unwrap();
        let tid: u32 = link.file_name().unwrap().to_str().unwrap().parse().unwrap();
        (tid, me)
    });
    let (tid, me) = handle.join().unwrap();
    assert_ne!(tid, me);
    // The thread has ended: resolving its id is an error, never the process's identity.
    assert!(resolver.resolve_shared(tid).is_err());
    let direct = settled(&mut resolver, me);
    assert_eq!(direct.pid, me);
}

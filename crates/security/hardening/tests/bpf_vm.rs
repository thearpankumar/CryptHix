//! The BPF-LSM guard against the real kernel: run only in the throwaway virtual machine, as root
//! (`cargo test -p crypthix-hardening --features bpf-lsm --test bpf_vm -- --ignored --test-threads=1`
//! with `CRYPTHIX_VM_DIR` naming an empty folder on the guest's own tmpfs). Nothing here is run
//! on a development machine: the tests load BPF-LSM programs and mount.
//!
//! The test program plays every part. Started with `BPF_ACTOR` set, its `actor` test is one
//! process of the scene (an attacker, the daemon, an allowed program): it joins a control group
//! and drops to a user if told to, makes one call and exits with 0 for success, 1 for a refusal
//! (`EPERM` or `EACCES`) and 2 for anything else. Every refusal is first shown to succeed
//! without the guard (open, the four injections, `TRACEME`, a traced exec, both crash signals and
//! the unmount), so a refusal can only be the guard's.
#![cfg(all(target_os = "linux", feature = "bpf-lsm"))]
#![expect(unsafe_code, reason = "the calls under test have no safe wrapper")]
#![expect(
    clippy::print_stdout,
    reason = "the guest's log is the record of the run"
)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crypthix_hardening::bpf::heartbeat::{Monitor, Reason, judge};
use crypthix_hardening::bpf::layout::{FileKey, KIND_ALLOWED, KIND_DAEMON, kernel_dev};
use crypthix_hardening::bpf::loader::{Guard, LoadConfig};

const DAEMON_UID: u32 = 990;
const HUMAN: u32 = 1000;

// ----- the actors ------------------------------------------------------------------------

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn code(result: Result<(), i32>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(e) => {
            println!("errno {e}");
            if e == libc::EPERM || e == libc::EACCES {
                1
            } else {
                2
            }
        }
    }
}

fn arg<'a>(words: &'a [&'a str], at: usize) -> &'a str {
    words.get(at).copied().expect("an argument")
}

fn number(words: &[&str], at: usize) -> i64 {
    arg(words, at).parse().expect("a number")
}

#[expect(clippy::too_many_lines, reason = "one arm for each call under test")]
fn actor_body(spec: &str) -> i32 {
    let words: Vec<&str> = spec.split(' ').collect();
    match arg(&words, 0) {
        "open" => code(
            fs::File::open(arg(&words, 1))
                .and_then(|mut f| match f.read(&mut [0_u8; 1]) {
                    // A folder opens but cannot be read: the open is what is on trial.
                    Err(e) if e.raw_os_error() == Some(libc::EISDIR) => Ok(0),
                    other => other,
                })
                .map(drop)
                .map_err(|e| e.raw_os_error().unwrap_or(0)),
        ),
        "ptrace" => {
            let pid = i32::try_from(number(&words, 1)).expect("pid");
            // SAFETY: plain integers; the target is a process of this test.
            let attached = unsafe { libc::ptrace(libc::PTRACE_ATTACH, pid, 0, 0) };
            if attached == -1 {
                return code(Err(errno()));
            }
            // SAFETY: waits for the process just attached to, then lets it go.
            unsafe {
                libc::waitpid(pid, std::ptr::null_mut(), 0);
                libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0);
            }
            0
        }
        "vmread" => {
            let pid = i32::try_from(number(&words, 1)).expect("pid");
            let mut buffer = [0_u8; 8];
            let local = libc::iovec {
                iov_base: buffer.as_mut_ptr().cast(),
                iov_len: 8,
            };
            let remote = libc::iovec {
                iov_base: usize::try_from(number(&words, 2)).expect("addr") as *mut libc::c_void,
                iov_len: 8,
            };
            // SAFETY: the local iovec is this buffer; the remote one is only read by the kernel.
            let got = unsafe {
                libc::process_vm_readv(pid, &raw const local, 1, &raw const remote, 1, 0)
            };
            code(if got == 8 { Ok(()) } else { Err(errno()) })
        }
        "procmem" => {
            let file = match fs::File::open(format!("/proc/{}/mem", arg(&words, 1))) {
                Ok(file) => file,
                Err(e) => return code(Err(e.raw_os_error().unwrap_or(0))),
            };
            let mut buffer = [0_u8; 8];
            let at = u64::try_from(number(&words, 2)).expect("addr");
            code(
                std::os::unix::fs::FileExt::read_exact_at(&file, &mut buffer, at)
                    .map_err(|e| e.raw_os_error().unwrap_or(0)),
            )
        }
        "getfd" => {
            let pid = number(&words, 1);
            // SAFETY: pidfd_open and pidfd_getfd take integers; the descriptors are closed.
            unsafe {
                let pidfd = libc::syscall(libc::SYS_pidfd_open, pid, 0);
                if pidfd < 0 {
                    return code(Err(errno()));
                }
                let got = libc::syscall(libc::SYS_pidfd_getfd, pidfd, 0, 0);
                if got < 0 {
                    return code(Err(errno()));
                }
                libc::close(i32::try_from(got).expect("fd"));
            }
            0
        }
        "kill" => {
            let pid = i32::try_from(number(&words, 1)).expect("pid");
            let sig = i32::try_from(number(&words, 2)).expect("signal");
            // SAFETY: a signal to a process of this test.
            let sent = unsafe { libc::kill(pid, sig) };
            code(if sent == 0 { Ok(()) } else { Err(errno()) })
        }
        "umount" => {
            let path = std::ffi::CString::new(arg(&words, 1)).expect("a path");
            // SAFETY: a NUL-terminated path.
            let done = unsafe { libc::umount2(path.as_ptr(), 0) };
            code(if done == 0 { Ok(()) } else { Err(errno()) })
        }
        "traceme" => {
            // SAFETY: fork, then only async-signal-safe calls in the child; the child asks its
            // parent (this process) to trace it and reports the answer as its exit code.
            unsafe {
                let child = libc::fork();
                if child == 0 {
                    let done = libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
                    libc::_exit(if done == 0 { 0 } else { errno() });
                }
                let mut status = 0;
                libc::waitpid(child, &raw mut status, 0);
                if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) != 0 {
                    return code(Err(libc::WEXITSTATUS(status)));
                }
                0
            }
        }
        "exec_traced" => {
            let path = std::ffi::CString::new(arg(&words, 1)).expect("a path");
            // SAFETY: fork, then only async-signal-safe calls in the child before exec.
            unsafe {
                let child = libc::fork();
                if child == 0 {
                    libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
                    let argv = [path.as_ptr(), std::ptr::null()];
                    libc::execv(path.as_ptr(), argv.as_ptr());
                    libc::_exit(errno());
                }
                let mut status = 0;
                libc::waitpid(child, &raw mut status, 0);
                if libc::WIFSTOPPED(status) {
                    libc::kill(child, libc::SIGKILL);
                    libc::waitpid(child, &raw mut status, 0);
                    return 0;
                }
                code(Err(libc::WEXITSTATUS(status)))
            }
        }
        "sleep" => {
            let buffer = Box::new([7_u8; 64]);
            let mut pid = std::process::id();
            if words.get(2) == Some(&"fork") {
                // A child that never execs: what it is comes from its parent.
                // SAFETY: fork in a single-threaded test process.
                let child = unsafe { libc::fork() };
                if child > 0 {
                    std::thread::sleep(Duration::from_secs(60));
                    return 0;
                }
                pid = std::process::id();
            }
            let file = PathBuf::from(arg(&words, 1));
            let temp = file.with_extension("tmp");
            fs::write(&temp, format!("{pid} {}", buffer.as_ptr() as usize)).expect("writes");
            fs::rename(&temp, &file).expect("renames");
            std::thread::sleep(Duration::from_secs(60));
            i32::from(buffer[0] == 0)
        }
        other => panic!("no actor {other}"),
    }
}

fn become_user(uid: u32) {
    // SAFETY: drops the group and user of this process.
    unsafe {
        assert_eq!(libc::setresgid(uid, uid, uid), 0, "setresgid");
        assert_eq!(libc::setresuid(uid, uid, uid), 0, "setresuid");
        // A change of user makes a process non-dumpable, which alone would refuse a tracer.
        assert_eq!(
            libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0),
            0,
            "dumpable"
        );
    }
}

/// The part this binary plays when a test started it with `BPF_ACTOR`.
#[test]
#[ignore = "slow: run at phase end; needs a VM"]
fn actor() {
    let Ok(spec) = std::env::var("BPF_ACTOR") else {
        return;
    };
    if let Ok(cgroup) = std::env::var("BPF_CGROUP") {
        fs::write(Path::new(&cgroup).join("cgroup.procs"), "0").expect("joins the control group");
    }
    if let Ok(uid) = std::env::var("BPF_UID") {
        become_user(uid.parse().expect("a user"));
    }
    std::process::exit(actor_body(&spec));
}

// ----- the scene -------------------------------------------------------------------------

struct Scene {
    dir: PathBuf,
    attacker_exe: PathBuf,
    daemon_exe: PathBuf,
    allowed_exe: PathBuf,
    shard: PathBuf,
    shards: PathBuf,
    mount: PathBuf,
}

fn vm_dir() -> PathBuf {
    assert_eq!(
        rustix::process::geteuid().as_raw(),
        0,
        "this test runs only as root inside the throwaway virtual machine"
    );
    let dir = PathBuf::from(
        std::env::var_os("CRYPTHIX_VM_DIR").expect("CRYPTHIX_VM_DIR names a folder in the guest"),
    );
    assert!(
        fs::read_to_string("/proc/mounts")
            .expect("mounts")
            .lines()
            .any(|l| {
                let mut f = l.split(' ');
                f.next() == Some("tmpfs") && f.next().is_some_and(|m| dir.starts_with(m))
            }),
        "CRYPTHIX_VM_DIR must be on a tmpfs of the guest"
    );
    dir
}

fn scene(name: &str) -> Scene {
    let base = vm_dir();
    let dir = base.join(name);
    drop(fs::remove_dir_all(&dir));
    let shards = dir.join("store/shards");
    fs::create_dir_all(shards.join("ab")).expect("shards");
    fs::create_dir_all(dir.join("mnt")).expect("mount point");
    // Where a sleeper, which has dropped to a user of its own, leaves its note.
    fs::create_dir_all(dir.join("run")).expect("run");
    fs::set_permissions(dir.join("run"), fs::Permissions::from_mode(0o777)).expect("chmod");
    for folder in [
        base.clone(),
        dir.clone(),
        dir.join("store"),
        shards.clone(),
        shards.join("ab"),
        dir.join("mnt"),
    ] {
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let shard = shards.join("ab").join(format!("ab{}.chx", "0".repeat(62)));
    fs::write(&shard, b"ciphertext").expect("shard");
    fs::set_permissions(&shard, fs::Permissions::from_mode(0o644)).expect("chmod");
    let attacker_exe = std::env::current_exe().expect("exe");
    let copy = |to: &str| {
        let to = dir.join(to);
        fs::copy(&attacker_exe, &to).expect("copies");
        fs::set_permissions(&to, fs::Permissions::from_mode(0o755)).expect("chmod");
        to
    };
    let daemon_exe = copy("daemon-exe");
    let allowed_exe = copy("allowed-exe");
    rustix::mount::mount(
        "tmpfs",
        dir.join("mnt"),
        "tmpfs",
        rustix::mount::MountFlags::empty(),
        None,
    )
    .expect("mounts a tmpfs");
    Scene {
        mount: dir.join("mnt"),
        shard,
        shards,
        daemon_exe,
        allowed_exe,
        attacker_exe,
        dir,
    }
}

fn actor_command(exe: &Path, spec: &str, uid: Option<u32>, cgroup: Option<&Path>) -> Command {
    let mut command = Command::new(exe);
    command
        .args([
            "--exact",
            "actor",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BPF_ACTOR", spec)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(uid) = uid {
        command.env("BPF_UID", uid.to_string());
    }
    if let Some(cgroup) = cgroup {
        command.env("BPF_CGROUP", cgroup);
    }
    command
}

/// Runs one actor to the end and returns its exit code.
fn run(exe: &Path, spec: &str, uid: Option<u32>) -> i32 {
    println!("run {spec}");
    actor_command(exe, spec, uid, None)
        .status()
        .expect("runs")
        .code()
        .unwrap_or(99)
}

struct Sleeper {
    child: Child,
    pid: i64,
    addr: i64,
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

#[expect(
    clippy::zombie_processes,
    reason = "the Sleeper kills and waits for it when dropped"
)]
fn sleeper(scene: &Scene, exe: &Path, uid: u32, extra: &str) -> Sleeper {
    static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file = scene.dir.join(format!("run/sleeper{n}"));
    let spec = format!("sleep {} {extra}", file.display());
    // The daemon starts as its user, as the daemon's service does, and not as root that drops
    // to it afterwards: the exec record names the user the exec was made by, which is what
    // tells the daemon's own records from the rest. The others drop to their user after the exec.
    let mut command = if uid == DAEMON_UID {
        let mut command = actor_command(exe, spec.trim_end(), None, None);
        std::os::unix::process::CommandExt::uid(&mut command, uid);
        command
    } else {
        actor_command(exe, spec.trim_end(), Some(uid), None)
    };
    let child = command.spawn().expect("starts");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(text) = fs::read_to_string(&file) {
            let mut parts = text.split(' ');
            let pid = parts.next().and_then(|p| p.parse().ok()).expect("a pid");
            let addr = parts
                .next()
                .and_then(|p| p.parse().ok())
                .expect("an address");
            return Sleeper { child, pid, addr };
        }
        assert!(Instant::now() < deadline, "the sleeper did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What each attack on a process shows: the same calls, from `HUMAN`'s own program.
fn attacks(scene: &Scene, target: &Sleeper) -> [(&'static str, i32); 4] {
    let a = &scene.attacker_exe;
    let pid = target.pid;
    let addr = target.addr;
    [
        ("ptrace", run(a, &format!("ptrace {pid}"), Some(HUMAN))),
        (
            "process_vm_readv",
            run(a, &format!("vmread {pid} {addr}"), Some(HUMAN)),
        ),
        (
            "/proc/pid/mem",
            run(a, &format!("procmem {pid} {addr}"), Some(HUMAN)),
        ),
        ("pidfd_getfd", run(a, &format!("getfd {pid}"), Some(HUMAN))),
    ]
}

fn prepare_host() {
    // The guest's Yama setting would refuse a same-user attach by itself; the guard is on trial.
    fs::write("/proc/sys/kernel/yama/ptrace_scope", "0").expect("yama off in the guest");
    let mounted = fs::read_to_string("/proc/mounts")
        .expect("mounts")
        .contains(" /sys/fs/bpf bpf ");
    if !mounted {
        rustix::mount::mount(
            "bpf",
            "/sys/fs/bpf",
            "bpf",
            rustix::mount::MountFlags::empty(),
            None,
        )
        .expect("mounts bpffs");
    }
}

fn load_guard(scene: &Scene) -> Guard {
    let mut guard = Guard::load(&LoadConfig {
        pin_dir: "/sys/fs/bpf/crypthix".into(),
        daemon_uid: DAEMON_UID,
        helper_tgid: std::process::id(),
    })
    .expect("the guard loads and attaches in the guest");
    let wanted: HashMap<FileKey, u8> = HashMap::from([
        (guard.learn(&scene.daemon_exe).expect("learns"), KIND_DAEMON),
        (
            guard.learn(&scene.allowed_exe).expect("learns"),
            KIND_ALLOWED,
        ),
    ]);
    guard.set_protected(&wanted).expect("protects");
    let shards = HashSet::from([guard
        .learn(&scene.shards)
        .expect("learns the shards folder")]);
    guard.set_shard_dirs(&shards).expect("shard folders");
    let st_dev = fs::metadata(&scene.mount).expect("stat").dev();
    let dev = kernel_dev(st_dev).expect("a device the kernel can number");
    guard
        .set_vault_devs(&HashSet::from([dev]))
        .expect("vault devices");
    guard
}

#[test]
#[ignore = "slow: run at phase end; needs a VM"]
#[expect(clippy::too_many_lines, reason = "one scene, read top to bottom")]
fn vm_guard_refuses_shard_opens_and_injection_and_lets_the_daemon_work() {
    prepare_host();
    let scene = scene("guard");
    // The controls: with no guard every call below succeeds.
    let a = &scene.attacker_exe;
    let shard = scene.shard.display().to_string();
    assert_eq!(
        run(a, &format!("open {shard}"), Some(HUMAN)),
        0,
        "control: open"
    );
    let target = sleeper(&scene, &scene.allowed_exe, HUMAN, "");
    for (name, result) in attacks(&scene, &target) {
        assert_eq!(result, 0, "control: {name} works without the guard");
    }
    assert_eq!(run(a, "traceme", Some(HUMAN)), 0, "control: traceme");
    let exec_allowed = format!("exec_traced {}", scene.allowed_exe.display());
    assert_eq!(
        run(a, &exec_allowed, Some(HUMAN)),
        0,
        "control: traced exec"
    );
    drop(target);
    // Crash signals reach a stranger's process, and root unmounts a mount, with no guard.
    for sig in [6, 11] {
        let victim = sleeper(&scene, &scene.allowed_exe, HUMAN, "");
        assert_eq!(
            run(a, &format!("kill {} {sig}", victim.pid), Some(HUMAN)),
            0,
            "control: signal {sig} to a stranger's process"
        );
    }
    let spare = scene.dir.join("spare-mount");
    fs::create_dir_all(&spare).expect("folder");
    rustix::mount::mount(
        "tmpfs",
        &spare,
        "tmpfs",
        rustix::mount::MountFlags::empty(),
        None,
    )
    .expect("mounts a spare tmpfs");
    assert_eq!(
        run(a, &format!("umount {}", spare.display()), None),
        0,
        "control: root unmounts"
    );

    let mut guard = load_guard(&scene);

    // Shards: the daemon's own executable and user open them, nobody else.
    println!("shards");
    assert_eq!(
        run(
            &scene.daemon_exe,
            &format!("open {shard}"),
            Some(DAEMON_UID)
        ),
        0,
        "daemon"
    );
    assert_eq!(
        run(a, &format!("open {shard}"), Some(HUMAN)),
        1,
        "a user's program"
    );
    assert_eq!(run(a, &format!("open {shard}"), None), 1, "root's program");
    assert_eq!(
        run(a, &format!("open {shard}"), Some(DAEMON_UID)),
        1,
        "the daemon's user, another file"
    );
    assert_eq!(
        run(&scene.daemon_exe, &format!("open {shard}"), Some(HUMAN)),
        1,
        "the daemon's file under another user"
    );
    assert_eq!(
        run(a, &format!("open {}", scene.shards.display()), Some(HUMAN)),
        0,
        "the folder itself"
    );

    // A control group makes a process the daemon's, whatever it runs.
    println!("cgroup");
    let cgroup = Path::new("/sys/fs/cgroup/crypthix-vm");
    drop(fs::remove_dir(cgroup));
    fs::create_dir(cgroup).expect("a control group");
    guard
        .set_daemon_cgroups(&HashSet::from([fs::metadata(cgroup).expect("stat").ino()]))
        .expect("cgroups");
    let status = actor_command(a, &format!("open {shard}"), Some(HUMAN), Some(cgroup))
        .status()
        .expect("runs");
    assert_eq!(
        status.code(),
        Some(0),
        "a process in the daemon's group opens a shard"
    );
    guard.set_daemon_cgroups(&HashSet::new()).expect("cgroups");
    let status = actor_command(a, &format!("open {shard}"), Some(HUMAN), Some(cgroup))
        .status()
        .expect("runs");
    assert_eq!(
        status.code(),
        Some(1),
        "the same group is nothing once the map is empty"
    );
    drop(fs::remove_dir(cgroup));

    // An allowed program and the daemon cannot be attached to.
    println!("injection");
    let allowed = sleeper(&scene, &scene.allowed_exe, HUMAN, "");
    for (name, result) in attacks(&scene, &allowed) {
        assert_eq!(result, 1, "{name} into an allowed program");
    }
    assert_eq!(
        run(a, "traceme", Some(HUMAN)),
        0,
        "an ordinary program may ask to be traced"
    );
    let daemon = sleeper(&scene, &scene.daemon_exe, DAEMON_UID, "");
    for (name, result) in attacks(&scene, &daemon) {
        assert_eq!(result, 1, "{name} into the daemon");
    }
    // The resolver's reads stay open (PTRACE_MODE_READ).
    assert_eq!(
        run(
            a,
            &format!("open /proc/{}/cmdline", allowed.pid),
            Some(HUMAN)
        ),
        0,
        "ps still reads an allowed program"
    );
    // A child that never execs keeps the protection.
    let forked = sleeper(&scene, &scene.allowed_exe, HUMAN, "fork");
    assert_eq!(
        run(a, &format!("ptrace {}", forked.pid), Some(HUMAN)),
        1,
        "a forked child"
    );
    // A program asking to be traced is refused, and a protected image is not run under a tracer.
    assert_eq!(
        run(&scene.allowed_exe, "traceme", Some(HUMAN)),
        1,
        "an allowed program asks"
    );
    assert_eq!(
        run(a, &exec_allowed, Some(HUMAN)),
        1,
        "an allowed image under the user's tracer"
    );
    assert_eq!(
        run(a, "exec_traced /bin/true", Some(HUMAN)),
        0,
        "an ordinary image under a tracer"
    );

    // Crash signals (M-22): refused from a stranger, allowed from the process's parent (this
    // test started the sleeper), and the signals that do not dump core are not touched.
    println!("signals");
    assert_eq!(
        run(a, &format!("kill {} 6", allowed.pid), Some(HUMAN)),
        1,
        "SIGABRT from a stranger"
    );
    assert_eq!(
        run(a, &format!("kill {} 11", daemon.pid), Some(HUMAN)),
        1,
        "SIGSEGV to the daemon"
    );
    let pid = i32::try_from(allowed.pid).expect("pid");
    // SAFETY: signal 0 only checks; then SIGABRT from the parent, to a sleeper of this test.
    unsafe {
        assert_eq!(libc::kill(pid, 0), 0, "a check is not a crash signal");
        assert_eq!(libc::kill(pid, libc::SIGABRT), 0, "from its parent");
    }

    // The vault mount: only this process, the helper, takes it down.
    println!("unmount");
    let mount = scene.mount.display().to_string();
    assert_eq!(
        run(a, &format!("umount {mount}"), None),
        1,
        "root, not the helper"
    );
    let path = std::ffi::CString::new(mount).expect("path");
    // SAFETY: unmounts the tmpfs this test mounted.
    assert_eq!(unsafe { libc::umount2(path.as_ptr(), 0) }, 0, "the helper");

    // The exec-time record (M-20).
    println!("records");
    let marked = sleeper(&scene, &scene.allowed_exe, HUMAN, "");
    let stat = fs::read_to_string(format!("/proc/{}/stat", marked.pid)).expect("stat");
    let ticks: u64 = stat
        .rsplit_once(") ")
        .expect("stat shape")
        .1
        .split(' ')
        .nth(19)
        .and_then(|t| t.parse().ok())
        .expect("start time");
    let record = guard
        .exec_record(u32::try_from(marked.pid).expect("pid"), ticks)
        .expect("reads")
        .expect("the exec of a protected program left a record");
    let learned = guard.learn(&scene.allowed_exe).expect("learns");
    assert_eq!((record.dev, record.ino), (learned.dev, learned.ino));
    assert_eq!(record.kind, u32::from(KIND_ALLOWED));
    assert!(
        guard.exec_record(1, 1).expect("reads").is_none(),
        "no record for a process that is not protected"
    );

    // The daemon's own record is in a map of its own, which a loop of execs by another user
    // cannot evict (M-20, R-133): more execs than the table of other records holds (the oldest of those go, as a bounded table must).
    println!("daemon records");
    let daemon_pid = u32::try_from(daemon.pid).expect("pid");
    let stat = fs::read_to_string(format!("/proc/{daemon_pid}/stat")).expect("stat");
    let daemon_ticks: u64 = stat
        .rsplit_once(") ")
        .expect("stat shape")
        .1
        .split(' ')
        .nth(19)
        .and_then(|t| t.parse().ok())
        .expect("start time");
    let before = guard
        .exec_record(daemon_pid, daemon_ticks)
        .expect("reads")
        .expect("the daemon's exec left a record");
    assert_eq!(before.kind, u32::from(KIND_DAEMON));
    assert_eq!(before.uid, DAEMON_UID, "made by the daemon's user");
    for _ in 0..4_300 {
        run(&scene.allowed_exe, "open /nonexistent", Some(HUMAN));
    }
    let after = guard
        .exec_record(daemon_pid, daemon_ticks)
        .expect("reads")
        .expect("the daemon's record is still there after a flood of execs by another user");
    assert_eq!(after, before);

    // The heartbeat sees a whole guard, then a missing pin.
    println!("heartbeat");
    let mut monitor = Monitor::new();
    for _ in 0..2 {
        let seen = guard.tick().expect("tick");
        assert_eq!(judge(&seen), None, "{seen:?}");
        let _ = monitor.observe(Some(&seen));
    }
    assert!(monitor.is_full());
    fs::remove_file("/sys/fs/bpf/crypthix/guard_sb_umount").expect("removes a pin");
    let seen = guard.tick().expect("tick");
    assert_eq!(
        judge(&seen),
        Some(Reason::Detached(vec!["guard_sb_umount".to_owned()]))
    );
    drop(allowed);
    drop(daemon);
    drop(forked);
    drop(marked);

    // Without the pins and descriptors the programs are gone: the same attack works again.
    guard.unpin_all();
    let after = sleeper(&scene, &scene.allowed_exe, HUMAN, "");
    assert_eq!(
        run(a, &format!("ptrace {}", after.pid), Some(HUMAN)),
        0,
        "the guard is gone"
    );
    let _ = std::io::stdout().flush();
}

fn load_for_telemetry() -> Guard {
    let mut guard = Guard::load(&LoadConfig {
        pin_dir: "/sys/fs/bpf/crypthix-tele".into(),
        daemon_uid: DAEMON_UID,
        helper_tgid: std::process::id(),
    })
    .expect("the guard loads and attaches in the guest");
    guard.start_telemetry().expect("the telemetry starts");
    guard
}

/// The telemetry against the real kernel (O6, M-148): it names the process by the executable's
/// file, counts opens, renames and removals of the process and of its tree, sees exec, fork and
/// exit, never blocks anything, and counts what the ring buffer could not take (never silent).
#[test]
#[ignore = "slow: run at phase end; needs a VM"]
#[expect(clippy::too_many_lines, reason = "one scene, read top to bottom")]
fn vm_telemetry_counts_by_program_and_counts_what_it_drops() {
    use crypthix_hardening::bpf::layout::TELE_RING_BYTES;
    use crypthix_hardening::bpf::telemetry::{EVENT_EXEC, EVENT_EXIT, EVENT_FORK, EVENT_SIZE};

    prepare_host();
    let dir = vm_dir().join("telemetry");
    drop(fs::remove_dir_all(&dir));
    fs::create_dir_all(&dir).expect("folder");
    let mut guard = load_for_telemetry();
    let me = std::process::id();
    let my_exe = fs::metadata("/proc/self/exe").expect("exe");
    let mine = FileKey {
        dev: kernel_dev(my_exe.dev()).expect("a device the kernel can number"),
        ino: my_exe.ino(),
    };
    // Drain what the load left in the ring.
    drop(guard.read_telemetry().expect("reads"));

    // 1. Exec, fork and exit of a short program, named by its file, with this process as parent.
    // The program is a copy on the guest's tmpfs: the kernel names the file of an executable on
    // an overlay or a network file system by the lower file, which `stat` does not show.
    let true_copy = dir.join("true-copy");
    fs::copy("/usr/bin/true", &true_copy).expect("copies");
    fs::set_permissions(&true_copy, fs::Permissions::from_mode(0o755)).expect("mode");
    let true_exe = fs::metadata(&true_copy).expect("true");
    let true_key = FileKey {
        dev: kernel_dev(true_exe.dev()).expect("device"),
        ino: true_exe.ino(),
    };
    for _ in 0..10 {
        assert!(Command::new(&true_copy).status().expect("runs").success());
    }
    std::thread::sleep(Duration::from_millis(200));
    let read = guard.read_telemetry().expect("reads");
    let kinds = |kind: u32| read.events.iter().filter(|e| e.kind == kind).count();
    println!(
        "events: exec {} fork {} exit {}, drops {}",
        kinds(EVENT_EXEC),
        kinds(EVENT_FORK),
        kinds(EVENT_EXIT),
        read.drops
    );
    assert!(kinds(EVENT_EXEC) >= 10 && kinds(EVENT_FORK) >= 10 && kinds(EVENT_EXIT) >= 10);
    assert!(
        read.events
            .iter()
            .any(|e| e.kind == EVENT_EXEC && e.exe == true_key && e.ptgid == me),
        "an exec of /usr/bin/true is named by its file, with this process as its parent"
    );
    assert_eq!(read.drops, 0, "nothing was lost at this rate");

    // 2. Counts of this process: opens, renames and removals, by the file of its executable.
    for n in 0..200 {
        let from = dir.join(format!("a{n}"));
        fs::write(&from, b"x").expect("writes");
        drop(fs::read(&from));
        let to = dir.join(format!("b{n}"));
        fs::rename(&from, &to).expect("renames");
        fs::remove_file(&to).expect("removes");
    }
    let read = guard.read_telemetry().expect("reads");
    let row = read
        .rates
        .iter()
        .find(|r| r.tgid == me)
        .expect("this process has a row in the rate table");
    println!("my row: {row:?}");
    println!("this process runs {mine:?}");
    assert!(row.counts.opens >= 400, "opens: {:?}", row.counts);
    assert!(row.counts.renames >= 200, "renames: {:?}", row.counts);
    assert!(row.counts.unlinks >= 200, "removals: {:?}", row.counts);

    // 3. The programs only count: the same calls succeed with the telemetry running (above). A
    // hard link is the same inode under another name: the telemetry names no program by its
    // path, so the second name is the same program.
    let link = dir.join("not-true");
    fs::hard_link(&true_copy, &link).expect("a second name on the same file system");
    assert!(Command::new(&link).status().expect("runs").success());
    std::thread::sleep(Duration::from_millis(100));
    let read = guard.read_telemetry().expect("reads");
    assert!(
        read.events
            .iter()
            .any(|e| e.kind == EVENT_EXEC && e.exe == true_key),
        "a second name of the file is the same program"
    );

    // 4. A flood nobody reads: the ring takes its size in events and the rest is counted as
    // drops, reported by the read (and never silent). The reads that follow work again.
    // A record takes its 56 bytes and the ring's 8-byte header.
    let capacity = TELE_RING_BYTES as usize / (EVENT_SIZE + 8);
    let starts = capacity / 3 + 600;
    for _ in 0..starts {
        // A fork and an exit are two events, an exec a third.
        assert!(Command::new(&true_copy).status().expect("runs").success());
    }
    let read = guard.read_telemetry().expect("reads");
    println!(
        "flood of {starts} programs: events read {}, left in ring {}, drops {}",
        read.events.len(),
        read.left_in_ring,
        read.drops
    );
    assert!(
        read.events.len() <= crypthix_hardening::bpf::telemetry::MAX_EVENTS_PER_TICK,
        "one read is bounded"
    );
    assert!(
        read.drops > 0,
        "{starts} programs without a read overran a ring of {capacity} events: the loss is counted"
    );
    // Drain the rest in reads of bounded size; the ring serves again.
    for _ in 0..10 {
        if guard.read_telemetry().expect("reads").left_in_ring == 0 {
            break;
        }
    }
    drop(Command::new(&true_copy).status());
    std::thread::sleep(Duration::from_millis(100));
    let after = guard.read_telemetry().expect("reads");
    assert!(
        after.events.iter().any(|e| e.kind == EVENT_EXEC),
        "the ring takes events again after it was read"
    );
    assert!(after.drops >= read.drops, "the drop count never goes down");

    guard.unpin_all();
    drop(fs::remove_dir_all(&dir));
}

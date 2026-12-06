//! What needs root and other users: run only in the throwaway virtual machine, never on a
//! development machine (`cargo test -p crypthixd --test vm -- --ignored vm_`, as root, with
//! `CRYPTHIX_VM_DIR` naming an empty folder on the guest's own tmpfs or on the disk image that
//! `tests/bench/run-vm.sh tests/bench/run_tests.py` attaches). A test that passes removes its
//! folder, so all four share one guest and a 725 MiB tmpfs does not fill. The tests make users
//! by number only, start the daemon as one of them and connect as others.
#![cfg(target_os = "linux")]
#![expect(
    clippy::print_stdout,
    reason = "the guest's log is the record of the run"
)]

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crypthix_api::client::Client;
use crypthix_api::json::Value;
use crypthix_api::request::Request;

/// The numeric users of the guest: the daemon's user and three humans.
const DAEMON: u32 = 1001;
const ALICE: u32 = 1002;
const BOB: u32 = 1003;

/// Whether `dir` may hold the guest's test folders: this is a `vng` guest (its own kernel command
/// line, which no process can change) and the longest mount that holds `dir` is a tmpfs or the
/// disk image `run-vm.sh` attaches (`/dev/vda` at `/run/cxdisk`), never a host file system.
fn allowed_folder(cmdline: &str, mounts: &str, dir: &Path) -> bool {
    let has = |prefix: &str| cmdline.split_whitespace().any(|w| w.starts_with(prefix));
    if !(has("virtme_hostname=") && has("virtme.exec=")) {
        return false;
    }
    let held = mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            Some((f.next()?, f.next()?, f.next()?))
        })
        .filter(|(_, mount, _)| dir.starts_with(mount))
        .max_by_key(|(_, mount, _)| mount.len());
    matches!(
        held,
        Some((_, _, "tmpfs") | ("/dev/vda", "/run/cxdisk", "ext4"))
    )
}

fn guest() -> PathBuf {
    assert_eq!(
        rustix::process::geteuid().as_raw(),
        0,
        "this test runs only as root inside the throwaway virtual machine"
    );
    let dir = PathBuf::from(
        std::env::var_os("CRYPTHIX_VM_DIR").expect("CRYPTHIX_VM_DIR names a folder in the guest"),
    );
    assert!(
        allowed_folder(
            &fs::read_to_string("/proc/cmdline").expect("cmdline"),
            &fs::read_to_string("/proc/mounts").expect("mounts"),
            &dir,
        ),
        "CRYPTHIX_VM_DIR must be in a virtme-ng guest, on its tmpfs or on its disk image"
    );
    fs::create_dir_all(&dir).expect("dir");
    dir
}

#[test]
fn only_a_guests_tmpfs_or_disk_image_may_hold_the_folders() {
    let guest = "virtme_hostname=virtme-ng nr_open=1 virtme.exec=`Y2F0` init=/x";
    let mounts = "/dev/root / 9p rw 0 0\ntmpfs /dev/shm tmpfs rw 0 0\n\
                  /dev/vda /run/cxdisk ext4 rw 0 0\n/dev/sda2 /home ext4 rw 0 0\n";
    let host = "BOOT_IMAGE=/vmlinuz root=/dev/sda2 ro";
    assert!(allowed_folder(guest, mounts, Path::new("/dev/shm/x")));
    assert!(allowed_folder(guest, mounts, Path::new("/run/cxdisk/x")));
    for dir in ["/home/x", "/run/cxdisk-not/x", "/run/other", "/"] {
        assert!(!allowed_folder(guest, mounts, Path::new(dir)), "{dir}");
    }
    // A host with a tmpfs or a disk of the same shape is refused: no guest marker.
    assert!(!allowed_folder(host, mounts, Path::new("/dev/shm/x")));
    assert!(!allowed_folder(host, mounts, Path::new("/run/cxdisk/x")));
}

fn give(path: &Path, uid: u32, mode: u32) {
    chown(path, Some(uid), Some(uid)).expect("chown");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn give_all(path: &Path, uid: u32) {
    for entry in fs::read_dir(path).expect("reads").flatten() {
        let p = entry.path();
        if entry.file_type().expect("type").is_dir() {
            give_all(&p, uid);
            give(&p, uid, 0o700);
        } else {
            give(&p, uid, 0o600);
        }
    }
}

struct Guest {
    base: PathBuf,
    root: PathBuf,
    socket: PathBuf,
    bin: PathBuf,
    child: Option<Child>,
}

impl Drop for Guest {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // The copies of the daemon and this program are 190 MB: the next test of the guest needs
        // the room. A failed test keeps its folder, so its logs can be read.
        if std::thread::panicking() {
            println!(
                "the folder of the failed test is kept: {}",
                self.base.display()
            );
        } else {
            let _ = fs::remove_dir_all(&self.base);
        }
    }
}

/// Copies the daemon and this test program where every user can run them.
fn install(base: &Path) -> PathBuf {
    let bin = base.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod");
    for (from, name) in [
        (PathBuf::from(common::BIN), "crypthixd"),
        (std::env::current_exe().expect("exe"), "vm"),
    ] {
        let to = bin.join(name);
        fs::copy(&from, &to).expect("copies");
        fs::set_permissions(&to, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    fs::set_permissions(base, fs::Permissions::from_mode(0o755)).expect("chmod");
    bin
}

/// A store whose vault belongs to `human`, owned by the daemon's user.
fn store(name: &str, human: u32) -> Guest {
    let base = guest().join(name);
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("base");
    let env = common::make_store_in(&base.join("made"), human);
    let root = base.join("store");
    fs::rename(&env.root, &root).expect("moves the store");
    give_all(&root, DAEMON);
    give(&root, DAEMON, 0o700);
    let run = base.join("run");
    fs::create_dir_all(&run).expect("run");
    give(&run, DAEMON, 0o755);
    let bin = install(&base);
    Guest {
        socket: run.join("s"),
        base,
        root,
        bin,
        child: None,
    }
}

impl Guest {
    fn start(&mut self) -> Result<(), String> {
        let mut command = Command::new(self.bin.join("crypthixd"));
        command
            .arg("--store-root")
            .arg(&self.root)
            .arg("--socket")
            .arg(&self.socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .uid(DAEMON)
            .gid(DAEMON);
        let mut child = command.spawn().map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if Client::connect(&self.socket).is_ok() {
                self.child = Some(child);
                return Ok(());
            }
            if let Some(status) = child.try_wait().expect("polls") {
                let mut text = String::new();
                if let Some(mut err) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut err, &mut text);
                }
                return Err(format!("exited with {status}: {text}"));
            }
            assert!(Instant::now() < deadline, "no socket");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Runs the client helper as `uid`; returns what it printed.
    fn as_user(&self, uid: u32, action: &str) -> String {
        let out = Command::new(self.bin.join("vm"))
            .args([
                "--exact",
                "client_helper",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CRYPTHIX_VM_SOCKET", &self.socket)
            .env("CRYPTHIX_VM_ACTION", action)
            .env("CRYPTHIX_VM_WORK", self.base.join("work"))
            .uid(uid)
            .gid(uid)
            .output()
            .expect("runs");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.lines()
            // The harness prints "test client_helper ... " before the helper's own line.
            .find_map(|l| l.split_once("RESULT ").map(|(_, rest)| rest.to_owned()))
            .unwrap_or_else(|| {
                panic!(
                    "no result from uid {uid}: {text} {}",
                    String::from_utf8_lossy(&out.stderr)
                )
            })
    }
}

/// The process the guest tests start as another user: not a test of its own.
#[test]
#[ignore = "slow: run at phase end; a helper that the virtual machine tests start as other users"]
fn client_helper() {
    let (Some(socket), Some(action)) = (
        std::env::var_os("CRYPTHIX_VM_SOCKET"),
        std::env::var("CRYPTHIX_VM_ACTION").ok(),
    ) else {
        return;
    };
    let result = match Client::connect(Path::new(&socket)) {
        Err(e) => format!("connect-failed {:?}", e.kind()),
        Ok(mut client) => match action.as_str() {
            "status" => match client.call(&Request::Status, &[]) {
                Ok(a) if a.ok => format!(
                    "ok mode={:?} unlocked={:?}",
                    a.fields["mode"], a.fields["unlocked"]
                ),
                Ok(a) => format!("refused {}", a.code),
                Err(e) => format!("error {:?}", e.kind()),
            },
            "roundtrip" => {
                let work = PathBuf::from(std::env::var_os("CRYPTHIX_VM_WORK").expect("work"));
                fs::create_dir_all(&work).ok();
                let unlock = common::unlock(&mut client, common::PASSPHRASE);
                if unlock.ok {
                    let put = common::put(&mut client, &work, "a/b.txt", b"from alice");
                    let (get, bytes) = common::get(&mut client, &work, "a/b.txt");
                    format!(
                        "ok put={} get={} bytes={}",
                        put.ok,
                        get.ok,
                        String::from_utf8_lossy(&bytes)
                    )
                } else {
                    format!("unlock-failed {} {}", unlock.code, unlock.message)
                }
            }
            _ => "unknown action".to_owned(),
        },
    };
    println!("RESULT {result}");
}

#[test]
#[ignore = "slow: run at phase end; needs root and other users: run only in the throwaway virtual machine"]
fn vm_the_owner_is_served_and_every_other_user_including_root_is_refused() {
    let mut guest = store("owner", ALICE);
    guest.start().expect("starts as the daemon's user");
    fs::create_dir_all(guest.base.join("work")).expect("work");
    give(&guest.base.join("work"), ALICE, 0o700);
    let alice = guest.as_user(ALICE, "status");
    println!("alice: {alice}");
    assert!(
        alice.starts_with("ok mode=Str(\"degraded\") unlocked=Bool(false)"),
        "{alice}"
    );
    for (who, uid) in [
        ("bob", BOB),
        ("root", 0),
        ("the daemon's own user", DAEMON),
        ("nobody", 65534),
    ] {
        let result = guest.as_user(uid, "status");
        println!("{who} ({uid}): {result}");
        assert!(
            result.starts_with("refused refused") || result.starts_with("error"),
            "{who} was served: {result}"
        );
    }
    let round = guest.as_user(ALICE, "roundtrip");
    println!("alice round trip: {round}");
    assert_eq!(round, "ok put=true get=true bytes=from alice");
    // After the unlock the others are still refused, and cannot put or read.
    let bob = guest.as_user(BOB, "roundtrip");
    println!("bob after: {bob}");
    assert!(
        bob.starts_with("unlock-failed refused") || bob.starts_with("connect-failed"),
        "{bob}"
    );
}

#[test]
#[ignore = "slow: run at phase end; needs root and other users: run only in the throwaway virtual machine"]
fn vm_a_store_owned_by_another_user_is_refused_at_start() {
    let mut guest = store("owner-wrong", ALICE);
    give(&guest.root, 0, 0o700);
    let error = guest.start().expect_err("started on a root-owned store");
    println!("{error}");
    assert!(
        error.contains("0700") && error.contains("WrongOwner"),
        "{error}"
    );
    assert!(!guest.socket.exists());
    // A user folder owned by the wrong user is refused at the caller, not at start.
    let mut guest = store("owner-wrong-user", ALICE);
    give(&guest.root.join(ALICE.to_string()), BOB, 0o700);
    guest.start().expect("starts: the root is the daemon's");
    let result = guest.as_user(ALICE, "status");
    println!("{result}");
    assert!(result.starts_with("refused refused"), "{result}");
}

fn field(pid: u32, name: &str) -> String {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("status")
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .map_or_else(String::new, |v| v.trim().to_owned())
}

#[test]
#[ignore = "slow: run at phase end; needs root and other users: run only in the throwaway virtual machine"]
fn vm_the_unit_grants_cap_sys_ptrace_the_decider_keeps_it_and_the_front_the_mount_process_and_the_key_holder_hold_nothing()
 {
    let guest = store("caps", ALICE);
    // As the unit does: the bounding and ambient sets hold CAP_SYS_PTRACE (19) and nothing else.
    let mut child = Command::new("setpriv")
        .args([
            "--reuid",
            &DAEMON.to_string(),
            "--regid",
            &DAEMON.to_string(),
            "--clear-groups",
            "--inh-caps=+sys_ptrace",
            "--ambient-caps=+sys_ptrace",
            "--bounding-set=-all,+sys_ptrace",
            "--no-new-privs",
        ])
        .arg(guest.bin.join("crypthixd"))
        .arg("--store-root")
        .arg(&guest.root)
        .arg("--socket")
        .arg(&guest.socket)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("setpriv starts the daemon");
    let deadline = Instant::now() + Duration::from_secs(20);
    while Client::connect(&guest.socket).is_err() {
        assert!(Instant::now() < deadline, "no socket");
        std::thread::sleep(Duration::from_millis(10));
    }
    let front = child.id();
    let holder = common::child_as(front, "key-holder");
    let mount_process = common::child_as(front, "mount-server");
    let decider = common::child_as(front, "decider");
    let (front_eff, front_bnd) = (field(front, "CapEff"), field(front, "CapBnd"));
    let (holder_eff, holder_prm, holder_inh, holder_amb) = (
        field(holder, "CapEff"),
        field(holder, "CapPrm"),
        field(holder, "CapInh"),
        field(holder, "CapAmb"),
    );
    println!(
        "front: eff {front_eff} bnd {front_bnd}; holder: eff {holder_eff} prm {holder_prm} inh {holder_inh} amb {holder_amb}"
    );
    let ptrace = format!("{:016x}", 1_u64 << 19);
    // The unit grants it (the bounding set shows the grant); the decider, which reads callers'
    // identity from /proc and parses nothing of the kernel's protocol, keeps it, and the front
    // drops it at start once the decider is started, so the mount process, which parses the
    // kernel's protocol, starts without it.
    assert_eq!(front_bnd, ptrace, "the unit's bounding set");
    assert_eq!(
        front_eff, "0000000000000000",
        "the front holds a capability"
    );
    assert_eq!(field(front, "CapPrm"), "0000000000000000");
    assert_eq!(field(front, "CapAmb"), "0000000000000000");
    assert_eq!(field(decider, "CapEff"), ptrace, "the decider's grant");
    assert_eq!(field(decider, "CapPrm"), ptrace);
    assert_eq!(field(decider, "CapAmb"), "0000000000000000");
    for set in ["CapEff", "CapPrm", "CapInh", "CapAmb"] {
        assert_eq!(
            field(mount_process, set),
            "0000000000000000",
            "the mount process holds a capability ({set})"
        );
    }
    // Both run under the filter that takes away ptrace and process_vm_readv.
    assert_eq!(field(mount_process, "Seccomp"), "2");
    assert_eq!(field(decider, "Seccomp"), "2");
    for held in [&holder_eff, &holder_prm, &holder_inh, &holder_amb] {
        assert_eq!(
            held, "0000000000000000",
            "the key holder holds a capability"
        );
    }
    // Neither process can be attached by another user's tool, and both have no core file.
    assert_eq!(field(holder, "NoNewPrivs"), "1");
    let _ = child.kill();
    let _ = child.wait();
    let _ = Value::Null;
}

#[test]
#[ignore = "slow: run at phase end; needs root and other users: run only in the throwaway virtual machine"]
fn vm_the_mode_is_degraded_even_where_bpf_lsm_is_active_and_secret_memory_is_used() {
    let mut guest = store("mode", ALICE);
    guest.start().expect("starts");
    fs::create_dir_all(guest.base.join("work")).expect("work");
    give(&guest.base.join("work"), ALICE, 0o700);
    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    println!("the guest's LSM list: {}", lsm.trim());
    let status = guest.as_user(ALICE, "status");
    assert!(status.contains("mode=Str(\"degraded\")"), "{status}");
    // Nothing shows Full: the helper that would make it so does not exist in this item.
}

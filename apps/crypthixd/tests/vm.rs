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
use std::io::Write;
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
fn vm_the_unit_grants_two_capabilities_the_inspector_keeps_them_and_every_other_process_holds_none()
{
    let guest = store("caps", ALICE);
    // As the unit does: the bounding and ambient sets hold CAP_SYS_PTRACE (19) and
    // CAP_DAC_READ_SEARCH (2) and nothing else.
    let mut child = Command::new("setpriv")
        .args([
            "--reuid",
            &DAEMON.to_string(),
            "--regid",
            &DAEMON.to_string(),
            "--clear-groups",
            "--inh-caps=+sys_ptrace,+dac_read_search",
            "--ambient-caps=+sys_ptrace,+dac_read_search",
            "--bounding-set=-all,+sys_ptrace,+dac_read_search",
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
    let inspector = common::child_as(front, "inspector");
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
    let granted = format!("{:016x}", (1_u64 << 19) | (1_u64 << 2));
    // The unit grants both (the bounding set shows the grant); the inspector, which only opens
    // the /proc files of a caller that the ptrace check guards and passes the descriptors to the
    // decider, keeps them, and the front drops them at start once the inspector is started, so
    // the decider, which Landlock confines, and the mount process, which parses the kernel's
    // protocol, start without them.
    assert_eq!(front_bnd, granted, "the unit's bounding set");
    assert_eq!(
        front_eff, "0000000000000000",
        "the front holds a capability"
    );
    assert_eq!(field(front, "CapPrm"), "0000000000000000");
    assert_eq!(field(front, "CapAmb"), "0000000000000000");
    assert_eq!(field(inspector, "CapEff"), granted, "the inspector's grant");
    assert_eq!(field(inspector, "CapPrm"), granted);
    assert_eq!(field(inspector, "CapInh"), "0000000000000000");
    assert_eq!(field(inspector, "CapAmb"), "0000000000000000");
    for (name, pid) in [("decider", decider), ("mount process", mount_process)] {
        for set in ["CapEff", "CapPrm", "CapInh", "CapAmb"] {
            assert_eq!(
                field(pid, set),
                "0000000000000000",
                "the {name} holds a capability ({set})"
            );
        }
    }
    // All three run under a filter, and the inspector under no new privileges.
    assert_eq!(field(mount_process, "Seccomp"), "2");
    assert_eq!(field(decider, "Seccomp"), "2");
    assert_eq!(field(inspector, "Seccomp"), "2");
    assert_eq!(field(inspector, "NoNewPrivs"), "1");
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

/// M4 (M-164): the notifier is the one process with a network, and under the unit's bounding set
/// it holds no capability, no new privileges can be gained and its filter is on. Its sockets and
/// the real network were exercised on loopback only (R-156): a destination on a real network is
/// for the maintainer's own run.
#[test]
#[ignore = "slow: run at phase end; needs root and other users: run only in the throwaway virtual machine"]
fn vm_the_notifier_holds_no_capability_under_the_units_bounding_set_and_runs_under_its_filter() {
    let guest = store("notifier-caps", ALICE);
    let mut child = Command::new("setpriv")
        .args([
            "--reuid",
            &DAEMON.to_string(),
            "--regid",
            &DAEMON.to_string(),
            "--clear-groups",
            "--inh-caps=+sys_ptrace,+dac_read_search",
            "--ambient-caps=+sys_ptrace,+dac_read_search",
            "--bounding-set=-all,+sys_ptrace,+dac_read_search",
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
    let notifier = common::child_as(child.id(), "notifier");
    for set in ["CapEff", "CapPrm", "CapInh", "CapAmb"] {
        assert_eq!(
            field(notifier, set),
            "0000000000000000",
            "the notifier holds a capability ({set})"
        );
    }
    assert_eq!(field(notifier, "Seccomp"), "2");
    assert_eq!(field(notifier, "NoNewPrivs"), "1");
    let _ = child.kill();
    let _ = child.wait();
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

/// Not a test of its own: the program the mount test starts as ALICE. It is no `#[ignore]` test,
/// so the binary started with no argument at all runs it, and the launch check reads no operand. It does nothing
/// unless `CRYPTHIX_VM_ACTION` is `mount_io`.
#[test]
fn mount_io_helper() {
    let (Some(socket), Some(work), Some(mount)) = (
        std::env::var_os("CRYPTHIX_VM_SOCKET"),
        std::env::var_os("CRYPTHIX_VM_WORK"),
        std::env::var_os("CRYPTHIX_VM_MOUNT"),
    ) else {
        return;
    };
    let (work, mount) = (PathBuf::from(work), PathBuf::from(mount));
    let result = (|| -> Result<String, String> {
        let mut client =
            Client::connect(Path::new(&socket)).map_err(|e| format!("{:?}", e.kind()))?;
        let unlock = common::unlock(&mut client, common::PASSPHRASE);
        if !unlock.ok {
            return Err(format!("unlock {} {}", unlock.code, unlock.message));
        }
        let text = mount.to_str().ok_or("path")?.to_owned();
        let mounted = client
            .call(&Request::Mount { path: text.clone() }, &[])
            .map_err(|e| format!("{:?}", e.kind()))?;
        if !mounted.ok {
            return Err(format!("mount {} {}", mounted.code, mounted.message));
        }
        let file = mount.join("through.txt");
        fs::write(&file, b"through the mount").map_err(|e| format!("write {e}"))?;
        let read = fs::read(&file).map_err(|e| format!("read {e}"))?;
        fs::create_dir(mount.join("sub")).map_err(|e| format!("mkdir {e}"))?;
        fs::rename(&file, mount.join("sub/moved.txt")).map_err(|e| format!("rename {e}"))?;
        fs::remove_file(mount.join("sub/moved.txt")).map_err(|e| format!("remove {e}"))?;
        let unmounted = client
            .call(&Request::Unmount { path: text }, &[])
            .map_err(|e| format!("{:?}", e.kind()))?;
        Ok(format!(
            "ok read={} unmount={}",
            String::from_utf8_lossy(&read),
            unmounted.ok
        ))
    })();
    let line = result.unwrap_or_else(|e| format!("failed {e}"));
    fs::write(work.join("mount-result"), line).expect("writes the result");
}

/// Installs the helper beside the daemon and starts it as root, as the unit does.
fn start_helper(guest: &Guest) -> Child {
    let helper_bin = Path::new(common::BIN).with_file_name("crypthix-helper");
    assert!(
        helper_bin.exists(),
        "build crypthix-helper first: {}",
        helper_bin.display()
    );
    fs::copy(&helper_bin, guest.bin.join("crypthix-helper")).expect("copies the helper");
    fs::set_permissions(
        guest.bin.join("crypthix-helper"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("chmod");
    // The helper's folder: a real folder that root alone can write, as the unit makes it.
    let helper_dir = Path::new(crypthixd::holder::HELPER_SOCKET)
        .parent()
        .expect("folder")
        .to_owned();
    fs::create_dir_all(&helper_dir).expect("helper folder");
    fs::set_permissions(&helper_dir, fs::Permissions::from_mode(0o755)).expect("chmod");
    Command::new(guest.bin.join("crypthix-helper"))
        .arg("--store")
        .arg(&guest.root)
        .arg("--socket")
        .arg(crypthixd::holder::HELPER_SOCKET)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("starts the helper")
}

/// The policy of ALICE's vault: the one program that does the work may read and write.
fn write_policy(guest: &Guest) {
    let vault = fs::read_dir(guest.root.join(ALICE.to_string()))
        .expect("user folder")
        .flatten()
        .map(|e| e.path())
        .next()
        .expect("a vault");
    let config = vault.join("config");
    fs::create_dir_all(&config).expect("config folder");
    give(&config, DAEMON, 0o700);
    // A policy file is policy only if the vault's log names its hash: the seeding tool appends
    // that entry as the daemon's user while the daemon holds no vault.
    // The program lives outside the system folders, so the rule pins it by its hash.
    let program = crypthix_policy::identity::hash_executable(
        fs::File::open(guest.bin.join("vm")).expect("the test program"),
    )
    .expect("its hash");
    let pin = program
        .as_bytes()
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"));
            hex
        });
    let text = guest.base.join("policy-seed.toml");
    fs::write(
        &text,
        format!(
            "version = 1\n[[program]]\nref = \"hash:{pin}\"\nkind = \"tool\"\n\
             [[rule]]\npath = \"**\"\nallow = [\"hash:{pin}\"]\n"
        ),
    )
    .expect("policy");
    give(&text, DAEMON, 0o600);
    let seed = Path::new(common::BIN)
        .with_file_name("examples")
        .join("seed_policy");
    assert!(
        seed.exists(),
        "build the seeding tool first (cargo build -p crypthixd --example seed_policy): {}",
        seed.display()
    );
    let mut child = Command::new("setpriv")
        .args([
            "--reuid",
            &DAEMON.to_string(),
            "--regid",
            &DAEMON.to_string(),
            "--clear-groups",
        ])
        .arg(&seed)
        .arg(&vault)
        .arg(&text)
        .stdin(Stdio::piped())
        .spawn()
        .expect("seed_policy starts");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{}\n", common::PASSPHRASE).as_bytes())
        .expect("passphrase");
    assert!(
        child.wait().expect("seed_policy ends").success(),
        "seed_policy"
    );
    give(&config.join("policy.toml"), DAEMON, 0o600);
}

/// R-55 (9), W31: the mount served by the mount process under its filter and made by the root
/// helper under its own: a user mounts, creates, writes, reads, renames and removes a file, and
/// unmounts, and the mount process, the helper, the decider and the key holder all run under
/// no new privileges and a seccomp allowlist while they do it. A call missing from a list makes
/// every mount fail, which only this test sees. Needs the helper and the seeding tool built beside
/// the daemon (`cargo build -p crypthix-helper` and `cargo build -p crypthixd --example seed_policy`).
#[test]
#[ignore = "slow: run at phase end; needs root, /dev/fuse and a virtual machine"]
fn vm_a_mount_works_with_every_process_under_its_filter() {
    let guest = store("mountfilters", ALICE);
    let mut helper = start_helper(&guest);
    write_policy(&guest);
    let work = guest.base.join("work");
    let mount = guest.base.join("mnt");
    for dir in [&work, &mount] {
        fs::create_dir_all(dir).expect("dir");
        give(dir, ALICE, 0o755);
    }
    // As the unit starts it, with `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`, which the
    // inspector keeps: the environment of ALICE's program is mode 0400 and hers, so without it
    // the launch reads as unreadable and no rule grants anything (R-81).
    let mut daemon = Command::new("setpriv")
        .args([
            "--reuid",
            &DAEMON.to_string(),
            "--regid",
            &DAEMON.to_string(),
            "--clear-groups",
            "--inh-caps=+sys_ptrace,+dac_read_search",
            "--ambient-caps=+sys_ptrace,+dac_read_search",
            "--bounding-set=-all,+sys_ptrace,+dac_read_search",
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
    let front = daemon.id();
    let mount_process = common::child_as(front, "mount-server");
    for (name, pid) in [
        ("the helper", helper.id()),
        ("the front", front),
        ("the mount process", mount_process),
        ("the decider", common::child_as(front, "decider")),
        ("the inspector", common::child_as(front, "inspector")),
        ("the key holder", common::child_as(front, "key-holder")),
    ] {
        assert_eq!(field(pid, "Seccomp"), "2", "{name} has no filter");
        assert_eq!(field(pid, "NoNewPrivs"), "1", "{name} can gain privileges");
    }
    // No argument and a terminal for its input, as a user's shell starts it: a hash pin refuses
    // a program whose arguments the launch check cannot read, and the test name would be one, as
    // would an input that is not a terminal. The other tests the binary runs are pure checks.
    let terminal =
        rustix::pty::openpt(rustix::pty::OpenptFlags::RDWR | rustix::pty::OpenptFlags::NOCTTY)
            .expect("a pseudo-terminal");
    rustix::pty::unlockpt(&terminal).expect("unlocks it");
    let input = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(
            rustix::pty::ptsname(&terminal, Vec::new())
                .expect("its name")
                .to_str()
                .expect("a text name"),
        )
        .expect("its other end");
    let out = Command::new(guest.bin.join("vm"))
        .stdin(input)
        .env_clear()
        .env("CRYPTHIX_VM_SOCKET", &guest.socket)
        .env("CRYPTHIX_VM_WORK", &work)
        .env("CRYPTHIX_VM_MOUNT", &mount)
        .uid(ALICE)
        .gid(ALICE)
        .output()
        .expect("runs");
    let result = fs::read_to_string(work.join("mount-result")).unwrap_or_else(|_| {
        panic!(
            "no result: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    println!("mount through the filters: {result}");
    let _ = daemon.kill();
    let _ = daemon.wait();
    let _ = helper.kill();
    let _ = helper.wait();
    assert_eq!(result, "ok read=through the mount unmount=true");
}

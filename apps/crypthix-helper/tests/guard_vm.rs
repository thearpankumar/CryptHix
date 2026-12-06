//! The root helper's `--bpf-guard` path, end to end, as the program: run only in the throwaway
//! virtual machine, as root (see `crates/security/hardening/tests/bpf_vm.rs` for the guest; build
//! with `cargo test -p crypthix-helper --features bpf-lsm --test guard_vm --no-run`). It starts
//! the real helper with a guard and the daemon's executable, shows the guard's status the way the
//! daemon reads it (Full), shows what the shard rule does to root and to another program of the
//! daemon's user, shows the status leave Full when a pin is removed and when the helper is gone.
#![cfg(all(target_os = "linux", feature = "bpf-lsm"))]
#![expect(
    clippy::print_stdout,
    reason = "the guest's log is the record of the run"
)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crypthix_hardening::bpf::status;

const DAEMON_UID: u32 = 990;
const PINS: &str = "/sys/fs/bpf/crypthix";

struct Helper(Child);

impl Drop for Helper {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

/// Runs `program` on `file` as `uid` and says whether it could read it.
fn reads(program: &str, uid: u32, file: &Path) -> bool {
    Command::new(program)
        .arg(file)
        .uid(uid)
        .gid(uid)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("runs")
        .success()
}

fn wait_for(what: &str, seconds: u64, mut ok: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(seconds);
    while !ok() {
        assert!(Instant::now() < until, "{what}: not within {seconds} s");
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn make_bpffs() {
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

#[test]
#[ignore = "slow: run at phase end; needs a VM"]
fn the_helper_loads_the_guard_shows_full_and_leaves_full_when_a_pin_goes_or_the_helper_does() {
    assert_eq!(
        rustix::process::geteuid().as_raw(),
        0,
        "run as root, in the VM"
    );
    make_bpffs();
    // /run is root's tmpfs in the guest: every folder above the socket is root's.
    let root: PathBuf = format!("/run/chx-helper-vm-{}", std::process::id()).into();
    drop(fs::remove_dir_all(&root));
    fs::create_dir(&root).expect("folder");
    let store = root.join("store");
    let shards = store.join("1000/vault/store/shards/ab");
    fs::create_dir_all(&shards).expect("shards folder");
    let shard = shards.join("shard.chx");
    fs::write(&shard, b"ciphertext").expect("shard");
    for dir in [&store, &store.join("1000"), &store.join("1000/vault")] {
        chown(dir, Some(DAEMON_UID), Some(DAEMON_UID)).expect("owner");
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("mode");
    }
    for path in [
        store.join("1000/vault/store"),
        store.join("1000/vault/store/shards"),
        shards.clone(),
        shard.clone(),
    ] {
        chown(&path, Some(DAEMON_UID), Some(DAEMON_UID)).expect("owner");
    }
    let socket = root.join("h.sock");
    let status_file = root.join(status::STATUS_FILE);

    // The control: with no guard, root reads the shard.
    assert!(reads("/usr/bin/cat", 0, &shard), "control: root reads it");

    let helper = Helper(
        Command::new(env!("CARGO_BIN_EXE_crypthix-helper"))
            .args([
                "--store",
                store.to_str().expect("utf8"),
                "--socket",
                socket.to_str().expect("utf8"),
                "--daemon-exe",
                "/usr/bin/cat",
                "--bpf-guard",
                "--protect",
                "/usr/bin/true",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("starts"),
    );
    // The daemon's reading of the status file: root's own, fresh, `full`.
    wait_for("the status says full", 30, || {
        status::read(&status_file).is_ok()
    });
    println!("status full");

    // The shard rule, with the guard on: not root, not another program of the daemon's user.
    assert!(
        !reads("/usr/bin/cat", 0, &shard),
        "root with the daemon's program"
    );
    assert!(
        !reads("/usr/bin/head", DAEMON_UID, &shard),
        "another program of the daemon's user"
    );
    assert!(
        !reads("/usr/bin/head", 0, &shard),
        "root with another program"
    );
    assert!(
        reads("/usr/bin/cat", DAEMON_UID, &shard),
        "the daemon's program as the daemon's user"
    );
    println!("shard rule");

    // A pin removed under the helper: the status leaves Full and says why.
    fs::remove_file(format!("{PINS}/guard_sb_umount")).expect("removes a pin");
    wait_for("the status leaves full", 30, || {
        status::read(&status_file).is_err_and(|why| why.contains("degraded"))
    });
    println!("pin removed: {:?}", status::read(&status_file));

    // The helper gone: the stamp ages and the status is not believed.
    drop(helper);
    wait_for("the status is stale", 30, || {
        status::read(&status_file).is_err_and(|why| why.contains("stale"))
    });
    println!("helper gone: {:?}", status::read(&status_file));

    for entry in fs::read_dir(PINS).expect("pins").flatten() {
        drop(fs::remove_file(entry.path()));
    }
    drop(fs::remove_dir_all(&root));
}

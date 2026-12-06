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

/// The helper's folders in the guest: /run is root's tmpfs, so every folder above the socket is
/// root's. Returns the folder, the store and one shard file of the daemon's user.
fn make_store() -> (PathBuf, PathBuf, PathBuf) {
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
    (root, store, shard)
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
    let (root, store, shard) = make_store();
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

/// Field 22 of `/proc/self/stat`: the start time in clock ticks.
fn own_start_ticks() -> u64 {
    let stat = fs::read_to_string("/proc/self/stat").expect("stat");
    let after = &stat[stat.rfind(')').expect("a command name") + 2..];
    after
        .split(' ')
        .nth(19)
        .expect("field 22")
        .parse()
        .expect("a number")
}

/// The daemon's part of the questions, run as the daemon's user by the test that starts the
/// helper (`HELPER_SOCKET` names its socket; `EXPECT` is `whole` or `down`). Without the
/// variable it does nothing, so listing every ignored test runs it harmlessly.
#[test]
#[ignore = "slow: run at phase end; needs a VM"]
fn daemon_questions_actor() {
    use crypthix_fs::guard_client::{exec_record, guard_status, telemetry};
    use crypthix_hardening::bpf::exec_check::{RecordVerdict, judge};
    use crypthix_hardening::bpf::layout::{FileKey, kernel_dev};
    use std::os::unix::fs::MetadataExt;

    let Some(socket) = std::env::var_os("HELPER_SOCKET") else {
        return;
    };
    let socket = PathBuf::from(socket);
    let expect = std::env::var("EXPECT").expect("whole or down");
    let (whole, why) = guard_status(&socket).expect("the helper answers the daemon");
    println!("actor: guard status whole={whole} why={why:?}");
    if expect == "down" {
        assert!(!whole && !why.is_empty(), "a lost guard says why: {why:?}");
        return;
    }
    assert!(whole && why.is_empty(), "the guard is whole: {why:?}");

    // The exec-time record of this very process, read through the helper and judged against the
    // file its executable is.
    let meta = fs::metadata("/proc/self/exe").expect("exe");
    let start = own_start_ticks();
    let record = exec_record(&socket, std::process::id(), start).expect("the helper answers");
    println!("actor: exec record {record:?}");
    assert_eq!(
        judge(record, start, meta.dev(), meta.ino()),
        RecordVerdict::Verified { kind: 1 },
        "the record of the daemon's own exec"
    );
    // A start time one tick later is another process: the helper keys its records by the
    // process and its start, so it has none for it.
    assert_eq!(
        exec_record(&socket, std::process::id(), start + 1).expect("answers"),
        None,
        "a process of this number that started at another time"
    );
    assert!(
        exec_record(&socket, std::process::id().wrapping_add(7_000_000), 1)
            .expect("answers")
            .is_none(),
        "no record for a process that never ran"
    );

    // The telemetry: a first read is the baseline; then this process opens files and starts
    // programs and the second read shows its tree.
    let first = telemetry(&socket).expect("telemetry");
    println!("actor: baseline programs={}", first.programs.len());
    let dir = PathBuf::from(std::env::var_os("WORK_DIR").expect("a folder of the daemon's user"));
    for n in 0..300 {
        fs::write(dir.join(format!("tele-{n}")), b"x").expect("writes");
        drop(fs::read(dir.join(format!("tele-{n}"))));
    }
    for _ in 0..20 {
        assert!(
            Command::new("/usr/bin/true")
                .status()
                .expect("runs")
                .success()
        );
    }
    for n in 0..300 {
        drop(fs::remove_file(dir.join(format!("tele-{n}"))));
    }
    let second = telemetry(&socket).expect("telemetry");
    let mine = FileKey {
        dev: kernel_dev(meta.dev()).expect("a device the kernel can number"),
        ino: meta.ino(),
    };
    println!(
        "actor: programs={} folded={} drops new={} total={} evicted={} deferred={}",
        second.programs.len(),
        second.folded,
        second.new_drops,
        second.total_drops,
        second.evicted,
        second.deferred
    );
    let row = second
        .programs
        .iter()
        .find(|p| p.exe == mine)
        .expect("this program is in the telemetry, named by its file");
    println!("actor: my row {row:?}");
    assert!(row.tree.opens >= 300, "opens of the tree: {row:?}");
    assert!(row.tree.unlinks >= 300, "removals of the tree: {row:?}");
    assert!(row.spawns >= 20, "programs started: {row:?}");
}

#[test]
#[ignore = "slow: run at phase end; needs a VM"]
fn the_helper_answers_the_daemons_questions_and_refuses_a_stranger_and_tells_a_lost_guard() {
    use crypthix_fs::guard_client::{exec_record, guard_status, telemetry};
    use crypthix_fs::helper_client::ClientError;
    use crypthix_fs::helper_proto::Status;

    assert_eq!(
        rustix::process::geteuid().as_raw(),
        0,
        "run as root, in the VM"
    );
    make_bpffs();
    let (root, store, _) = make_store();
    let socket = root.join("h.sock");
    // A copy of this test program on the guest's own tmpfs plays the daemon: the user it runs as
    // may reach it and the guard learns its file.
    let me = root.join("daemon-actor");
    fs::copy(std::env::current_exe().expect("the test binary"), &me).expect("copies");
    fs::set_permissions(&me, fs::Permissions::from_mode(0o755)).expect("mode");
    let helper = Helper(
        Command::new(env!("CARGO_BIN_EXE_crypthix-helper"))
            .args([
                "--store",
                store.to_str().expect("utf8"),
                "--socket",
                socket.to_str().expect("utf8"),
                "--daemon-exe",
                me.to_str().expect("utf8"),
                "--bpf-guard",
                "--protect",
                "/usr/bin/true",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("starts"),
    );
    wait_for("the status says full", 30, || {
        status::read(&root.join(status::STATUS_FILE)).is_ok()
    });

    let work = root.join("work");
    fs::create_dir(&work).expect("folder");
    chown(&work, Some(DAEMON_UID), Some(DAEMON_UID)).expect("owner");

    // Root is not the daemon: every question is refused before its bytes are read.
    println!("stranger (root)");
    assert!(matches!(
        guard_status(&socket),
        Err(ClientError::Refused(Status::NotAllowed))
    ));
    assert!(matches!(
        exec_record(&socket, 1, 1),
        Err(ClientError::Refused(Status::NotAllowed))
    ));
    assert!(matches!(
        telemetry(&socket),
        Err(ClientError::Refused(Status::NotAllowed))
    ));

    // The daemon's user, running the daemon's executable: asked while the guard is whole.
    let ask = |expect: &str| {
        let out = Command::new(&me)
            .args([
                "--ignored",
                "--exact",
                "daemon_questions_actor",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("HELPER_SOCKET", &socket)
            .env("WORK_DIR", &work)
            .env("EXPECT", expect)
            .uid(DAEMON_UID)
            .gid(DAEMON_UID)
            .stdin(Stdio::null())
            .output()
            .expect("runs");
        println!("{}", String::from_utf8_lossy(&out.stdout));
        assert!(
            out.status.success(),
            "the daemon's questions ({expect}): {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    ask("whole");
    println!("daemon questions whole");

    // A pin removed: the next question says the guard is lost and why.
    fs::remove_file(format!("{PINS}/guard_sb_umount")).expect("removes a pin");
    wait_for("the helper's view leaves whole", 30, || {
        status::read(&root.join(status::STATUS_FILE)).is_err()
    });
    ask("down");
    println!("daemon questions down");

    drop(helper);
    for entry in fs::read_dir(PINS).expect("pins").flatten() {
        drop(fs::remove_file(entry.path()));
    }
    drop(fs::remove_dir_all(&root));
}

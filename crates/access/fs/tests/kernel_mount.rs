//! The mount in a kernel, as root in a virtual machine: the helper mounts a user's vault on the
//! user's own directory, the descriptor goes to the server, a program of that user works in it
//! (create, write, read, rename, remove, map a file), and nobody else gets in (root, another
//! user), the policy hides what it denies, and the helper unmounts only what it made.
//!
//! It needs root, `/dev/fuse` and a machine that is not this one: it is run at the end of a phase
//! (`cargo test -p crypthix-fs --test kernel_mount -- --ignored`, in the guest of
//! `vng --user root`), never on a development host.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::too_many_lines, reason = "tests")]

mod common;

use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use common::Steered;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_fs::fuse::{FuseFs, session};
use crypthix_fs::handlers::{FsConfig, FsCore};
use crypthix_fs::helper_proto::{Operation, Request, Status};
use crypthix_fs::helper_server::{Helper, HelperConfig, Peer};
use crypthix_fs::mounts::KernelMounts;
use crypthix_fs::vault_backend::VaultBackend;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, RealFs};
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};

const USER: u32 = 1000;
const STRANGER: u32 = 1001;
const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";

fn clock() -> u64 {
    NOW
}

fn ns() -> u64 {
    1_800_000_000_000_000_000
}

/// Runs `script` in a shell as `uid`, in `dir`; returns (success, standard output, standard error).
fn as_user(uid: u32, dir: &Path, script: &str) -> (bool, String, String) {
    let out = Command::new("sh")
        .arg("-c")
        .arg(script)
        .current_dir(dir)
        .uid(uid)
        .gid(uid)
        .output();
    // A user the mount refuses cannot even enter its directory: the program does not start.
    match out {
        Ok(out) => (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ),
        Err(error) => (false, String::new(), error.to_string()),
    }
}

/// A vault the user owns, opened as the key holder would: the base folder, the store folder
/// (the daemon's root folder with the user's folder in it, mode 0700) and the held vault.
fn make_vault(tag: &str) -> (PathBuf, PathBuf, Arc<Mutex<Option<HeldVault>>>) {
    assert_eq!(
        rustix::process::geteuid().as_raw(),
        0,
        "this test runs as root in the guest"
    );
    let base =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("kernel-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    // The store as the daemon keeps it: a root folder and the user's folder, mode 0700.
    let store = base.join("store");
    fs::create_dir(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    let user_dir = store.join(USER.to_string());
    fs::create_dir(&user_dir).unwrap();
    fs::set_permissions(&user_dir, fs::Permissions::from_mode(0o700)).unwrap();
    // A vault, opened here as the key holder would.
    let staging = base.join("staging");
    fs::create_dir(&staging).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
    let dir = crypthix_store::VaultDir::create(&staging).unwrap();
    let backend: LocalBackend<RealFs> = dir.backend();
    let pass = Passphrase::new_normalized(PASS.to_owned()).unwrap();
    let made = init_into(
        &backend,
        &RealFs::new(staging.clone()),
        &InitParams {
            passphrase: &pass,
            kdf: KdfParams::new(262_144, 3, 1).unwrap(),
            now: NOW,
        },
    )
    .unwrap();
    drop((dir, backend));
    let vault_dir = user_dir.join(crypthix_vault::session::hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &vault_dir).unwrap();
    let vault = Arc::new(Mutex::new(Some(
        HeldVault::open(
            &vault_dir,
            &made.vault_id,
            &Credential::Passphrase(&pass),
            Duration::from_secs(5),
        )
        .unwrap(),
    )));
    (base, store, vault)
}

/// The mount point of the user.
fn make_point(tag: &str) -> PathBuf {
    // The mount point belongs to the user, in a folder that every user can reach: the refusal of
    // another user must come from the mount, not from the permissions of the path to it.
    let reach = Path::new("/tmp").join(format!("ck-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&reach);
    fs::create_dir_all(&reach).unwrap();
    fs::set_permissions(&reach, fs::Permissions::from_mode(0o755)).unwrap();
    let point = reach.join("mnt");
    fs::create_dir(&point).unwrap();
    fs::set_permissions(&point, fs::Permissions::from_mode(0o755)).unwrap();
    rustix::fs::chown(
        &point,
        Some(rustix::fs::Uid::from_raw(USER)),
        Some(rustix::fs::Gid::from_raw(USER)),
    )
    .unwrap();
    point
}

/// The helper's side.
fn make_helper(store: &Path) -> Helper<KernelMounts> {
    // The helper's side, as the helper program does it (its checks, the real mount).
    Helper::new(
        HelperConfig {
            store_root: store.to_path_buf(),
            store_uid: 0,
            daemon_uid: 0,
            daemon_exe: None,
        },
        KernelMounts,
    )
}

#[test]
#[ignore = "slow: run at phase end; needs root, /dev/fuse and a virtual machine"]
fn a_vault_is_mounted_for_its_user_and_for_nobody_else() {
    assert_eq!(
        rustix::process::geteuid().as_raw(),
        0,
        "this test runs as root in the guest"
    );
    let (base, store, vault) = make_vault("plain");
    let point = make_point("plain");
    let mut helper = make_helper(&store);
    let daemon = Peer { uid: 0, pid: 1 };
    let request = |operation| Request {
        operation,
        user: USER,
        group: USER,
        path: point.as_os_str().as_bytes().to_vec(),
    };
    let reply = helper.handle(&daemon, &request(Operation::Mount));
    assert_eq!(reply.status, Status::Ok);
    let device = reply.device.expect("the descriptor");
    // The server, with a policy that hides `hidden` and calls `.env` secret.
    let policy = common::Policy::new();
    policy.rule("hidden", &[], crypthix_fs::decision::Verdict::Deny);
    let core = FsCore::new(
        VaultBackend::new(vault.clone(), clock),
        Steered(policy),
        FsConfig {
            owner_uid: USER,
            owner_gid: USER,
            block: 1 << 20,
            staging_bytes: 256 << 20,
            max_file: 1 << 30,
            clock: ns,
            group: crypthix_fs::handlers::GroupCommit::OFF,
        },
    );
    let kernel_session = session(FuseFs::new(core), device).unwrap();
    let served = std::thread::spawn(move || {
        let _ = kernel_session.run();
    });
    // The user works in it.
    let (ok, out, err) = as_user(
        USER,
        &point,
        "echo hello > f && cat f && mkdir d && echo x > d/a && mv d e && ls e && rm e/a && rmdir e && echo done",
    );
    assert!(ok, "{err}");
    assert_eq!(out, "hello\na\ndone\n");
    assert_eq!(
        vault
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .fs_read(b"f", 0, 10)
            .unwrap()
            .as_slice(),
        b"hello\n"
    );
    // A secret file is opened with direct I/O, and reads back.
    let (ok, out, err) = as_user(
        USER,
        &point,
        "echo TOKEN=1 > .env && dd if=.env iflag=direct 2>/dev/null",
    );
    assert!(ok, "{err}");
    assert_eq!(out, "TOKEN=1\n");
    // A copy of a file goes through `read` and `write` (the mount refuses `copy_file_range`):
    // `cp` falls back, and the content arrives.
    let (ok, out, err) = as_user(USER, &point, "cp .env copy.txt && cat copy.txt");
    assert!(ok, "{err}");
    assert_eq!(out, "TOKEN=1\n");
    // The policy hides a path: it is not there, for lookup and for the listing.
    vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .fs_commit(
            vec![crypthix_vault::fs::FsChange::Put {
                path: b"hidden".to_vec(),
                secret: false,
                mode: 0o644,
                mtime_ns: 1,
                source: Box::new(std::io::Cursor::new(b"s".to_vec())),
            }],
            NOW + 2,
        )
        .unwrap();
    let (ok, _, err) = as_user(USER, &point, "cat hidden");
    assert!(!ok && err.contains("No such file"), "{err}");
    let (_, listing, _) = as_user(USER, &point, "ls -a");
    assert!(!listing.contains("hidden"), "{listing}");
    // A file mapped and written through the mapping is in the vault when the program has exited.
    let python = Command::new("python3").arg("--version").output().is_ok();
    if python {
        let script = "import mmap,os\nf=open('m','w+b');f.truncate(8192);mm=mmap.mmap(f.fileno(),8192);mm[0:5]=b'mmap!';mm.flush();mm.close();f.close()\n";
        let (ok, _, err) = as_user(USER, &point, &format!("python3 -c \"{script}\""));
        assert!(ok, "{err}");
        assert_eq!(
            vault
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .fs_read(b"m", 0, 5)
                .unwrap()
                .as_slice(),
            b"mmap!"
        );
        // A page written through a mapping that is closed with no `msync` reaches the vault as
        // well: the kernel writes dirty pages back at `flush`, in the process's own context.
        let script = "import mmap\nf=open('n','w+b');f.truncate(4096);mm=mmap.mmap(f.fileno(),4096);mm[0:5]=b'nosyn';mm.close();f.close()\n";
        let (ok, _, err) = as_user(USER, &point, &format!("python3 -c \"{script}\""));
        assert!(ok, "{err}");
        assert_eq!(
            vault
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .fs_read(b"n", 0, 5)
                .unwrap()
                .as_slice(),
            b"nosyn"
        );
        // A secret file refuses a shared mapping.
        let script = "import mmap\nf=open('.env','r+b')\ntry:\n  mmap.mmap(f.fileno(),0)\n  print('mapped')\nexcept OSError:\n  print('refused')\n";
        let (_, out, _) = as_user(USER, &point, &format!("python3 -c \"{script}\""));
        assert_eq!(out.trim(), "refused");
    } else {
        let _ = writeln!(
            std::io::stderr(),
            "skipped: no python3 in the guest for the mapping checks"
        );
    }
    // Nobody else gets in: root and another user are refused by the kernel (no allow_other).
    let (ok, _, err) = as_user(0, &point, "ls");
    assert!(!ok && err.contains("Permission denied"), "root: {err}");
    let (ok, _, err) = as_user(STRANGER, Path::new("/"), &format!("ls {}", point.display()));
    assert!(!ok && err.contains("Permission denied"), "stranger: {err}");
    // The helper unmounts what it made, and only that.
    let elsewhere = Request {
        path: b"/proc".to_vec(),
        ..request(Operation::Unmount)
    };
    assert_eq!(
        helper.handle(&daemon, &elsewhere).status,
        Status::NotMounted
    );
    assert_eq!(
        helper.handle(&daemon, &request(Operation::Unmount)).status,
        Status::Ok
    );
    served.join().unwrap();
    let table = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(
        !table.contains(&format!(" {} ", point.display())),
        "still mounted"
    );
    vault.lock().unwrap().as_ref().unwrap().verify().unwrap();
    let _: PathBuf = base;
}

/// The capabilities of the shipped unit, as `setpriv` names them.
fn unit_capabilities() -> Vec<String> {
    let unit = include_str!("../../../../deploy/crypthix-helper.service");
    let line = unit
        .lines()
        .find_map(|l| l.strip_prefix("CapabilityBoundingSet="))
        .expect("the unit names its capabilities");
    line.split_whitespace()
        .map(|cap| cap.trim_start_matches("CAP_").to_lowercase())
        .collect()
}

#[test]
#[ignore = "slow: run at phase end; needs root and a virtual machine"]
fn root_with_the_units_capabilities_can_look_at_the_store_and_without_one_of_them_cannot() {
    assert_eq!(
        rustix::process::geteuid().as_raw(),
        0,
        "this test runs as root in the guest"
    );
    let base = Path::new("/tmp").join(format!("ck-caps-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    // The store as the daemon's user keeps it: 0700 and not root's, with a user's folder in it.
    let store = base.join("store");
    let folder = store.join(USER.to_string());
    fs::create_dir_all(&folder).unwrap();
    for path in [&store, &folder] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        rustix::fs::chown(
            path,
            Some(rustix::fs::Uid::from_raw(999)),
            Some(rustix::fs::Gid::from_raw(999)),
        )
        .unwrap();
    }
    let look = |caps: &[String]| {
        let mut set = String::from("-all");
        for cap in caps {
            set.push_str(",+");
            set.push_str(cap);
        }
        Command::new("setpriv")
            .arg(format!("--bounding-set={set}"))
            .arg("stat")
            .arg(&folder)
            .output()
            .unwrap()
    };
    let unit = unit_capabilities();
    assert!(unit.contains(&"dac_read_search".to_owned()), "{unit:?}");
    let with = look(&unit);
    assert!(
        with.status.success(),
        "the unit's set can enter the store: {}",
        String::from_utf8_lossy(&with.stderr)
    );
    let without: Vec<String> = unit
        .iter()
        .filter(|cap| *cap != "dac_read_search")
        .cloned()
        .collect();
    let denied = look(&without);
    assert!(
        !denied.status.success()
            && String::from_utf8_lossy(&denied.stderr).contains("Permission denied"),
        "root without CAP_DAC_READ_SEARCH is an ordinary owner to a 0700 folder: {}",
        String::from_utf8_lossy(&denied.stderr)
    );
    let _ = fs::remove_dir_all(&base);
}

fn monotonic() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Whether the vault holds the file `path` with exactly `content`.
fn vault_has(vault: &Mutex<Option<HeldVault>>, path: &str, content: &[u8]) -> bool {
    vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .fs_read(path.as_bytes(), 0, 64)
        .is_ok_and(|bytes| bytes.as_slice() == content)
}

/// Polls `done` for at most 20 s: the mount's own timer thread ends the wait of a quiet mount.
fn wait_for(mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// The mount with grouped commits as the daemon ships them (a window, byte and file bounds, the
/// timer thread of `session`, the kernel's `fsync` and `fsyncdir`): closed files wait, `fsync`
/// of one file, `fsyncdir` and the unmount commit them all, and a quiet mount commits them when
/// the window has passed (R-87).
#[test]
#[ignore = "slow: run at phase end; needs root, /dev/fuse and a virtual machine"]
fn a_grouped_mount_commits_at_fsync_fsyncdir_the_window_and_the_unmount() {
    const WINDOW_NS: u64 = 4_000_000_000;
    let (base, store, vault) = make_vault("group");
    let point = make_point("group");
    let mut helper = make_helper(&store);
    let daemon = Peer { uid: 0, pid: 1 };
    let request = |operation| Request {
        operation,
        user: USER,
        group: USER,
        path: point.as_os_str().as_bytes().to_vec(),
    };
    let reply = helper.handle(&daemon, &request(Operation::Mount));
    assert_eq!(reply.status, Status::Ok);
    let core = FsCore::new(
        VaultBackend::new(vault.clone(), clock),
        Steered(common::Policy::new()),
        FsConfig {
            owner_uid: USER,
            owner_gid: USER,
            block: 1 << 20,
            staging_bytes: 256 << 20,
            max_file: 1 << 30,
            clock: ns,
            group: crypthix_fs::handlers::GroupCommit {
                window_ns: WINDOW_NS,
                held_bytes: 64 << 20,
                held_files: 4096,
                clock: monotonic,
            },
        },
    );
    let kernel_session = session(FuseFs::new(core), reply.device.expect("the descriptor")).unwrap();
    let served = std::thread::spawn(move || {
        let _ = kernel_session.run();
    });
    // Closed files wait: a program that wrote and closed them has them in the mount, not yet in
    // the vault.
    let started = Instant::now();
    let (ok, _, err) = as_user(USER, &point, "echo a > a && echo b > b && cat a b");
    assert!(ok, "{err}");
    assert!(started.elapsed() < Duration::from_millis(WINDOW_NS / 2_000_000));
    assert!(!vault_has(&vault, "a", b"a\n"), "a waits for its group");
    // The timer ends the wait of a quiet mount: nothing asks for it.
    assert!(
        wait_for(|| vault_has(&vault, "a", b"a\n") && vault_has(&vault, "b", b"b\n")),
        "the window commits the closed files"
    );
    // `fsync` of one file lands every closed file with it, in one root.
    let (ok, _, err) = as_user(
        USER,
        &point,
        "echo d > d && echo c | dd of=c conv=fsync 2>/dev/null",
    );
    assert!(ok, "{err}");
    assert!(
        vault_has(&vault, "c", b"c\n") && vault_has(&vault, "d", b"d\n"),
        "fsync"
    );
    // `fsyncdir` (`sync` of a folder is an `fsync` of its descriptor) lands the files too.
    let (ok, _, err) = as_user(USER, &point, "echo e > e && sync . ");
    assert!(ok, "{err}");
    assert!(vault_has(&vault, "e", b"e\n"), "fsyncdir");
    // The unmount commits what still waits.
    let (ok, _, err) = as_user(USER, &point, "echo f > f");
    assert!(ok, "{err}");
    assert_eq!(
        helper.handle(&daemon, &request(Operation::Unmount)).status,
        Status::Ok
    );
    served.join().unwrap();
    assert!(vault_has(&vault, "f", b"f\n"), "the unmount");
    vault.lock().unwrap().as_ref().unwrap().verify().unwrap();
    let _: PathBuf = base;
}

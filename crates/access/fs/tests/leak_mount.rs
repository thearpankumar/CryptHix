//! Copies that editors and build tools make next to a protected file, in a real mount as root in
//! a virtual machine: Neovim's swap, backup and undo files and Python's `__pycache__` are made
//! through the mount, are in the vault, and the store holds none of their content in clear
//! (A9, M-27, T-70, M-137).
//!
//! It needs root, `/dev/fuse`, `nvim` and `python3` and a machine that is not this one: it is run
//! at the end of a phase in the guest of `vng --user root` with `CRYPTHIX_VM_DIR` set to a
//! writable folder of the guest, never on a development host.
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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Real, Steered};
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
const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";

fn clock() -> u64 {
    NOW
}

fn ns() -> u64 {
    1_800_000_000_000_000_000
}

/// Runs `script` in a shell as the user, in `dir`, with a home of the user's own and the
/// variables that would keep bytecode and swap files away removed.
fn as_user(dir: &Path, home: &Path, script: &str) -> (bool, String, String) {
    let out = Command::new("sh")
        .arg("-c")
        .arg(script)
        .current_dir(dir)
        .env("HOME", home)
        .env_remove("PYTHONDONTWRITEBYTECODE")
        .env_remove("PYTHONPYCACHEPREFIX")
        .uid(USER)
        .gid(USER)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Every regular file under `dir`, read whole.
fn files_under(dir: &Path, found: &mut Vec<Vec<u8>>) {
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let meta = fs::symlink_metadata(entry.path()).unwrap();
        if meta.is_dir() {
            files_under(&entry.path(), found);
        } else if meta.is_file() {
            found.push(fs::read(entry.path()).unwrap());
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
#[ignore = "slow: run at phase end; needs root, /dev/fuse, nvim, python3 and a virtual machine"]
fn the_copies_an_editor_and_python_make_next_to_a_file_are_in_the_vault_and_encrypted() {
    assert_eq!(
        rustix::process::geteuid().as_raw(),
        0,
        "this test runs as root in the guest"
    );
    let base = PathBuf::from(std::env::var("CRYPTHIX_VM_DIR").expect("CRYPTHIX_VM_DIR is set"))
        .join(format!("leak-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    let store = base.join("store");
    fs::create_dir(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    let user_dir = store.join(USER.to_string());
    fs::create_dir(&user_dir).unwrap();
    fs::set_permissions(&user_dir, fs::Permissions::from_mode(0o700)).unwrap();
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
    // A mount point of the user's, a home for the tools, and a folder the user writes a report to
    // that is outside the mount.
    let reach = base.join("reach");
    fs::create_dir_all(&reach).unwrap();
    fs::set_permissions(&reach, fs::Permissions::from_mode(0o755)).unwrap();
    let point = reach.join("mnt");
    let home = reach.join("home");
    let out_dir = reach.join("out");
    for path in [&point, &home, &out_dir] {
        fs::create_dir(path).unwrap();
        rustix::fs::chown(
            path,
            Some(rustix::fs::Uid::from_raw(USER)),
            Some(rustix::fs::Gid::from_raw(USER)),
        )
        .unwrap();
    }
    let mut helper = Helper::new(
        HelperConfig {
            store_root: store.clone(),
            store_uid: 0,
            daemon_uid: 0,
            daemon_exe: None,
        },
        KernelMounts,
    );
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
    let core = FsCore::new(
        VaultBackend::new(vault.clone(), clock),
        Real::new(
            Steered(common::Policy::new()),
            crypthix_policy::rules::Policy::default(),
        ),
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

    // Neovim edits a key file with swap, backup and undo files asked for next to it (its own
    // defaults put them in the user's state folder, outside the mount).
    let listing = out_dir.join("listing.txt");
    let (ok, _, err) = as_user(&point, &home, "printf 'PEMMARKER-ONE\\n' > secret.pem");
    assert!(ok, "{err}");
    let script = format!(
        "nvim --headless --clean -i NONE --cmd 'set directory=. backup backupdir=. undofile undodir=.' secret.pem \
         -c 'normal oSWAPMARKER-TWO' -c \"call writefile([join(sort(readdir('.')), ' ')], '{}')\" -c 'wq'",
        listing.display()
    );
    let (ok, _, err) = as_user(&point, &home, &script);
    assert!(ok, "nvim: {err}");
    let during = fs::read_to_string(&listing).unwrap();
    let _ = writeln!(
        std::io::stderr(),
        "while the editor ran, the mount held: {during}"
    );
    assert!(during.contains(".secret.pem.swp"), "swap file: {during}");
    let (ok, after, err) = as_user(&point, &home, "ls -a");
    assert!(ok, "{err}");
    let _ = writeln!(
        std::io::stderr(),
        "after it, the mount holds: {}",
        after.replace('\n', " ")
    );
    assert!(after.contains("secret.pem~"), "backup: {after}");
    assert!(after.contains(".secret.pem.un~"), "undo file: {after}");
    let backup = vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .fs_read(b"secret.pem~", 0, 64)
        .unwrap();
    assert_eq!(
        backup.as_slice(),
        b"PEMMARKER-ONE\n",
        "the backup is in the vault"
    );
    // The copies of a key file are stored as secrets, as the key file is (M-137): the stored
    // class is what the real policy gives the name, not a guess of the test.
    for name in ["secret.pem", "secret.pem~", ".secret.pem.un~"] {
        let stat = vault
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .fs_stat(name.as_bytes())
            .unwrap()
            .unwrap_or_else(|| panic!("{name} is in the vault"));
        assert!(stat.secret, "{name} is stored as a secret");
    }

    // Python writes its bytecode next to the source.
    let (ok, _, err) = as_user(&point, &home, "printf 'K = \"PYCMARKER-THREE\"\\n' > m.py");
    assert!(ok, "{err}");
    let (ok, _, err) = as_user(&point, &home, "python3 -c 'import m'");
    assert!(ok, "python: {err}");
    let (ok, cache, err) = as_user(&point, &home, "ls __pycache__");
    assert!(ok, "{err}");
    let _ = writeln!(std::io::stderr(), "__pycache__ holds: {}", cache.trim());
    let name = cache
        .lines()
        .find(|l| l.starts_with("m.cpython-"))
        .expect("bytecode")
        .to_owned();
    let magic = vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .fs_read(format!("__pycache__/{name}").as_bytes(), 0, 4)
        .unwrap();
    assert_eq!(magic.as_slice().len(), 4, "the bytecode is in the vault");
    let pyc = vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .fs_stat(format!("__pycache__/{name}").as_bytes())
        .unwrap()
        .expect("the bytecode");
    assert!(!pyc.secret, "bytecode of an ordinary source is ordinary");

    // The store holds none of it in clear.
    let mut stored = Vec::new();
    files_under(&vault_dir, &mut stored);
    assert_ne!(stored.len(), 0);
    for marker in [&b"PEMMARKER"[..], b"SWAPMARKER", b"PYCMARKER"] {
        assert!(
            stored.iter().all(|file| !contains(file, marker)),
            "{} is in clear in the store",
            String::from_utf8_lossy(marker)
        );
    }

    assert_eq!(
        helper.handle(&daemon, &request(Operation::Unmount)).status,
        Status::Ok
    );
    served.join().unwrap();
    vault.lock().unwrap().as_ref().unwrap().verify().unwrap();
}

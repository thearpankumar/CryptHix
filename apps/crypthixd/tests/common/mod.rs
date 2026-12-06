//! Helpers: a vault in a per-user folder, a daemon process on a socket, a client.
#![allow(dead_code, reason = "each test file uses some of the helpers")]

use std::fs::{self, File};
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crypthix_api::client::Client;
use crypthix_api::request::{Answer, Request};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_store::{RealFs, VaultDir};
use crypthix_vault::init::{InitParams, init_into};

pub(crate) mod tls_server;

pub(crate) const PASSPHRASE: &str = "violet kettle sparrow mosaic lantern";
pub(crate) const BIN: &str = env!("CARGO_BIN_EXE_crypthixd");

/// Whether this system gives the secret memory the daemon requires (OQ-18). A test that starts
/// a daemon needs it: where it is missing the test says so on standard error and passes, never
/// silently, and fails where `CRYPTHIX_REQUIRE_SECRETMEM=1` says the system has it (style guide,
/// Testing).
pub(crate) fn can_run(test: &str) -> bool {
    use std::sync::OnceLock;

    use crypthix_crypto::secure_mem::{self, Config, Level};
    static SECRET: OnceLock<Result<(), String>> = OnceLock::new();
    let probe = SECRET.get_or_init(|| {
        secure_mem::init(Config::default().with_minimum(Level::Secret))
            .map(|_| ())
            .map_err(|error| format!("{error:?}"))
    });
    match probe {
        Ok(()) => true,
        Err(error) => {
            assert!(
                std::env::var_os("CRYPTHIX_REQUIRE_SECRETMEM").is_none_or(|v| v != "1"),
                "{test}: this system must have secret memory: {error}"
            );
            let _ = writeln!(
                std::io::stderr(),
                "skipped {test}: this system cannot give secret memory: {error}"
            );
            false
        }
    }
}

pub(crate) fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A fresh folder for one test, short enough for a socket path.
pub(crate) fn folder(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CRYPTHIX_PERF_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from);
    let dir = base.join(format!("d-{name}-{}-{n}", std::process::id() % 100_000));
    let _ = fs::remove_dir_all(&dir);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .expect("folder");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    dir
}

pub(crate) struct Env {
    pub(crate) root: PathBuf,
    pub(crate) socket: PathBuf,
    pub(crate) vault: PathBuf,
}

/// A store root with a vault for user `uid` and a folder for the socket.
pub(crate) fn make_store(name: &str, uid: u32) -> Env {
    make_store_in(&folder(name), uid)
}

/// As [`make_store`], in the folder `base` (made if missing).
pub(crate) fn make_store_in(base: &Path, uid: u32) -> Env {
    let base = base.to_path_buf();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&base)
        .expect("base");
    let root = base.join("store");
    let run = base.join("run");
    for dir in [&root, &run] {
        fs::DirBuilder::new().mode(0o700).create(dir).expect("dir");
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let user = root.join(uid.to_string());
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&user)
        .expect("user dir");
    let staging = user.join("staging");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = VaultDir::create(&staging).unwrap_or_else(|e| panic!("{e:?}"));
    let backend = dir.backend();
    let made = init_into(
        &backend,
        &RealFs::new(staging.clone()),
        &InitParams {
            passphrase: &Passphrase::new_normalized(PASSPHRASE.to_owned()).expect("passphrase"),
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: 1_700_000_000,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    drop((dir, backend));
    let vault = user.join(crypthix_vault::session::hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &vault).expect("renames");
    Env {
        socket: run.join("s"),
        root,
        vault,
    }
}

pub(crate) struct Daemon {
    pub(crate) child: Child,
    pub(crate) socket: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(crate) fn spawn(env: &Env) -> Daemon {
    spawn_with(env, &[])
}

/// [`spawn`] with more arguments for the daemon.
pub(crate) fn spawn_with(env: &Env, extra: &[&str]) -> Daemon {
    let mut child = Command::new(BIN)
        .args(extra)
        .arg("--store-root")
        .arg(&env.root)
        .arg("--socket")
        .arg(&env.socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starts");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if Client::connect(&env.socket).is_ok() {
            return Daemon {
                child,
                socket: env.socket.clone(),
            };
        }
        if let Some(status) = child.try_wait().expect("polls") {
            let mut text = String::new();
            if let Some(mut err) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut err, &mut text);
            }
            panic!("the daemon exited early with {status}: {text}");
        }
        assert!(
            Instant::now() < deadline,
            "the daemon did not open its socket"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub(crate) fn connect(daemon: &Daemon) -> Client {
    Client::connect(&daemon.socket).expect("connects")
}

/// A pipe that holds `text`, closed on the writing side.
pub(crate) fn credential(text: &str) -> std::os::fd::OwnedFd {
    let (r, w) = rustix::pipe::pipe().expect("pipe");
    let mut writer = File::from(w);
    writer.write_all(text.as_bytes()).expect("writes");
    drop(writer);
    r
}

pub(crate) fn unlock(client: &mut Client, text: &str) -> Answer {
    let fd = credential(text);
    client
        .call(&Request::Unlock { recovery: false }, &[fd.as_fd()])
        .expect("answers")
}

pub(crate) fn put(client: &mut Client, dir: &Path, path: &str, bytes: &[u8]) -> Answer {
    let file = dir.join(format!("src-{}", path.replace('/', "_")));
    fs::write(&file, bytes).expect("source");
    let source = File::open(&file).expect("open");
    client
        .call(
            &Request::Put {
                path: path.to_owned(),
                secret: false,
            },
            &[source.as_fd()],
        )
        .expect("answers")
}

pub(crate) fn get(client: &mut Client, dir: &Path, path: &str) -> (Answer, Vec<u8>) {
    let target = dir.join(format!("out-{}", path.replace('/', "_")));
    let sink = File::create(&target).expect("sink");
    let answer = client
        .call(
            &Request::Get {
                path: path.to_owned(),
            },
            &[sink.as_fd()],
        )
        .expect("answers");
    (answer, fs::read(&target).expect("read"))
}

/// The pids of the children of `pid`.
pub(crate) fn children(pid: u32) -> Vec<u32> {
    let text = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
    text.split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect()
}

/// The child of `front` started as `role` (`key-holder` or `mount-server`).
pub(crate) fn child_as(front: u32, role: &str) -> u32 {
    let found: Vec<u32> = children(front)
        .into_iter()
        .filter(|pid| {
            fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|line| line.split(|b| *b == 0).nth(1) == Some(role.as_bytes()))
        })
        .collect();
    assert_eq!(found.len(), 1, "one {role} under {front}: {found:?}");
    found[0]
}

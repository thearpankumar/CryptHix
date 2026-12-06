//! Starting up and the accept loop.

use std::io::Write;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(feature = "bpf-lsm")]
use crate::guard;
use crypthix_fs::helper_server::{Helper, HelperConfig, Served};
use crypthix_fs::mounts::KernelMounts;

/// How long one connection may take to say its one thing.
const PATIENCE: Duration = Duration::from_secs(5);

/// How often the guard's maps and heartbeat are looked at.
const TICK: Duration = Duration::from_secs(1);

struct Args {
    store: PathBuf,
    socket: PathBuf,
    daemon_exe: Option<PathBuf>,
    bpf_guard: bool,
    protect: Vec<PathBuf>,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let (mut store, mut socket, mut daemon_exe) = (None, None, None);
    let (mut bpf_guard, mut protect) = (false, Vec::new());
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let mut value = |name: &str| {
            words
                .next()
                .map(PathBuf::from)
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match word.as_str() {
            "--store" => store = Some(value("--store")?),
            "--socket" => socket = Some(value("--socket")?),
            "--daemon-exe" => daemon_exe = Some(value("--daemon-exe")?),
            "--bpf-guard" => bpf_guard = true,
            "--protect" => protect.push(value("--protect")?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Args {
        store: store.ok_or("--store is required")?,
        socket: socket.ok_or("--socket is required")?,
        daemon_exe,
        bpf_guard,
        protect,
    })
}

/// Checks the socket's folder: an absolute path with no `..`, every folder on the way a real
/// directory (no link) that root or this process's user owns and that neither group nor others
/// can write. Nobody else can then put a link where the socket goes, so root never acts on a
/// path someone else chose.
fn check_folder(socket: &Path) -> Result<(), String> {
    let bad = |why: &str| format!("the socket's folder {why}");
    if !socket.is_absolute()
        || socket
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err("the socket path must be absolute, with no `.` or `..`".to_owned());
    }
    let me = rustix::process::geteuid().as_raw();
    let folder = socket.parent().ok_or_else(|| bad("is missing"))?;
    for dir in folder.ancestors() {
        let meta =
            std::fs::symlink_metadata(dir).map_err(|e| bad(&format!("cannot be read: {e}")))?;
        if !meta.file_type().is_dir() {
            return Err(bad("is reached through a link or is not a directory"));
        }
        if meta.uid() != 0 && meta.uid() != me {
            return Err(bad("belongs to another user"));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(bad("can be written by others"));
        }
    }
    Ok(())
}

/// Makes the listening socket: nothing else may be there, the umask keeps it at mode 0600 from
/// the first moment, and it is the daemon's (the store's owner) alone. Its folder was checked,
/// and the owner is changed without following a link, on the socket that was just bound.
fn listen(args: &Args, owner: u32) -> Result<UnixListener, String> {
    check_folder(&args.socket)?;
    if args.socket.exists() {
        // A helper that answers is already running; one that does not left a file behind.
        if UnixStream::connect(&args.socket).is_ok() {
            return Err("another helper is already listening on the socket".to_owned());
        }
        std::fs::remove_file(&args.socket)
            .map_err(|e| format!("cannot remove the stale socket: {e}"))?;
    }
    let before = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o177));
    let listener = UnixListener::bind(&args.socket);
    rustix::process::umask(before);
    let listener = listener.map_err(|e| format!("cannot listen on the socket: {e}"))?;
    let meta = std::fs::symlink_metadata(&args.socket)
        .map_err(|e| format!("cannot read the socket: {e}"))?;
    if !meta.file_type().is_socket() || meta.mode() & 0o777 != 0o600 {
        return Err("the socket is not the one just made".to_owned());
    }
    rustix::fs::chownat(
        rustix::fs::CWD,
        &args.socket,
        Some(rustix::fs::Uid::from_raw(owner)),
        None,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|e| format!("cannot give the socket to the daemon's user: {e}"))?;
    Ok(listener)
}

/// The helper's sandbox: no disk rules, the mount calls, no socket of its own.
fn sandbox_profile(bpf: bool) -> crypthix_hardening::sandbox::Profile {
    use crypthix_hardening::sandbox::Extra;
    crypthix_hardening::sandbox::Profile {
        name: "the root helper",
        disk: None,
        extra: if bpf {
            &[Extra::Mounting, Extra::Bpf]
        } else {
            &[Extra::Mounting]
        },
        unix_sockets: false,
        internet_sockets: false,
        require_landlock: false,
    }
}

/// The guard flags that cannot go together or that this build cannot meet. Both builds refuse
/// the same way: a `--protect` that nothing would enforce is never ignored in silence (R-132).
fn check_flags(args: &Args, built_with_guard: bool) -> Result<(), String> {
    if !args.protect.is_empty() && !args.bpf_guard {
        return Err("--protect needs --bpf-guard".to_owned());
    }
    if args.bpf_guard && !built_with_guard {
        return Err("this helper was built without the `bpf-lsm` feature".to_owned());
    }
    Ok(())
}

#[cfg(feature = "bpf-lsm")]
type Running = Option<guard::Running>;
#[cfg(not(feature = "bpf-lsm"))]
type Running = Option<std::convert::Infallible>;

#[cfg(feature = "bpf-lsm")]
fn start_guard(args: &Args, owner: u32) -> Result<Running, String> {
    check_flags(args, true)?;
    if !args.bpf_guard {
        return Ok(None);
    }
    guard::start(
        &args.store,
        &args.socket,
        owner,
        args.daemon_exe.as_deref(),
        &args.protect,
    )
    .map(Some)
}

#[cfg(not(feature = "bpf-lsm"))]
fn start_guard(args: &Args, _owner: u32) -> Result<Running, String> {
    check_flags(args, false)?;
    Ok(None)
}

#[cfg(feature = "bpf-lsm")]
fn tick_guard(running: &mut Running) {
    if let Some(guard) = running {
        match guard.tick() {
            Ok(Some(change)) => {
                let _ = writeln!(std::io::stderr(), "crypthix-helper: the guard: {change:?}");
            }
            Ok(None) => {}
            Err(error) => {
                let _ = writeln!(std::io::stderr(), "crypthix-helper: the guard: {error}");
            }
        }
    }
}

#[cfg(not(feature = "bpf-lsm"))]
fn tick_guard(_running: &mut Running) {}

/// The guard as the questions of the daemon see it: none for a helper started without one.
#[cfg(feature = "bpf-lsm")]
fn queries(running: &mut Running) -> Option<&mut dyn crypthix_fs::guard_proto::GuardQueries> {
    running
        .as_mut()
        .map(|g| g as &mut dyn crypthix_fs::guard_proto::GuardQueries)
}

#[cfg(not(feature = "bpf-lsm"))]
fn queries(_running: &mut Running) -> Option<&mut dyn crypthix_fs::guard_proto::GuardQueries> {
    None
}

pub(crate) fn run(args: &[String]) -> Result<(), String> {
    let args = parse(args)?;
    crypthix_hardening::process::harden()?;
    let meta = std::fs::symlink_metadata(&args.store)
        .map_err(|e| format!("cannot read the store folder: {e}"))?;
    if !meta.is_dir() || meta.mode() & 0o7777 != 0o700 {
        return Err("the store is not a real directory with mode 0700".to_owned());
    }
    let owner = meta.uid();
    if owner == 0 {
        return Err("the store belongs to root: the daemon has a user of its own".to_owned());
    }
    let listener = listen(&args, owner)?;
    // The guard is loaded before the sandbox takes `bpf` away from every other process.
    let mut running = start_guard(&args, owner)?;
    // After the setup that needs more (the socket) and before the first request. No Landlock: it
    // refuses the mount calls of a sandboxed process, so the helper has no disk rules; the
    // allowlist takes away `execve`, `fork`, `ptrace`, `bpf` and everything else it does not use,
    // and keeps `mount`, `umount2` and `openat2` (O2, M-57).
    crypthix_hardening::sandbox::apply(&sandbox_profile(args.bpf_guard))?;
    let mut helper = Helper::new(
        HelperConfig {
            store_root: args.store,
            store_uid: owner,
            daemon_uid: owner,
            daemon_exe: args.daemon_exe,
        },
        KernelMounts,
    );
    // Only a guard needs the loop to wake each second; without one the accept blocks.
    let polling = running.is_some();
    listener
        .set_nonblocking(polling)
        .map_err(|e| format!("cannot poll the socket: {e}"))?;
    let mut last_tick = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if stream.set_read_timeout(Some(PATIENCE)).is_err()
                    || stream.set_write_timeout(Some(PATIENCE)).is_err()
                {
                    continue;
                }
                // Nothing about the request is logged: not the path, not the user.
                match helper.serve_with(&stream, queries(&mut running)) {
                    // The mount table changed: the guard follows at once. A question about the
                    // guard changes nothing, and does not make the helper do the whole tick
                    // again, so a flood of them costs it no more than the answers (M-28).
                    Ok(Served::Request) => {
                        last_tick = Instant::now()
                            .checked_sub(TICK)
                            .unwrap_or_else(Instant::now);
                    }
                    Ok(Served::Query) => {}
                    Err(error) => {
                        let _ = writeln!(
                            std::io::stderr(),
                            "crypthix-helper: a connection ended: {error}"
                        );
                        last_tick = Instant::now()
                            .checked_sub(TICK)
                            .unwrap_or_else(Instant::now);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {}
        }
        if polling && last_tick.elapsed() >= TICK {
            last_tick = Instant::now();
            tick_guard(&mut running);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The helper's profile refuses a call it must never make: a new program, a socket of its
    /// own (network or Unix). A thread of its own holds the filter, not the other tests.
    #[test]
    fn the_helpers_profile_refuses_a_program_and_a_socket_of_its_own() {
        std::thread::spawn(|| {
            crypthix_hardening::sandbox::apply(&sandbox_profile(false)).expect("applies");
            let program = std::process::Command::new("/bin/true").spawn();
            assert!(program.is_err(), "the helper started a program");
            let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect_err("a network socket");
            assert_eq!(
                tcp.raw_os_error(),
                Some(rustix::io::Errno::PERM.raw_os_error())
            );
            let path = std::env::temp_dir().join(format!("helper-sock-{}", std::process::id()));
            let unix = UnixListener::bind(&path).expect_err("a Unix socket of its own");
            assert_eq!(
                unix.raw_os_error(),
                Some(rustix::io::Errno::PERM.raw_os_error())
            );
            // A thread is still allowed: the filter holds for it too.
            assert!(std::thread::spawn(|| 1).join().is_ok());
        })
        .join()
        .expect("the sandboxed thread");
    }

    fn words(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn the_guard_flags_are_read() {
        let args = parse(&words(
            "--store /s --socket /r/h.sock --daemon-exe /d --bpf-guard --protect /a --protect /b",
        ))
        .expect("reads");
        assert!(args.bpf_guard);
        assert_eq!(args.protect, [PathBuf::from("/a"), PathBuf::from("/b")]);
        assert_eq!(args.daemon_exe, Some(PathBuf::from("/d")));
        let plain = parse(&words("--store /s --socket /r/h.sock")).expect("reads");
        assert!(!plain.bpf_guard && plain.protect.is_empty());
        assert!(parse(&words("--store /s --socket /r --protect")).is_err());
    }

    #[test]
    fn a_protect_without_the_guard_and_a_guard_without_its_feature_are_refused() {
        let args = |line: &str| parse(&words(line)).expect("reads");
        let base = "--store /s --socket /r/h.sock";
        for built in [true, false] {
            let only_protect = args(&format!("{base} --protect /a"));
            let said = check_flags(&only_protect, built).expect_err("ignored in silence");
            assert!(said.contains("--protect needs --bpf-guard"), "{said}");
        }
        let guard = args(&format!("{base} --bpf-guard --protect /a"));
        assert_eq!(check_flags(&guard, true), Ok(()));
        let said = check_flags(&guard, false).expect_err("no feature");
        assert!(said.contains("`bpf-lsm` feature"), "{said}");
        assert_eq!(check_flags(&args(base), false), Ok(()));
    }
}

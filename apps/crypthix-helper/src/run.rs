//! Starting up and the accept loop.

use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

use crypthix_fs::helper_server::{Helper, HelperConfig};
use crypthix_fs::mounts::KernelMounts;

/// How long one connection may take to say its one thing.
const PATIENCE: Duration = Duration::from_secs(5);

struct Args {
    store: PathBuf,
    socket: PathBuf,
    daemon_exe: Option<PathBuf>,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let (mut store, mut socket, mut daemon_exe) = (None, None, None);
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
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Args {
        store: store.ok_or("--store is required")?,
        socket: socket.ok_or("--socket is required")?,
        daemon_exe,
    })
}

/// Makes the listening socket: nothing else may be there, the umask keeps it private from the
/// first moment, and it is the daemon's (the store's owner) alone.
fn listen(args: &Args, owner: u32) -> Result<UnixListener, String> {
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
    rustix::fs::chown(&args.socket, Some(rustix::fs::Uid::from_raw(owner)), None)
        .map_err(|e| format!("cannot give the socket to the daemon's user: {e}"))?;
    std::fs::set_permissions(&args.socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot set the socket's mode: {e}"))?;
    Ok(listener)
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
    let mut helper = Helper::new(
        HelperConfig {
            store_root: args.store,
            store_uid: owner,
            daemon_uid: owner,
            daemon_exe: args.daemon_exe,
        },
        KernelMounts,
    );
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if stream.set_read_timeout(Some(PATIENCE)).is_err()
            || stream.set_write_timeout(Some(PATIENCE)).is_err()
        {
            continue;
        }
        // Nothing about the request is logged: not the path, not the user.
        if let Err(error) = helper.serve(&stream) {
            let _ = writeln!(
                std::io::stderr(),
                "crypthix-helper: a connection ended: {error}"
            );
        }
    }
    Ok(())
}

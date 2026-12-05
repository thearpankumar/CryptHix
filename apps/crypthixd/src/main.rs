//! `crypthixd`: the daemon. `crypthixd [--store-root DIR] [--socket PATH]` runs the front
//! process, which starts the decider (`crypthixd decider --store-root DIR`), the mount process
//! (`crypthixd mount-server --store-root DIR`) and the key holder
//! (`crypthixd key-holder --store-root DIR`) itself.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
use crypthixd::sandbox::Require;

/// A child process's main: the store root and what is required.
#[cfg(target_os = "linux")]
type ChildMain = fn(PathBuf, Require) -> Result<(), String>;

#[cfg(target_os = "linux")]
fn parse(args: &[String], takes_socket: bool) -> Result<(PathBuf, PathBuf, Require), String> {
    let mut store_root = PathBuf::from("/var/lib/crypthix");
    let mut socket = PathBuf::from("/run/crypthix/api.sock");
    let mut require = Require::default();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let mut value = |name: &str| words.next().ok_or_else(|| format!("{name} needs a value"));
        match word.as_str() {
            "--store-root" => store_root = PathBuf::from(value("--store-root")?),
            "--socket" if takes_socket => socket = PathBuf::from(value("--socket")?),
            crypthixd::sandbox::REQUIRE_LANDLOCK_ARGUMENT => require.landlock = true,
            crypthixd::binary::REQUIRE_BINARY_ARGUMENT => require.binary = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok((store_root, socket, require))
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use crypthixd::{decider, front, holder, mountproc};
    let args: Vec<String> = std::env::args().skip(1).collect();
    let child: Option<ChildMain> = match args.first().map(String::as_str) {
        Some("key-holder") => Some(holder::run),
        Some("mount-server") => Some(mountproc::run),
        Some("decider") => Some(decider::run),
        _ => None,
    };
    let result = if let Some(run) = child {
        match parse(&args[1..], false) {
            Ok((root, _, require)) => run(root, require),
            Err(e) => Err(e),
        }
    } else {
        match parse(&args, true) {
            Ok((store_root, socket, require)) => front::run(&front::Config {
                store_root,
                socket,
                require,
            }),
            Err(e) => Err(e),
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            let _ = writeln!(std::io::stderr(), "crypthixd: {reason}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    let _ = writeln!(std::io::stderr(), "crypthixd: Linux only");
    ExitCode::FAILURE
}

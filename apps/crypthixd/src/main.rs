//! `crypthixd`: the daemon. `crypthixd [--store-root DIR] [--socket PATH] [--helper-exe PATH]
//! [--tpm-device TCTI]`
//! runs the front process, which starts the inspector (`crypthixd inspector --store-root DIR`), the
//! decider (`crypthixd decider --store-root DIR`), the mount process
//! (`crypthixd mount-server --store-root DIR`) and the key holder
//! (`crypthixd key-holder --store-root DIR --peers FRONT,DECIDER,MOUNT`) itself.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
use crypthixd::sandbox::Require;

/// A child process's main: the store root, what is required, the processes of the daemon it is
/// told of, the TPM's TCTI name (the key holder alone uses these two) and the CA file of a
/// `test-tls` build (the notifier alone uses it); the others ignore them.
#[cfg(target_os = "linux")]
type ChildMain =
    fn(PathBuf, Require, &[u32], Option<String>, Option<PathBuf>) -> Result<(), String>;

/// What the command line says.
#[cfg(target_os = "linux")]
struct Options {
    store_root: PathBuf,
    socket: PathBuf,
    helper_exe: PathBuf,
    require: Require,
    peers: Vec<u32>,
    tpm_device: Option<String>,
    /// A CA file the notifier trusts: only a build with the `test-tls` feature takes it.
    test_ca: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
fn parse(args: &[String], takes_socket: bool) -> Result<Options, String> {
    let mut store_root = PathBuf::from("/var/lib/crypthix");
    let mut socket = PathBuf::from("/run/crypthix/api.sock");
    let mut helper_exe = PathBuf::from(crypthixd::binary::HELPER_EXE);
    let mut require = Require::default();
    let mut peers = Vec::new();
    let mut tpm_device = None;
    #[cfg_attr(not(feature = "test-tls"), expect(unused_mut))]
    let mut test_ca = None;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let mut value = |name: &str| words.next().ok_or_else(|| format!("{name} needs a value"));
        match word.as_str() {
            "--store-root" => store_root = PathBuf::from(value("--store-root")?),
            "--peers" if !takes_socket => {
                peers = value("--peers")?
                    .split(',')
                    .map(|pid| pid.parse::<u32>().map_err(|_| "--peers: not a process ID"))
                    .collect::<Result<Vec<u32>, _>>()?;
            }
            "--socket" if takes_socket => socket = PathBuf::from(value("--socket")?),
            "--helper-exe" if takes_socket => helper_exe = PathBuf::from(value("--helper-exe")?),
            "--tpm-device" => tpm_device = Some(value("--tpm-device")?.clone()),
            #[cfg(feature = "test-tls")]
            "--test-ca" => test_ca = Some(PathBuf::from(value("--test-ca")?)),
            crypthixd::sandbox::REQUIRE_LANDLOCK_ARGUMENT => require.landlock = true,
            crypthixd::binary::REQUIRE_BINARY_ARGUMENT => require.binary = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Options {
        store_root,
        socket,
        helper_exe,
        require,
        peers,
        tpm_device,
        test_ca,
    })
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    #[cfg(feature = "webhooks")]
    use crypthixd::notifier;
    use crypthixd::{decider, front, holder, inspector, mountproc};
    let args: Vec<String> = std::env::args().skip(1).collect();
    let child: Option<ChildMain> = match args.first().map(String::as_str) {
        Some("key-holder") => {
            Some(|root, require, peers, tpm, _| holder::run(root, require, peers, tpm))
        }
        Some("mount-server") => Some(|root, require, _, _, _| mountproc::run(root, require)),
        Some("decider") => Some(|root, require, _, _, _| decider::run(root, require)),
        Some("inspector") => Some(|root, require, _, _, _| inspector::run(&root, require)),
        #[cfg(feature = "webhooks")]
        Some("notifier") => {
            Some(|root, require, _, _, test_ca| notifier::run(&root, require, test_ca.as_deref()))
        }
        _ => None,
    };
    let result = if let Some(run) = child {
        match parse(&args[1..], false) {
            Ok(options) => run(
                options.store_root,
                options.require,
                &options.peers,
                options.tpm_device,
                options.test_ca,
            ),
            Err(e) => Err(e),
        }
    } else {
        match parse(&args, true) {
            Ok(options) => front::run(&front::Config {
                store_root: options.store_root,
                socket: options.socket,
                helper_exe: options.helper_exe,
                require: options.require,
                tpm_device: options.tpm_device,
                test_ca: options.test_ca,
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

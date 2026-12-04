//! The crypthix command-line interface.

use std::io::Write;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
use crypthix_cli::args;
#[cfg(target_os = "linux")]
use crypthix_cli::commands;
#[cfg(target_os = "linux")]
use crypthix_cli::error::CliError;
#[cfg(target_os = "linux")]
use crypthix_cli::hardening;
#[cfg(target_os = "linux")]
use crypthix_cli::raw_out::RawStdout;
#[cfg(target_os = "linux")]
use crypthix_crypto::secure_mem;

#[cfg(target_os = "linux")]
fn start() -> Result<(), CliError> {
    // Before any key, passphrase or plaintext exists: no core dump, no ptrace attach, and the
    // secret-memory pool set up with its default minimum.
    hardening::harden().map_err(CliError::Failed)?;
    let words: Vec<String> = std::env::args().skip(1).collect();
    let (global, command) = args::parse(&words, args::store_from_environment())?;
    secure_mem::init(secure_mem::Config::default())
        .map_err(|e| CliError::failed("secure memory", &e))?;
    let mut out = RawStdout::new().map_err(|e| CliError::failed("standard output", &e.kind()))?;
    let mut err = std::io::stderr().lock();
    commands::run(&global, &command, &mut out, &mut err)
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    let _ = writeln!(
        std::io::stderr(),
        "crypthix: this platform is not supported yet (Linux only)"
    );
    ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "crypthix: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

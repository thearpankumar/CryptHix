//! The command line of `crypthix`: no argument list panics the parser, and what it refuses is a
//! usage error.

use std::path::PathBuf;

use crypthix_cli::args::{Command, parse};

/// Splits `data` at NUL bytes into arguments and parses them as `crypthix` would.
///
/// # Panics
///
/// If the parser panics, refuses with anything but a usage error (exit code 2), or accepts a
/// command whose operands are not among the arguments it was given.
pub fn cli_args(data: &[u8]) {
    let words: Vec<String> = data
        .split(|b| *b == 0)
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    match parse(&words, PathBuf::from("/store")) {
        Err(error) => assert_eq!(
            error.exit_code(),
            2,
            "a refused command line is a usage error"
        ),
        Ok((global, command)) => {
            let given = |text: &str| words.iter().any(|w| w == text);
            if let Some(vault) = &global.vault {
                assert!(given(vault), "the vault is an argument");
            }
            if let Some(socket) = &global.socket {
                assert!(
                    given(&socket.to_string_lossy()),
                    "the socket is an argument"
                );
            }
            match command {
                Command::Put { source, path, .. } => {
                    assert!(given(&source.to_string_lossy()) && given(&path));
                }
                Command::Get { path, out, .. } => {
                    assert!(given(&path) && given(&out.to_string_lossy()));
                }
                _ => {}
            }
        }
    }
}

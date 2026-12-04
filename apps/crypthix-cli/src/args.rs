//! The command line.

use std::path::PathBuf;

use crate::error::CliError;

/// The store folder when neither `--store` nor `CRYPTHIX_STORE` says otherwise (FS-92).
pub const DEFAULT_STORE: &str = "/var/lib/crypthix";

/// Options every command takes.
#[derive(Debug, PartialEq, Eq)]
pub struct Global {
    /// The folder that holds the vault folders.
    pub store: PathBuf,
    /// Which vault, as 32 hex digits or Crockford Base32; none means the only one there.
    pub vault: Option<String>,
    /// Re-trust the newest root after a lost device state (FS-81).
    pub retrust: bool,
    /// Unlock with the printed recovery text instead of the passphrase.
    pub recovery: bool,
    /// The daemon's socket; none means `CRYPTHIX_SOCKET` or the default.
    pub socket: Option<PathBuf>,
    /// Never talk to the daemon: open the vault in this process.
    pub direct: bool,
}

/// A command.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Make a vault.
    Init {
        /// Take a generated passphrase instead of a typed one.
        generate: bool,
    },
    /// Store a file.
    Put {
        /// The file to read.
        source: PathBuf,
        /// Its path in the vault.
        path: String,
        /// Secret class: fixed chunks, never compressed or reused.
        secret: bool,
    },
    /// Write a file out.
    Get {
        /// The path in the vault.
        path: String,
        /// Where to write.
        out: PathBuf,
        /// Replace an existing file.
        force: bool,
    },
    /// The complete verified walk.
    Verify,
    /// KEK rotation, or a refusal of the root rotation.
    Rotate {
        /// The user asked for a root rotation.
        root: bool,
    },
    /// What the vault and the process look like.
    Status,
    /// Give the daemon the passphrase (or the recovery text) so it unlocks the vault.
    Unlock,
    /// Make the daemon drop the vault's keys.
    Lock,
    /// Mount the vault at a directory of the caller's own, through the daemon and its root helper.
    Mount {
        /// The mount point.
        path: PathBuf,
    },
    /// Take the mount down.
    Unmount {
        /// The mount point.
        path: PathBuf,
    },
    /// The usage text.
    Help,
}

/// The usage text.
pub const USAGE: &str = "usage: crypthix [--store DIR] [--vault ID] [--retrust] [--recovery] [--socket PATH] [--direct] <command>\n\
\n\
commands:\n\
  init [--generate-passphrase]       make a vault; prints the recovery share once\n\
  put [--secret] <file> <vault-path> store a file (read as a stream)\n\
  get [--force] <vault-path> <file>  write a file out, atomically\n\
  verify                             check every node, manifest and chunk reference\n\
  rotate                             rotate the epoch key (KEK, E7)\n\
  status                             vault, device state, hardening and secure memory\n\
  unlock                             give the daemon the passphrase (or --recovery text)\n\
  lock                               make the daemon drop the vault's keys\n\
  mount <dir>                        mount the vault at a directory of yours (daemon, root helper)\n\
  unmount <dir>                      take the mount down\n\
\n\
When the daemon's socket (--socket, CRYPTHIX_SOCKET or /run/crypthix/api.sock) answers, every\n\
command but init goes through it; --direct opens the vault in this process instead.\n\
\n\
A root rotation (a copy into a new vault with every blob sealed again) needs E8 and is not\n\
offered yet. The passphrase is read without echo from the terminal, or one line from standard\n\
input when that is not a terminal.\n";

/// A mount point as an absolute path, with no link followed here: the directory is made absolute
/// from the working directory and nothing else; the root helper checks the rest.
fn mount_point(text: &str) -> Result<PathBuf, CliError> {
    let path = std::path::absolute(text)
        .map_err(|e| usage(&format!("the mount point cannot be made absolute: {e}")))?;
    // The rule of the helper's protocol, which checks it again.
    let valid = path.to_str().is_some_and(|p| {
        p.strip_prefix('/').is_some_and(|rest| {
            !p.contains('\0')
                && rest
                    .split('/')
                    .all(|c| !c.is_empty() && c != "." && c != "..")
        })
    });
    if valid {
        Ok(path)
    } else {
        Err(usage(
            "the mount point must be a plain path: no empty, . or .. component, no trailing slash",
        ))
    }
}

fn mount_command(mount: bool, dir: &str) -> Result<Command, CliError> {
    let path = mount_point(dir)?;
    Ok(if mount {
        Command::Mount { path }
    } else {
        Command::Unmount { path }
    })
}

fn usage(text: &str) -> CliError {
    CliError::Usage(format!("{text}\n{USAGE}"))
}

/// The store folder from the environment variable `CRYPTHIX_STORE`, else [`DEFAULT_STORE`].
#[must_use]
pub fn store_from_environment() -> PathBuf {
    std::env::var_os("CRYPTHIX_STORE").map_or_else(|| PathBuf::from(DEFAULT_STORE), PathBuf::from)
}

/// Reads the arguments after the program name. `default_store` is the folder used when no
/// `--store` is given. Options of the program come before the command; after the command, a
/// lone `--` ends the options, so an operand may begin with `--`.
///
/// # Errors
///
/// [`CliError::Usage`] for anything unknown or missing.
pub fn parse(args: &[String], default_store: PathBuf) -> Result<(Global, Command), CliError> {
    let mut global = Global {
        store: default_store,
        vault: None,
        retrust: false,
        recovery: false,
        socket: None,
        direct: false,
    };
    let mut iter = args.iter().peekable();
    let command = loop {
        let Some(arg) = iter.next() else {
            return Ok((global, Command::Help));
        };
        match arg.as_str() {
            "--store" => {
                global.store =
                    PathBuf::from(iter.next().ok_or_else(|| usage("--store needs a folder"))?);
            }
            "--vault" => {
                global.vault = Some(
                    iter.next()
                        .ok_or_else(|| usage("--vault needs an ID"))?
                        .clone(),
                );
            }
            "--socket" => {
                global.socket = Some(PathBuf::from(
                    iter.next().ok_or_else(|| usage("--socket needs a path"))?,
                ));
            }
            "--direct" => global.direct = true,
            "--retrust" => global.retrust = true,
            "--recovery" => global.recovery = true,
            "-h" | "--help" | "help" => return Ok((global, Command::Help)),
            other if other.starts_with("--") => {
                return Err(usage(&format!("unknown option {other}")));
            }
            other => break other.to_owned(),
        }
    };
    let (mut flags, mut positional): (Vec<&String>, Vec<&String>) = (Vec::new(), Vec::new());
    let mut options_ended = false;
    for arg in iter {
        if !options_ended && arg == "--" {
            options_ended = true;
        } else if !options_ended && arg.starts_with("--") {
            flags.push(arg);
        } else {
            positional.push(arg);
        }
    }
    let has = |name: &str| flags.iter().any(|f| f.as_str() == name);
    for flag in &flags {
        let known: &[&str] = match command.as_str() {
            "init" => &["--generate-passphrase"],
            "put" => &["--secret"],
            "get" => &["--force"],
            "rotate" => &["--root"],
            _ => &[],
        };
        if !known.contains(&flag.as_str()) {
            return Err(usage(&format!("unknown option {flag} for {command}")));
        }
    }
    let command = match (command.as_str(), positional.as_slice()) {
        ("init", []) => Command::Init {
            generate: has("--generate-passphrase"),
        },
        ("put", [source, path]) => Command::Put {
            source: PathBuf::from(source.as_str()),
            path: (*path).clone(),
            secret: has("--secret"),
        },
        ("get", [path, out]) => Command::Get {
            path: (*path).clone(),
            out: PathBuf::from(out.as_str()),
            force: has("--force"),
        },
        ("verify", []) => Command::Verify,
        ("rotate", []) => Command::Rotate {
            root: has("--root"),
        },
        ("status", []) => Command::Status,
        ("unlock", []) => Command::Unlock,
        ("lock", []) => Command::Lock,
        (which @ ("mount" | "unmount"), [dir]) => mount_command(which == "mount", dir)?,
        (
            name @ ("init" | "put" | "get" | "verify" | "rotate" | "status" | "unlock" | "lock"
            | "mount" | "unmount"),
            _,
        ) => {
            return Err(usage(&format!("wrong arguments for {name}")));
        }
        (other, _) => return Err(usage(&format!("unknown command {other}"))),
    };
    Ok((global, command))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn parsed(list: &[&str]) -> Result<(Global, Command), CliError> {
        parse(&args(list), PathBuf::from("/default"))
    }

    #[test]
    fn commands_parse_with_their_flags() {
        let (g, c) = parsed(&["--store", "/x", "put", "--secret", "a", "b/c"]).expect("parses");
        assert_eq!(g.store, PathBuf::from("/x"));
        assert_eq!(
            c,
            Command::Put {
                source: "a".into(),
                path: "b/c".into(),
                secret: true
            }
        );
        assert_eq!(
            parsed(&["rotate", "--root"]).expect("p").1,
            Command::Rotate { root: true }
        );
        assert_eq!(
            parsed(&["init", "--generate-passphrase"]).expect("p").1,
            Command::Init { generate: true }
        );
        assert_eq!(parsed(&[]).expect("p").1, Command::Help);
    }

    #[test]
    fn the_global_options_are_read_before_the_command() {
        let (g, c) = parsed(&[
            "--vault",
            "0123456789abcdef0123456789abcdef",
            "--retrust",
            "--recovery",
            "status",
        ])
        .expect("parses");
        assert_eq!(g.store, PathBuf::from("/default"), "the default store");
        assert_eq!(g.vault.as_deref(), Some("0123456789abcdef0123456789abcdef"));
        assert!(g.retrust && g.recovery);
        assert_eq!(c, Command::Status);
        let (g, _) = parsed(&["status"]).expect("parses");
        assert!(g.vault.is_none() && !g.retrust && !g.recovery);
        assert_eq!(
            parsed(&["--vault"]).expect_err("needs an ID").exit_code(),
            2
        );
        // After the command, a global option is an unknown option of that command.
        assert_eq!(
            parsed(&["status", "--retrust"])
                .expect_err("refused")
                .exit_code(),
            2
        );
    }

    #[test]
    fn the_daemon_options_and_commands_parse() {
        let (g, c) = parsed(&["--socket", "/run/x.sock", "--direct", "unlock"]).expect("parses");
        assert_eq!(g.socket, Some(PathBuf::from("/run/x.sock")));
        assert!(g.direct);
        assert_eq!(c, Command::Unlock);
        assert_eq!(parsed(&["lock"]).expect("p").1, Command::Lock);
        assert_eq!(
            parsed(&["mount", "/home/u/vault"]).expect("p").1,
            Command::Mount {
                path: "/home/u/vault".into()
            }
        );
        assert_eq!(
            parsed(&["unmount", "/home/u/vault"]).expect("p").1,
            Command::Unmount {
                path: "/home/u/vault".into()
            }
        );
        // A relative path is made absolute from here, and a path the helper would refuse is
        // refused before anything is sent.
        let here = std::env::current_dir().expect("cwd");
        let Command::Mount { path } = parsed(&["mount", "vault"]).expect("p").1 else {
            panic!("a mount");
        };
        assert_eq!(path, here.join("vault"));
        // Repeated slashes are folded by making the path absolute; a `..` is not resolved here.
        assert_eq!(
            parsed(&["mount", "/a//b"]).expect("p").1,
            Command::Mount {
                path: "/a/b".into()
            }
        );
        for bad in [
            &["mount"][..],
            &["mount", "a", "b"],
            &["mount", "/a/../b"],
            &["mount", "--force", "/a"],
            &["unmount"],
        ] {
            assert_eq!(parsed(bad).expect_err("refused").exit_code(), 2, "{bad:?}");
        }
        let (g, _) = parsed(&["status"]).expect("parses");
        assert!(g.socket.is_none() && !g.direct);
        assert_eq!(
            parsed(&["--socket"]).expect_err("needs a path").exit_code(),
            2
        );
        assert_eq!(
            parsed(&["unlock", "x"])
                .expect_err("no operands")
                .exit_code(),
            2
        );
        assert_eq!(
            parsed(&["lock", "--force"])
                .expect_err("no flags")
                .exit_code(),
            2
        );
    }

    #[test]
    fn a_double_dash_ends_the_options_so_an_operand_may_begin_with_two_dashes() {
        assert_eq!(
            parsed(&["put", "--", "src", "--odd"]).expect("parses").1,
            Command::Put {
                source: "src".into(),
                path: "--odd".into(),
                secret: false
            }
        );
        assert_eq!(
            parsed(&["get", "--force", "--", "--x", "--y"])
                .expect("parses")
                .1,
            Command::Get {
                path: "--x".into(),
                out: "--y".into(),
                force: true
            }
        );
        // Without it the operand is an unknown option; a second `--` is an operand.
        assert!(parsed(&["put", "src", "--odd"]).is_err());
        assert_eq!(
            parsed(&["put", "--", "--", "b"]).expect("parses").1,
            Command::Put {
                source: "--".into(),
                path: "b".into(),
                secret: false
            }
        );
    }

    #[test]
    fn mistakes_are_usage_errors_with_exit_code_2() {
        for bad in [
            &["put", "a"][..],
            &["nope"],
            &["status", "--x"],
            &["--store"],
            &["get", "--secret", "a", "b"],
        ] {
            let error = parsed(bad).expect_err("refused");
            assert_eq!(error.exit_code(), 2, "{bad:?}");
        }
    }
}

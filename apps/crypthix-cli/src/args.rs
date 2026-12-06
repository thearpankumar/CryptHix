//! The command line.

use std::ffi::OsString;
use std::path::PathBuf;

use crypthix_api::request::Decision;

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
    /// The genome log: its whole chain is checked, and the newest entries are listed.
    Log {
        /// Print the result of the check only.
        verify: bool,
        /// List every entry, not the newest 20 (direct mode only).
        all: bool,
    },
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
    /// List the pending first-use prompts (A3).
    Prompts,
    /// Answer a pending prompt (A3); an `always` answer needs presence (A14).
    Approve {
        /// The prompt's ID, from `prompts`.
        id: u64,
        /// The answer.
        decision: Decision,
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Start an AI coding agent in a control group of its own, so that the daemon knows its
    /// process tree (U1, M-4). Runs here, never through the daemon.
    AgentRun {
        /// The agent's profile name.
        agent: String,
        /// Every word after the name, for the agent.
        args: Vec<OsString>,
    },
    /// The accesses of an agent, or with no name the agents that have any (U1).
    AgentFeed {
        /// The agent's profile name.
        agent: Option<String>,
    },
    /// Propose the `[[agent]]` tables in a file for the policy (U1); it asks for presence and
    /// the daemon checks the sender (A14, M-26).
    AgentAdd {
        /// The file that holds the tables.
        file: PathBuf,
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// List the standing approvals of the policy, or with a number take that one back (A5): a
    /// tightening, which needs no presence and which the daemon takes only from this command
    /// line on a terminal.
    Revoke {
        /// The approval's number, from the list; none lists them.
        rule: Option<u32>,
    },
    /// Say that the changes of an agent were reviewed, which clears the taint of its writes; it
    /// asks for presence (M-24).
    Review {
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Take the mount down.
    Unmount {
        /// The mount point.
        path: PathBuf,
    },
    /// Move secret files into the vault and remove them from the disk (direct mode only).
    SecretsImport {
        /// The folder the vault paths are taken below; none means the working directory.
        root: Option<PathBuf>,
        /// The files, as absolute paths.
        files: Vec<PathBuf>,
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
  log [--verify] [--all]             check the whole genome log (chain, signatures, root, device\n\
                                     state) and list the newest entries; --verify lists none\n\
  rotate                             rotate the epoch key (KEK, E7)\n\
  status                             vault, device state, hardening and secure memory\n\
  unlock                             give the daemon the passphrase (or --recovery text)\n\
  lock                               make the daemon drop the vault's keys\n\
  mount <dir>                        mount the vault at a directory of yours (daemon, root helper)\n\
  unmount <dir>                      take the mount down\n\
  prompts                            list what programs wait for your answer (daemon)\n\
  approve [--polkit] <id> once|always|deny  answer a prompt; always asks for presence: the\n\
                                     passphrase, or --polkit for the system's own check\n\
  agent run <agent> [args...]        start claude-code, cursor, codex or a profile of yours in a\n\
                                     control group the daemon recognises; every word after the\n\
                                     name goes to the agent\n\
  agent feed [<agent>]               what an agent tree asked for, or which agents have asked\n\
  agent add [--polkit] <file>        propose the [[agent]] tables in a file for your policy; shows\n\
                                     them, then asks for presence (passphrase or --polkit)\n\
  review [--polkit]                  say you reviewed what agents changed; secret reads there are\n\
                                     asked about until then (presence: passphrase or --polkit)\n\
  secrets import [--root=DIR] <file>...  move secret files into the vault, then overwrite and\n\
                                     remove them (this process only, never the daemon)\n\
\n\
When the daemon's socket (--socket, CRYPTHIX_SOCKET or /run/crypthix/api.sock) answers, every\n\
command but init and secrets import goes through it; --direct opens the vault in this process instead.\n\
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

/// `approve <id> once|always|deny`: the answer is a word, never a number, so a slip does not
/// turn into a different answer.
fn approve_command(id: &str, answer: &str, polkit: bool) -> Result<Command, CliError> {
    let id = id
        .parse::<u64>()
        .map_err(|_| usage("the prompt ID is a number: see `crypthix prompts`"))?;
    let decision =
        Decision::parse(answer).ok_or_else(|| usage("the answer is once, always or deny"))?;
    if polkit && decision != Decision::Always {
        return Err(usage(
            "--polkit is for an always answer: the others need no presence",
        ));
    }
    Ok(Command::Approve {
        id,
        decision,
        polkit,
    })
}

/// `agent run <agent> [args...]` and `agent feed [<agent>]`. A run passes every word after the
/// name to the agent as it is, flags and a lone `--` included.
fn agent_command(rest: &[String]) -> Result<Command, CliError> {
    match rest {
        [run, agent, args @ ..] if run == "run" => Ok(Command::AgentRun {
            agent: agent.clone(),
            args: args.iter().map(OsString::from).collect(),
        }),
        [add, file] if add == "add" && !file.starts_with("--") => Ok(Command::AgentAdd {
            file: PathBuf::from(file),
            polkit: false,
        }),
        [add, flag, file] if add == "add" && flag == "--polkit" && !file.starts_with("--") => {
            Ok(Command::AgentAdd {
                file: PathBuf::from(file),
                polkit: true,
            })
        }
        [feed] if feed == "feed" => Ok(Command::AgentFeed { agent: None }),
        [feed, agent] if feed == "feed" && !agent.starts_with('-') => Ok(Command::AgentFeed {
            agent: Some(agent.clone()),
        }),
        _ => Err(usage(
            "agent takes run <agent> [args...], feed [<agent>] or add [--polkit] <file>",
        )),
    }
}

/// `revoke` lists the standing approvals; `revoke <number>` takes one back.
fn revoke_command(rest: &[&String]) -> Result<Command, CliError> {
    let rule = rest
        .first()
        .map(|number| {
            number
                .parse::<u32>()
                .map_err(|_| usage("the approval is a number: see `crypthix revoke`"))
        })
        .transpose()?;
    Ok(Command::Revoke { rule })
}

const fn review_command(polkit: bool) -> Command {
    Command::Review { polkit }
}

fn mount_command(which: &str, dir: &str) -> Result<Command, CliError> {
    let path = mount_point(dir)?;
    Ok(if which == "mount" {
        Command::Mount { path }
    } else {
        Command::Unmount { path }
    })
}

/// Refuses a flag the command does not take; returns the folder of `secrets --root=`.
fn check_flags<'a>(command: &str, flags: &[&'a String]) -> Result<Option<&'a str>, CliError> {
    let mut root = None;
    for flag in flags {
        if command == "secrets"
            && let Some(dir) = flag.strip_prefix("--root=")
        {
            root = Some(dir);
            continue;
        }
        if !known_flags(command).contains(&flag.as_str()) {
            return Err(usage(&format!("unknown option {flag} for {command}")));
        }
    }
    Ok(root)
}

fn import_command(root: Option<&str>, files: &[&String]) -> Result<Command, CliError> {
    let absolute = |text: &str| {
        std::path::absolute(text)
            .map_err(|e| usage(&format!("a path cannot be made absolute: {e}")))
    };
    Ok(Command::SecretsImport {
        root: root.map(absolute).transpose()?,
        files: files
            .iter()
            .map(|f| absolute(f))
            .collect::<Result<_, _>>()?,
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
    if command == "agent" {
        let rest: Vec<String> = iter.cloned().collect();
        return Ok((global, agent_command(&rest)?));
    }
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
    let root = check_flags(&command, &flags)?;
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
        ("log", []) => Command::Log {
            verify: has("--verify"),
            all: has("--all"),
        },
        ("rotate", []) => Command::Rotate {
            root: has("--root"),
        },
        ("status", []) => Command::Status,
        ("unlock", []) => Command::Unlock,
        ("prompts", []) => Command::Prompts,
        ("approve", [id, answer]) => approve_command(id, answer, has("--polkit"))?,
        ("review", []) => review_command(has("--polkit")),
        ("revoke", [] | [_]) => revoke_command(positional.as_slice())?,
        ("lock", []) => Command::Lock,
        (which @ ("mount" | "unmount"), [dir]) => mount_command(which, dir)?,
        ("secrets", [sub, files @ ..]) if sub.as_str() == "import" && !files.is_empty() => {
            import_command(root, files)?
        }
        (name, _) if COMMANDS.contains(&name) => {
            return Err(usage(&format!("wrong arguments for {name}")));
        }
        (other, _) => return Err(usage(&format!("unknown command {other}"))),
    };
    Ok((global, command))
}

/// The commands this parser knows, to tell a command with wrong arguments from an unknown one.
const COMMANDS: [&str; 16] = [
    "init", "put", "get", "verify", "log", "rotate", "status", "unlock", "lock", "mount",
    "unmount", "secrets", "prompts", "approve", "review", "revoke",
];

/// The options a command takes.
fn known_flags(command: &str) -> &'static [&'static str] {
    match command {
        "init" => &["--generate-passphrase"],
        "put" => &["--secret"],
        "get" => &["--force"],
        "rotate" => &["--root"],
        "log" => &["--verify", "--all"],
        "approve" | "review" => &["--polkit"],
        _ => &[],
    }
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
    fn the_agent_commands_parse_and_a_run_passes_every_word_after_the_name_on_untouched() {
        assert_eq!(
            parsed(&["agent", "run", "claude-code", "--resume", "-p", "--", "x"])
                .expect("p")
                .1,
            Command::AgentRun {
                agent: "claude-code".to_owned(),
                args: ["--resume", "-p", "--", "x"].map(OsString::from).to_vec(),
            }
        );
        assert_eq!(
            parsed(&["agent", "run", "codex"]).expect("p").1,
            Command::AgentRun {
                agent: "codex".to_owned(),
                args: Vec::new()
            }
        );
        assert_eq!(
            parsed(&["agent", "feed"]).expect("p").1,
            Command::AgentFeed { agent: None }
        );
        assert_eq!(
            parsed(&["agent", "feed", "codex"]).expect("p").1,
            Command::AgentFeed {
                agent: Some("codex".to_owned())
            }
        );
        assert_eq!(
            parsed(&["review"]).expect("p").1,
            Command::Review { polkit: false }
        );
        assert_eq!(
            parsed(&["review", "--polkit"]).expect("p").1,
            Command::Review { polkit: true }
        );
        for bad in [
            &["agent"][..],
            &["agent", "run"],
            &["agent", "walk", "x"],
            &["agent", "feed", "a", "b"],
            &["agent", "feed", "--polkit"],
            &["review", "now"],
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn agent_add_takes_one_file_and_an_optional_polkit_flag() {
        assert_eq!(
            parsed(&["agent", "add", "p.toml"]).expect("p").1,
            Command::AgentAdd {
                file: PathBuf::from("p.toml"),
                polkit: false
            }
        );
        assert_eq!(
            parsed(&["agent", "add", "--polkit", "/a b/p.toml"])
                .expect("p")
                .1,
            Command::AgentAdd {
                file: PathBuf::from("/a b/p.toml"),
                polkit: true
            }
        );
        for bad in [
            &["agent", "add"][..],
            &["agent", "add", "a", "b"],
            &["agent", "add", "--polkit"],
            &["agent", "add", "--other", "a"],
            &["agent", "add", "--polkit", "--polkit", "a"],
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn prompts_and_approve_parse_and_a_slip_is_refused() {
        assert_eq!(parsed(&["prompts"]).expect("p").1, Command::Prompts);
        assert_eq!(
            parsed(&["approve", "7", "once"]).expect("p").1,
            Command::Approve {
                id: 7,
                decision: Decision::Once,
                polkit: false
            }
        );
        assert_eq!(
            parsed(&["approve", "--polkit", "7", "always"])
                .expect("p")
                .1,
            Command::Approve {
                id: 7,
                decision: Decision::Always,
                polkit: true
            }
        );
        for bad in [
            &["approve", "7"][..],
            &["approve", "x", "once"],
            &["approve", "7", "yes"],
            &["approve", "7", "1"],
            &["approve", "--polkit", "7", "once"],
            &["approve", "--force", "7", "once"],
            &["prompts", "7"],
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn revoke_lists_or_takes_a_number_and_nothing_else() {
        assert_eq!(
            parsed(&["revoke"]).expect("p").1,
            Command::Revoke { rule: None }
        );
        assert_eq!(
            parsed(&["revoke", "4"]).expect("p").1,
            Command::Revoke { rule: Some(4) }
        );
        assert_eq!(
            parsed(&["revoke", "4294967295"]).expect("p").1,
            Command::Revoke {
                rule: Some(u32::MAX)
            }
        );
        for bad in [
            &["revoke", "4294967296"][..],
            &["revoke", "-1"],
            &["revoke", "x"],
            &["revoke", "1", "2"],
            &["revoke", "--polkit", "1"],
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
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
    fn the_log_command_takes_its_two_flags_and_no_operand() {
        assert_eq!(
            parsed(&["log"]).expect("p").1,
            Command::Log {
                verify: false,
                all: false
            }
        );
        assert_eq!(
            parsed(&["log", "--verify"]).expect("p").1,
            Command::Log {
                verify: true,
                all: false
            }
        );
        assert_eq!(
            parsed(&["log", "--all", "--verify"]).expect("p").1,
            Command::Log {
                verify: true,
                all: true
            }
        );
        for bad in [&["log", "x"][..], &["log", "--force"]] {
            assert_eq!(parsed(bad).expect_err("refused").exit_code(), 2, "{bad:?}");
        }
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

    #[test]
    fn secrets_import_takes_files_and_a_root() {
        let (_, c) =
            parsed(&["secrets", "import", "--root=/h", "/h/.env", "/h/k.pem"]).expect("parses");
        assert_eq!(
            c,
            Command::SecretsImport {
                root: Some(PathBuf::from("/h")),
                files: vec![PathBuf::from("/h/.env"), PathBuf::from("/h/k.pem")],
            }
        );
        for bad in [
            &["secrets"][..],
            &["secrets", "import"],
            &["secrets", "export", "a"],
            &["secrets", "import", "--force", "a"],
            &["import", "--root=/h", "a"],
        ] {
            assert_eq!(parsed(bad).expect_err("usage").exit_code(), 2, "{bad:?}");
        }
    }
}

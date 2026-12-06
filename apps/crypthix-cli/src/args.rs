//! The command line.

use std::ffi::OsString;
use std::path::PathBuf;

use crypthix_api::request::{Decision, RollbackMode, RollbackScope};
use crypthix_vault::snapshot::At;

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
    /// What the guard counts: the canaries watched, the alerts raised and held back, and the
    /// programs scored (A6). With `canaries` only the count of canaries is shown, never a path.
    Guard {
        /// Show the number of canaries only.
        canaries: bool,
    },
    /// Show the learning state of the guard: when it began, whether it runs and when it ends
    /// (A16, W7).
    GuardLearning,
    /// Propose an exception for the program with this hash: its behaviour signals weigh less,
    /// a canary touch is never excused. It asks for presence (A16, M-30).
    GuardExcept {
        /// The hash of the program's executable, 64 hex digits, as `crypthix log` shows it, or
        /// the path of the executable, which is hashed the way the daemon hashes a program.
        program: [u8; 32],
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Lift a freeze of the response playbook, of one tree (its hash, as `guard status` shows it)
    /// or of the vault: a protected action that asks for presence (A8, W29).
    GuardUnfreeze {
        /// The tree's hash, or none for the vault.
        scope: Option<[u8; 32]>,
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Propose a new `guard.toml` for the response playbook: shows it, then asks for presence
    /// (A8).
    GuardConfig {
        /// The file with the settings.
        file: PathBuf,
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// What the TPM slot of the vault is: whether the daemon has a TPM, the slot, its PCRs, its PIN
    /// and the boot states it is signed for (O3).
    TpmStatus,
    /// Put the key of the vault in the TPM, sealed to this boot's state; asks for the recovery
    /// text typed from the printed sheet, and for presence (O3, M-16).
    TpmEnrol {
        /// The PCRs to seal to; none means the default (4 and 7).
        pcrs: Vec<u8>,
        /// Ask for a PIN, which the TPM counts wrong tries of.
        pin: bool,
        /// Agree, without a prompt, that the TPM alone opens the vault when there is no PIN.
        single_factor: bool,
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Take the TPM slot away; asks for presence. The passphrase and the recovery text stay.
    TpmRemove {
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Sign the boot states a change of boot will give, while the slot still opens (O3).
    TpmReseal {
        /// Each next state: the values of the slot's PCRs.
        states: Vec<Vec<[u8; 32]>>,
        /// The slot has a PIN, asked for here.
        pin: bool,
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// The destinations that get the alerts about this vault: each one's ID, format and host (M4).
    NotifyList,
    /// Add a destination: a format and an `https` URL, or `-` to read the URL from standard
    /// input so a secret URL is in no command line; asks for presence (M-163).
    NotifyAdd {
        /// `generic`, `slack` or `siem`.
        format: String,
        /// The URL, or none when it is read from standard input.
        url: Option<String>,
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Take a destination away, which would silence it; asks for presence.
    NotifyRemove {
        /// The ID `notify list` shows.
        id: [u8; 16],
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Show a destination's signing key, the one a receiver checks the signature of a notice
    /// with (K-1); asks for presence, and the request is logged without the key.
    NotifyKey {
        /// The ID `notify list` shows.
        id: [u8; 16],
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Send one signed test notice, to a destination or to all of them; asks for no presence.
    NotifyTest {
        /// The ID, or none for all.
        id: Option<[u8; 16]>,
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
    /// The vault's snapshots (E11).
    SnapshotList,
    /// Take a snapshot of the vault's current root (E11).
    SnapshotCreate,
    /// Ask for the deletion of a snapshot: protected, logged, delayed (E17).
    SnapshotDelete {
        /// The snapshot.
        seq: u64,
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Ask for the removal of a pin: protected, logged, delayed (E17).
    SnapshotUnpin {
        /// The snapshot.
        seq: u64,
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Change the retention windows: one that keeps less is protected and delayed (E17).
    RetentionSet {
        /// The hours of the hourly bucket.
        hourly: u64,
        /// The days of the daily bucket.
        daily: u64,
        /// The weeks of the weekly bucket.
        weekly: u64,
        /// Show presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// The pending changes and the retention in force (E17).
    SnapshotPending,
    /// Cancel a pending change at once (E17).
    SnapshotCancel {
        /// The number from `snapshot pending`.
        id: u64,
    },
    /// Put a file or folder, or the whole vault, back as a snapshot had it, in a new commit.
    Restore {
        /// The file or folder; none means the whole vault (`--all`).
        path: Option<String>,
        /// The snapshot, by number or by time.
        at: At,
    },
    /// Roll the vault back after an attack (U3): put back what a program changed since the last
    /// clean snapshot, keep what others changed and say what both changed (daemon only: the
    /// ledger of who changed what is the guard's).
    Rollback {
        /// The program (hash or path of its executable) or agent tree (hash); none means the
        /// newest anomaly of the log.
        program: Option<[u8; 32]>,
        /// Only the offender's files, or every file that differs from the clean snapshot.
        scope: RollbackScope,
        /// Only list what would change (no presence), or roll back with presence from the
        /// passphrase or polkit.
        mode: RollbackMode,
    },
    /// The incident workflow (A15, daemon only): the list and the view read the signed log; the
    /// rollback and the unfreeze are the commands that exist, run for the program the incident
    /// names, and the rotation and the revocation are requests of their own with presence.
    Incident(IncidentCommand),
    /// Move secret files into the vault and remove them from the disk (direct mode only).
    SecretsImport {
        /// The folder the vault paths are taken below; none means the working directory.
        root: Option<PathBuf>,
        /// The files, as absolute paths.
        files: Vec<PathBuf>,
    },
    /// Look for the places copies of protected files can reach outside the vault, and say how to
    /// close each (A9, M-27). Runs here and reads the machine; it never goes through the daemon
    /// and opens no protected path.
    DoctorLeaks,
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
  snapshot list                      the vault's snapshots, each record verified\n\
  snapshot create                    take a snapshot of the vault as it is now\n\
  snapshot delete [--polkit] <id>    ask to delete a snapshot: needs presence, is logged and waits\n\
                                     7 days (the daemon counts them); `snapshot cancel` stops it\n\
  snapshot unpin [--polkit] <id>     ask to remove a pin, the same way\n\
  snapshot pending                   the changes that wait, and the retention in force\n\
  snapshot cancel <pending-id>       stop a waiting change at once (no presence; logged)\n\
  retention set --hourly=H --daily=D --weekly=W [--polkit]\n\
                                     keep more: at once; keep less: presence and the 7-day wait\n\
  restore --at <when> <vault-path>   put a file or folder back as a snapshot had it (a new commit);\n\
                                     <when> is a snapshot number, @<unix seconds>, YYYY-MM-DD or\n\
                                     YYYY-MM-DDTHH:MM:SSZ (UTC: the newest snapshot at or before)\n\
  restore --all --at <when>          the whole vault; the current tree is kept as a pinned snapshot\n\
                                     first (this process only, never the daemon)\n\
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
  doctor leaks                       where copies of protected files can reach the disk outside the\n\
                                     vault (swap, editor and agent folders, caches, /tmp), each with\n\
                                     a fix; reads this machine only, never the daemon or the vault\n\
  review [--polkit]                  say you reviewed what agents changed; secret reads there are\n\
                                     asked about until then (presence: passphrase or --polkit)\n\
  guard learning                     the guard's learning mode: alert-only for 7 days from the first\n\
                                     unlock, never allowing or changing anything (daemon)\n\
  guard status                       the guard's counts and what the playbook holds: each scope
                                     (vault or tree hash), its level and the seconds left
  guard unfreeze [--polkit] vault|<tree hash>  lift a freeze; asks for presence (passphrase or --polkit)
  guard config [--polkit] <file>     propose a guard.toml (the playbook's levels and budgets); shows
                                     it, then asks for presence; used only once the log names it
  tpm status                         whether the daemon has a TPM and what the slot holds (daemon)\n\
  tpm enrol [--pin] [--single-factor] [--polkit] [<pcrs>]  seal the vault's key to this boot's state\n\
                                     (PCRs as 4,7); asks for the recovery text typed from the printed\n\
                                     sheet, then presence; with no PIN the TPM alone opens the vault and\n\
                                     you must agree to that (--single-factor, or a prompt)\n\
  tpm remove [--polkit]              take the TPM slot away; the passphrase and the recovery text stay\n\
  tpm reseal [--pin] [--polkit] <state>...  sign the boot states a boot change will give, while the\n\
                                     slot still opens; a state is the PCR values in hex divided by commas\n\
  notify list                        where the alerts about this vault go: the ID, the format and the host\n\
                                     of each destination, never the rest of the URL (daemon)\n\
  notify add [--polkit] generic|slack|siem <https-url>|-  send alerts to a webhook, a chat's incoming\n\
                                     webhook or a SIEM's HTTPS collector (JSON); `-` reads the URL from\n\
                                     standard input, so a secret URL stays out of the command line; asks\n\
                                     for presence (passphrase or --polkit); email goes through a relay\n\
  notify remove [--polkit] <id>      stop sending to a destination; asks for presence\n\
  notify key [--polkit] <id>         show the destination's signing key (64 hex digits) again, for the\n\
                                     receiver that checks the signature; asks for presence, is logged\n\
  notify test [<id>]                 send one signed test notice, to one destination or to all (daemon)\n\
  rollback [--dry-run] [--whole] [--polkit] [<hash|path>]  after an attack: put back what that program (or\n\
                                     agent tree; the newest anomaly of the log if none is named) changed since\n\
                                     the last clean snapshot, keep what others changed, say what both changed;\n\
                                     --whole also puts back files nobody is known to have changed (the tree it\n\
                                     replaces is kept as a pinned snapshot); --dry-run lists and changes nothing;\n\
                                     asks for presence (passphrase or --polkit) (daemon)\n\
  incident list                      the incidents of the log, open and recently closed (daemon)\n\
  incident show <n>                  one incident: its timeline by entry number, the programs of its\n\
                                     tree by hash and the actions the log shows (daemon)\n\
  incident close [--polkit] <n>      write the incident's report to the log; asks for presence (daemon)\n\
  incident rollback <n>              roll back for the program the incident names, as `rollback` does (daemon)\n\
  incident rotate|revoke [--polkit] <n>  rotate the key, or take back the approvals of the program the\n\
                                     incident names, with presence (passphrase or --polkit) (daemon)\n\
  incident unfreeze [--polkit] [--whole-vault] <n>  lift the freeze of the program the incident names, or of\n\
                                     the whole vault when the playbook froze that (daemon)\n\
  guard except [--polkit] <hash|path>  propose an exception for a program, by the hash of its\n\
                                     executable or the path of it: its behaviour signals weigh less, a canary touch\n\
                                     is never excused; asks for presence (passphrase or --polkit)\n\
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

/// `doctor leaks`.
fn doctor_command(rest: &[String]) -> Result<Command, CliError> {
    match rest {
        [leaks] if leaks == "leaks" => Ok(Command::DoctorLeaks),
        _ => Err(usage("doctor takes leaks")),
    }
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

/// A number of at least 1 that fits the API.
fn counted(text: &str, what: &str) -> Result<u64, CliError> {
    text.parse::<u64>()
        .ok()
        .filter(|n| *n >= 1 && i64::try_from(*n).is_ok())
        .ok_or_else(|| usage(&format!("{what} is a number of 1 or more")))
}

/// `retention set --hourly=H --daily=D --weekly=W`: all three are given, so that a window left
/// out is never taken as zero (removing a bucket is a shortening).
fn retention_command(flags: &[&String]) -> Result<Command, CliError> {
    let value = |name: &str| -> Result<u64, CliError> {
        let prefix = format!("--{name}=");
        let mut found = flags.iter().filter_map(|f| f.strip_prefix(prefix.as_str()));
        let text = found.next().ok_or_else(|| {
            usage(&format!(
                "retention set needs --{name}=<number>, 0 for none"
            ))
        })?;
        if found.next().is_some() {
            return Err(usage(&format!("--{name} is given once")));
        }
        text.parse::<u64>()
            .ok()
            .filter(|n| i64::try_from(*n).is_ok())
            .ok_or_else(|| usage(&format!("--{name} is a number")))
    };
    let (hourly, daily, weekly) = (value("hourly")?, value("daily")?, value("weekly")?);
    if hourly == 0 && daily == 0 && weekly == 0 {
        return Err(usage("retention must keep something: a window above 0"));
    }
    Ok(Command::RetentionSet {
        hourly,
        daily,
        weekly,
        polkit: flags.iter().any(|f| f.as_str() == "--polkit"),
    })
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
        if command == "retention"
            && ["--hourly=", "--daily=", "--weekly="]
                .iter()
                .any(|prefix| flag.starts_with(prefix))
        {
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

/// The snapshot `--at` names: a number is a snapshot's, `@<unix seconds>`, `YYYY-MM-DD` and
/// `YYYY-MM-DDTHH:MM:SSZ` (UTC) are a time.
fn parse_at(text: &str) -> Result<At, CliError> {
    let bad = || {
        usage(
            "--at is a snapshot number, @<unix seconds>, YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (UTC)",
        )
    };
    let digits = |t: &str| t.len() <= 20 && !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if digits(text) {
        return match text.parse::<u64>() {
            Ok(n) if n >= 1 => Ok(At::Seq(n)),
            _ => Err(bad()),
        };
    }
    if let Some(seconds) = text.strip_prefix('@') {
        return seconds
            .parse::<u64>()
            .ok()
            .filter(|_| digits(seconds))
            .map(At::Time)
            .ok_or_else(bad);
    }
    civil_time(text).map(At::Time).ok_or_else(bad)
}

/// Unix seconds of `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ`, in UTC; none for any other text, a
/// date that does not exist, or one before 1970.
fn civil_time(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let number = |from: usize, to: usize| -> Option<i64> {
        let part = bytes.get(from..to)?;
        if !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(part).ok()?.parse::<i64>().ok()
    };
    let (date_only, long) = (bytes.len() == 10, bytes.len() == 20);
    if !(date_only || long) || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = if long {
        if bytes[10] != b'T' || bytes[13] != b':' || bytes[16] != b':' || bytes[19] != b'Z' {
            return None;
        }
        (number(11, 13)?, number(14, 16)?, number(17, 19)?)
    } else {
        (0, 0, 0)
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let longest = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=longest).contains(&day) || hour > 23 || minute > 59 || second > 59 || year < 1970 {
        return None;
    }
    // Days since 1970-01-01 (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hour * 3600 + minute * 60 + second).ok()
}

/// `restore <path> --at X` or `restore --all --at X`.
fn restore_command(
    positional: &[&String],
    all: bool,
    at: Option<&str>,
) -> Result<Command, CliError> {
    let at = parse_at(at.ok_or_else(|| usage("restore needs --at <snapshot number or time>"))?)?;
    match (positional, all) {
        ([path], false) => Ok(Command::Restore {
            path: Some((*path).clone()),
            at,
        }),
        ([], true) => Ok(Command::Restore { path: None, at }),
        _ => Err(usage(
            "restore takes one path, or --all for the whole vault, and never both",
        )),
    }
}

/// `rollback [--whole] [--dry-run] [--polkit] [<hash|path>]`.
fn rollback_command(
    positional: &[&String],
    has: &dyn Fn(&str) -> bool,
) -> Result<Command, CliError> {
    let mode = match (has("--dry-run"), has("--polkit")) {
        (false, false) => RollbackMode::Passphrase,
        (false, true) => RollbackMode::Polkit,
        (true, false) => RollbackMode::DryRun,
        (true, true) => {
            return Err(usage(
                "a dry run asks for no presence: leave out --polkit, or leave out --dry-run",
            ));
        }
    };
    Ok(Command::Rollback {
        program: positional.first().map(|p| program_hash(p)).transpose()?,
        scope: if has("--whole") {
            RollbackScope::Vault
        } else {
            RollbackScope::Affected
        },
        mode,
    })
}

/// What `incident` does (A15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentCommand {
    /// The incidents of the log, open and recently closed.
    List,
    /// One incident: its timeline, process tree and the actions the log shows.
    Show {
        /// The incident's number.
        id: u64,
    },
    /// Close the incident with presence and write its report to the log.
    Close {
        /// The incident's number.
        id: u64,
        /// Presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Roll back for the program the incident names (U3), as `rollback` does.
    Rollback {
        /// The incident's number.
        id: u64,
        /// Only the offender's files, or every file that differs.
        scope: RollbackScope,
        /// A dry run, or the real one and how presence is shown.
        mode: RollbackMode,
    },
    /// Rotate the vault key as a response to the incident, with presence; the log names it as
    /// the incident's own.
    Rotate {
        /// The incident's number.
        id: u64,
        /// Presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Take back the standing approvals of the program the incident names, with presence.
    Revoke {
        /// The incident's number.
        id: u64,
        /// Presence through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Lift the freeze of the program the incident names, as `guard unfreeze` does, or of the
    /// whole vault with `--whole-vault` when the playbook froze that.
    Unfreeze {
        /// The incident's number.
        id: u64,
        /// Presence through polkit instead of the passphrase.
        polkit: bool,
        /// The freeze of the whole vault, not of the program's tree.
        vault: bool,
    },
}

/// A destination's ID as `notify list` shows it: 32 lower-case hex digits.
fn notify_id(text: &str) -> Result<[u8; 16], CliError> {
    crypthix_api::request::id16_from_hex(text).ok_or_else(|| {
        usage("a destination's ID is 32 lower-case hex digits, as `notify list` shows")
    })
}

/// `incident list | show <n> | close <n> | rollback <n> | rotate <n> | revoke <n> | unfreeze <n>`,
/// each with the options of the command it stands for.
fn incident_command(positional: &[&String], flags: &[&String]) -> Result<Command, CliError> {
    let has = |name: &str| flags.iter().any(|f| f.as_str() == name);
    let only = |allowed: &[&str]| {
        flags
            .iter()
            .find(|f| !allowed.contains(&f.as_str()))
            .map_or(Ok(()), |f| {
                Err(usage(&format!(
                    "{f} is not an option of this incident command"
                )))
            })
    };
    let number = |text: &String| counted(text, "the incident");
    let sub = match positional {
        [sub] if sub.as_str() == "list" => {
            only(&[])?;
            IncidentCommand::List
        }
        [sub, id] => {
            let id = number(id)?;
            match sub.as_str() {
                "show" => {
                    only(&[])?;
                    IncidentCommand::Show { id }
                }
                "unfreeze" => {
                    only(&["--polkit", "--whole-vault"])?;
                    IncidentCommand::Unfreeze {
                        id,
                        polkit: has("--polkit"),
                        vault: has("--whole-vault"),
                    }
                }
                "close" | "rotate" | "revoke" => {
                    only(&["--polkit"])?;
                    let polkit = has("--polkit");
                    match sub.as_str() {
                        "close" => IncidentCommand::Close { id, polkit },
                        "rotate" => IncidentCommand::Rotate { id, polkit },
                        _ => IncidentCommand::Revoke { id, polkit },
                    }
                }
                "rollback" => {
                    only(&["--whole", "--dry-run", "--polkit"])?;
                    let Command::Rollback { scope, mode, .. } = rollback_command(&[], &has)? else {
                        return Err(usage("wrong arguments for incident"));
                    };
                    IncidentCommand::Rollback { id, scope, mode }
                }
                _ => return Err(usage("unknown incident command: see `crypthix --help`")),
            }
        }
        _ => return Err(usage("wrong arguments for incident")),
    };
    Ok(Command::Incident(sub))
}

/// The program an exception names: 64 hex digits, or a path (it has a `/`) to the executable,
/// hashed as the daemon hashes a program, so what the user points at is what the guard scores.
fn program_hash(text: &str) -> Result<[u8; 32], CliError> {
    if let Some(hash) = crypthix_api::request::hash_from_hex(text) {
        return Ok(hash);
    }
    if !text.contains('/') {
        return Err(usage(
            "the program is its hash (64 hex digits) or the path of its executable",
        ));
    }
    let file = std::fs::File::open(text)
        .map_err(|error| usage(&format!("the program cannot be read: {error}")))?;
    let hash = crypthix_policy::identity::hash_executable(file).map_err(|_| {
        usage("the program cannot be hashed: it changed while it was read or is too big")
    })?;
    Ok(*hash.as_bytes())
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
#[expect(clippy::too_many_lines, reason = "a flat dispatch over every command")]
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
    if command == "doctor" {
        let rest: Vec<String> = iter.cloned().collect();
        return Ok((global, doctor_command(&rest)?));
    }
    if command == "agent" {
        let rest: Vec<String> = iter.cloned().collect();
        return Ok((global, agent_command(&rest)?));
    }
    let (flags, positional, at) = split_args(&command, iter)?;
    let has = |name: &str| flags.iter().any(|f| f.as_str() == name);
    let root = check_flags(&command, &flags)?;
    if command == "restore" {
        return Ok((global, restore_command(&positional, has("--all"), at)?));
    }
    if command == "snapshot"
        && has("--polkit")
        && !positional
            .first()
            .is_some_and(|sub| matches!(sub.as_str(), "delete" | "unpin"))
    {
        return Err(usage("--polkit is for snapshot delete and snapshot unpin"));
    }
    if command == "incident" {
        return Ok((global, incident_command(&positional, &flags)?));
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
        ("rollback", [] | [_]) => rollback_command(&positional, &has)?,
        ("lock", []) => Command::Lock,
        ("snapshot", [sub]) if sub.as_str() == "list" => Command::SnapshotList,
        ("snapshot", [sub]) if sub.as_str() == "create" => Command::SnapshotCreate,
        ("snapshot", [sub]) if sub.as_str() == "pending" => Command::SnapshotPending,
        ("snapshot", [sub, id]) if sub.as_str() == "cancel" => Command::SnapshotCancel {
            id: counted(id, "the pending change number")?,
        },
        ("snapshot", [sub, id]) if matches!(sub.as_str(), "delete" | "unpin") => {
            let seq = counted(id, "the snapshot number")?;
            let polkit = has("--polkit");
            if sub.as_str() == "delete" {
                Command::SnapshotDelete { seq, polkit }
            } else {
                Command::SnapshotUnpin { seq, polkit }
            }
        }
        ("guard", [sub]) if matches!(sub.as_str(), "status" | "canaries") && !has("--polkit") => {
            Command::Guard {
                canaries: sub.as_str() == "canaries",
            }
        }
        ("guard", [sub]) if sub.as_str() == "learning" && !has("--polkit") => {
            Command::GuardLearning
        }
        ("guard", [sub, hash]) if sub.as_str() == "except" => Command::GuardExcept {
            program: program_hash(hash)?,
            polkit: has("--polkit"),
        },
        ("guard", [sub, scope]) if sub.as_str() == "unfreeze" => Command::GuardUnfreeze {
            scope: crypthix_api::request::scope_from_text(scope)
                .ok_or_else(|| usage("name the scope: vault, or the 64 hex digits of a tree"))?,
            polkit: has("--polkit"),
        },
        ("guard", [sub, file]) if sub.as_str() == "config" => Command::GuardConfig {
            file: PathBuf::from(file.as_str()),
            polkit: has("--polkit"),
        },
        ("tpm", [sub])
            if sub.as_str() == "status"
                && !has("--polkit")
                && !has("--pin")
                && !has("--single-factor") =>
        {
            Command::TpmStatus
        }
        ("tpm", [sub]) if sub.as_str() == "remove" && !has("--pin") && !has("--single-factor") => {
            Command::TpmRemove {
                polkit: has("--polkit"),
            }
        }
        ("tpm", [sub, rest @ ..]) if sub.as_str() == "enrol" && rest.len() <= 1 => {
            Command::TpmEnrol {
                pcrs: match rest {
                    [text] => crypthix_api::request::pcrs_from_text(text)
                        .ok_or_else(|| usage("the PCRs are numbers 0 to 23 divided by commas"))?,
                    _ => Vec::new(),
                },
                pin: has("--pin"),
                single_factor: has("--single-factor"),
                polkit: has("--polkit"),
            }
        }
        ("tpm", [sub, states @ ..])
            if sub.as_str() == "reseal" && !states.is_empty() && !has("--single-factor") =>
        {
            let joined: Vec<&str> = states.iter().map(|s| s.as_str()).collect();
            Command::TpmReseal {
                states: crypthix_api::request::states_from_text(&joined.join(";")).ok_or_else(
                    || usage("a state is the 64 hex digits of each PCR value, divided by commas"),
                )?,
                pin: has("--pin"),
                polkit: has("--polkit"),
            }
        }
        ("notify", [sub]) if sub.as_str() == "list" && !has("--polkit") => Command::NotifyList,
        ("notify", [sub, format, url]) if sub.as_str() == "add" => Command::NotifyAdd {
            format: (*format).clone(),
            url: (url.as_str() != "-").then(|| (*url).clone()),
            polkit: has("--polkit"),
        },
        ("notify", [sub, id]) if sub.as_str() == "remove" => Command::NotifyRemove {
            id: notify_id(id)?,
            polkit: has("--polkit"),
        },
        ("notify", [sub, id]) if sub.as_str() == "key" => Command::NotifyKey {
            id: notify_id(id)?,
            polkit: has("--polkit"),
        },
        ("notify", [sub]) if sub.as_str() == "test" && !has("--polkit") => {
            Command::NotifyTest { id: None }
        }
        ("notify", [sub, id]) if sub.as_str() == "test" && !has("--polkit") => {
            Command::NotifyTest {
                id: Some(notify_id(id)?),
            }
        }
        ("retention", [sub]) if sub.as_str() == "set" => retention_command(&flags)?,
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
const COMMANDS: [&str; 23] = [
    "doctor",
    "init",
    "put",
    "get",
    "verify",
    "log",
    "rotate",
    "status",
    "unlock",
    "lock",
    "mount",
    "unmount",
    "secrets",
    "prompts",
    "approve",
    "review",
    "revoke",
    "guard",
    "snapshot",
    "retention",
    "incident",
    "tpm",
    "notify",
];

/// What follows the command: options, positional words and the value of `--at`.
type Split<'a> = (Vec<&'a String>, Vec<&'a String>, Option<&'a str>);

/// The words after the command: its options, its positional words and `--at`'s value.
fn split_args<'a>(
    command: &str,
    mut iter: impl Iterator<Item = &'a String>,
) -> Result<Split<'a>, CliError> {
    let (mut flags, mut positional): (Vec<&String>, Vec<&String>) = (Vec::new(), Vec::new());
    let (mut options_ended, mut at) = (false, None::<&str>);
    while let Some(arg) = iter.next() {
        if !options_ended && arg == "--" {
            options_ended = true;
        } else if !options_ended
            && command == "restore"
            && (arg == "--at" || arg.starts_with("--at="))
        {
            let value = match arg.strip_prefix("--at=") {
                Some(value) => value,
                None => iter.next().ok_or_else(|| usage("--at needs a value"))?,
            };
            if at.replace(value).is_some() {
                return Err(usage("--at is given once"));
            }
        } else if !options_ended && arg.starts_with("--") {
            flags.push(arg);
        } else {
            positional.push(arg);
        }
    }
    Ok((flags, positional, at))
}

/// The options a command takes.
fn known_flags(command: &str) -> &'static [&'static str] {
    match command {
        "init" => &["--generate-passphrase"],
        "put" => &["--secret"],
        "get" => &["--force"],
        "rotate" => &["--root"],
        "log" => &["--verify", "--all"],
        "approve" | "review" | "retention" | "snapshot" | "guard" | "notify" => &["--polkit"],
        "tpm" => &["--polkit", "--pin", "--single-factor"],
        "restore" => &["--all"],
        "rollback" | "incident" => &["--whole", "--dry-run", "--polkit", "--whole-vault"],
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
    fn doctor_leaks_parses_and_nothing_else_does() {
        assert_eq!(
            parsed(&["doctor", "leaks"]).expect("p").1,
            Command::DoctorLeaks
        );
        for bad in [
            &["doctor"][..],
            &["doctor", "swap"],
            &["doctor", "leaks", "x"],
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
        assert!(USAGE.contains("doctor leaks"));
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
    fn the_tpm_commands_take_their_options_pcrs_and_states_and_nothing_else() {
        let state = "ab".repeat(32);
        let pair = format!("{state},{state}");
        let command = |list: &[&str]| parsed(list).map(|(_, c)| c);
        assert_eq!(command(&["tpm", "status"]).expect("p"), Command::TpmStatus);
        assert_eq!(
            command(&["tpm", "remove", "--polkit"]).expect("p"),
            Command::TpmRemove { polkit: true }
        );
        assert_eq!(
            command(&["tpm", "enrol"]).expect("p"),
            Command::TpmEnrol {
                pcrs: Vec::new(),
                pin: false,
                single_factor: false,
                polkit: false
            }
        );
        assert_eq!(
            command(&["tpm", "enrol", "--pin", "--single-factor", "4,7"]).expect("p"),
            Command::TpmEnrol {
                pcrs: vec![4, 7],
                pin: true,
                single_factor: true,
                polkit: false
            }
        );
        assert_eq!(
            command(&["tpm", "reseal", "--pin", &pair, &pair]).expect("p"),
            Command::TpmReseal {
                states: vec![vec![[0xab; 32]; 2]; 2],
                pin: true,
                polkit: false
            }
        );
        for bad in [
            &["tpm"][..],
            &["tpm", "other"],
            &["tpm", "status", "--pin"],
            &["tpm", "status", "x"],
            &["tpm", "remove", "x"],
            &["tpm", "enrol", "4,,7"],
            &["tpm", "enrol", "24"],
            &["tpm", "enrol", "4", "7"],
            &["tpm", "reseal"],
            &["tpm", "reseal", "nothex"],
            &["tpm", "reseal", "--single-factor", &pair],
        ] {
            let error = command(bad).expect_err("refused");
            assert_eq!(error.exit_code(), 2, "{bad:?}");
        }
    }

    #[test]
    fn the_notify_commands_take_a_format_and_a_url_or_a_dash_an_id_and_nothing_else() {
        let id = "0102030405060708090a0b0c0d0e0f10";
        let bytes: [u8; 16] = std::array::from_fn(|n| u8::try_from(n + 1).expect("small"));
        let command = |list: &[&str]| parsed(list).map(|(_, c)| c);
        assert_eq!(
            command(&["notify", "list"]).expect("p"),
            Command::NotifyList
        );
        assert_eq!(
            command(&["notify", "add", "slack", "https://h.example.org/in"]).expect("p"),
            Command::NotifyAdd {
                format: "slack".to_owned(),
                url: Some("https://h.example.org/in".to_owned()),
                polkit: false
            }
        );
        assert_eq!(
            command(&["notify", "add", "--polkit", "siem", "-"]).expect("p"),
            Command::NotifyAdd {
                format: "siem".to_owned(),
                url: None,
                polkit: true
            }
        );
        assert_eq!(
            command(&["notify", "remove", id]).expect("p"),
            Command::NotifyRemove {
                id: bytes,
                polkit: false
            }
        );
        assert_eq!(
            command(&["notify", "key", "--polkit", id]).expect("p"),
            Command::NotifyKey {
                id: bytes,
                polkit: true
            }
        );
        assert_eq!(
            command(&["notify", "test"]).expect("p"),
            Command::NotifyTest { id: None }
        );
        assert_eq!(
            command(&["notify", "test", id]).expect("p"),
            Command::NotifyTest { id: Some(bytes) }
        );
        for bad in [
            &["notify"][..],
            &["notify", "other"],
            &["notify", "list", "x"],
            &["notify", "list", "--polkit"],
            &["notify", "add"],
            &["notify", "add", "slack"],
            &["notify", "add", "slack", "https://a.org/", "extra"],
            &["notify", "remove"],
            &["notify", "remove", "0102"],
            &["notify", "remove", "0102030405060708090A0B0C0D0E0F10"],
            &["notify", "key"],
            &["notify", "key", "nothex"],
            &["notify", "key", id, id],
            &["notify", "test", "--polkit"],
            &["notify", "test", "nothex"],
            &["notify", "test", id, id],
        ] {
            let error = command(bad).expect_err("refused");
            assert_eq!(error.exit_code(), 2, "{bad:?}");
        }
    }

    #[test]
    fn guard_takes_status_or_canaries_and_nothing_else() {
        assert_eq!(
            parsed(&["guard", "status"]).expect("p").1,
            Command::Guard { canaries: false }
        );
        assert_eq!(
            parsed(&["guard", "canaries"]).expect("p").1,
            Command::Guard { canaries: true }
        );
        for bad in [
            &["guard"][..],
            &["guard", "paths"],
            &["guard", "status", "x"],
            &["guard", "status", "--polkit"],
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn guard_unfreeze_names_the_vault_or_a_tree_and_guard_config_a_file() {
        let hash = "cd".repeat(32);
        assert_eq!(
            parsed(&["guard", "unfreeze", "vault"]).expect("p").1,
            Command::GuardUnfreeze {
                scope: None,
                polkit: false
            }
        );
        assert_eq!(
            parsed(&["guard", "unfreeze", "--polkit", &hash])
                .expect("p")
                .1,
            Command::GuardUnfreeze {
                scope: Some([0xcd; 32]),
                polkit: true
            }
        );
        assert_eq!(
            parsed(&["guard", "config", "guard.toml"]).expect("p").1,
            Command::GuardConfig {
                file: PathBuf::from("guard.toml"),
                polkit: false
            }
        );
        assert_eq!(
            parsed(&["guard", "config", "--polkit", "guard.toml"])
                .expect("p")
                .1,
            Command::GuardConfig {
                file: PathBuf::from("guard.toml"),
                polkit: true
            }
        );
    }

    #[test]
    fn guard_learning_and_guard_except_take_what_they_need_and_nothing_else() {
        let hash = "ab".repeat(32);
        assert_eq!(
            parsed(&["guard", "learning"]).expect("p").1,
            Command::GuardLearning
        );
        assert_eq!(
            parsed(&["guard", "except", &hash]).expect("p").1,
            Command::GuardExcept {
                program: [0xab; 32],
                polkit: false
            }
        );
        assert_eq!(
            parsed(&["guard", "except", "--polkit", &hash])
                .expect("p")
                .1,
            Command::GuardExcept {
                program: [0xab; 32],
                polkit: true
            }
        );
        let dir = std::env::temp_dir().join(format!("crypthix-except-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let exe = dir.join("tool");
        std::fs::write(&exe, b"#!/bin/sh\n").expect("file");
        let by_path = parsed(&["guard", "except", exe.to_str().expect("utf8")]).expect("a path");
        let by_hash = match by_path.1 {
            Command::GuardExcept { program, .. } => program,
            other => panic!("{other:?}"),
        };
        assert_ne!(by_hash, [0; 32]);
        let again = parsed(&["guard", "except", exe.to_str().expect("utf8")]).expect("again");
        assert_eq!(again.1, by_path.1, "the same file is the same program");
        std::fs::remove_dir_all(&dir).expect("clean");
        for bad in [
            vec!["guard", "learning", "x"],
            vec!["guard", "learning", "--polkit"],
            vec!["guard", "except"],
            vec!["guard", "except", "abcd"],
            vec!["guard", "except", "/no/such/program"],
            vec!["guard", "except", &hash, &hash],
            vec!["guard", "unfreeze"],
            vec!["guard", "unfreeze", "all"],
            vec!["guard", "unfreeze", "abcd"],
            vec!["guard", "unfreeze", "vault", "vault"],
            vec!["guard", "config"],
            vec!["guard", "config", "a", "b"],
        ] {
            assert!(parsed(&bad).is_err(), "{bad:?}");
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
    fn the_lock_commands_parse_and_a_slip_is_refused() {
        assert_eq!(
            parsed(&["snapshot", "delete", "7"]).expect("p").1,
            Command::SnapshotDelete {
                seq: 7,
                polkit: false
            }
        );
        assert_eq!(
            parsed(&["snapshot", "unpin", "--polkit", "3"])
                .expect("p")
                .1,
            Command::SnapshotUnpin {
                seq: 3,
                polkit: true
            }
        );
        assert_eq!(
            parsed(&["snapshot", "pending"]).expect("p").1,
            Command::SnapshotPending
        );
        assert_eq!(
            parsed(&["snapshot", "cancel", "2"]).expect("p").1,
            Command::SnapshotCancel { id: 2 }
        );
        assert_eq!(
            parsed(&["retention", "set", "--hourly=24", "--daily=0", "--weekly=4"])
                .expect("p")
                .1,
            Command::RetentionSet {
                hourly: 24,
                daily: 0,
                weekly: 4,
                polkit: false
            }
        );
        for bad in [
            &["snapshot", "delete"][..],
            &["snapshot", "delete", "0"],
            &["snapshot", "delete", "x"],
            &["snapshot", "delete", "1", "2"],
            &["snapshot", "cancel"],
            &["snapshot", "pending", "1"],
            &["snapshot", "create", "--polkit"],
            &["retention"],
            &["retention", "set"],
            &["retention", "set", "--hourly=1", "--daily=1"],
            &["retention", "set", "--hourly=0", "--daily=0", "--weekly=0"],
            &["retention", "set", "--hourly=x", "--daily=0", "--weekly=1"],
            &[
                "retention",
                "set",
                "--hourly=1",
                "--hourly=2",
                "--daily=0",
                "--weekly=1",
            ],
            &[
                "retention",
                "set",
                "--hourly=1",
                "--daily=0",
                "--weekly=1",
                "--now",
            ],
        ] {
            assert_eq!(parsed(bad).expect_err("refused").exit_code(), 2, "{bad:?}");
        }
    }

    #[test]
    fn rollback_parses_with_an_optional_program_and_its_options() {
        let hash = "ab".repeat(32);
        let roll = |program, scope, mode| Command::Rollback {
            program,
            scope,
            mode,
        };
        assert_eq!(
            parsed(&["rollback"]).expect("p").1,
            roll(None, RollbackScope::Affected, RollbackMode::Passphrase)
        );
        assert_eq!(
            parsed(&["rollback", "--dry-run", "--whole"]).expect("p").1,
            roll(None, RollbackScope::Vault, RollbackMode::DryRun)
        );
        assert_eq!(
            parsed(&["rollback", "--polkit", &hash]).expect("p").1,
            roll(
                Some([0xab; 32]),
                RollbackScope::Affected,
                RollbackMode::Polkit
            )
        );
        for bad in [
            &["rollback", "--dry-run", "--polkit"][..],
            &["rollback", "zz"],
            &["rollback", &hash, &hash],
            &["rollback", "--all"],
            &["rollback", "--at", "3"],
        ] {
            let error = parsed(bad).expect_err("refused");
            assert_eq!(error.exit_code(), 2, "{bad:?}");
        }
    }

    #[test]
    fn the_incident_commands_parse_with_a_number_and_their_options() {
        use IncidentCommand as I;
        let incident = |sub: I| Command::Incident(sub);
        assert_eq!(
            parsed(&["incident", "list"]).expect("p").1,
            incident(I::List)
        );
        assert_eq!(
            parsed(&["incident", "show", "40"]).expect("p").1,
            incident(I::Show { id: 40 })
        );
        assert_eq!(
            parsed(&["incident", "close", "40", "--polkit"])
                .expect("p")
                .1,
            incident(I::Close {
                id: 40,
                polkit: true
            })
        );
        assert_eq!(
            parsed(&["incident", "rollback", "40", "--whole", "--dry-run"])
                .expect("p")
                .1,
            incident(I::Rollback {
                id: 40,
                scope: RollbackScope::Vault,
                mode: RollbackMode::DryRun
            })
        );
        assert_eq!(
            parsed(&["incident", "rollback", "40"]).expect("p").1,
            incident(I::Rollback {
                id: 40,
                scope: RollbackScope::Affected,
                mode: RollbackMode::Passphrase
            })
        );
        assert_eq!(
            parsed(&["incident", "rotate", "40"]).expect("p").1,
            incident(I::Rotate {
                id: 40,
                polkit: false
            })
        );
        assert_eq!(
            parsed(&["incident", "rotate", "40", "--polkit"])
                .expect("p")
                .1,
            incident(I::Rotate {
                id: 40,
                polkit: true
            })
        );
        assert_eq!(
            parsed(&["incident", "revoke", "40"]).expect("p").1,
            incident(I::Revoke {
                id: 40,
                polkit: false
            })
        );
        assert_eq!(
            parsed(&["incident", "unfreeze", "40", "--whole-vault"])
                .expect("p")
                .1,
            incident(I::Unfreeze {
                id: 40,
                polkit: false,
                vault: true
            })
        );
        assert_eq!(
            parsed(&["incident", "unfreeze", "40", "--polkit"])
                .expect("p")
                .1,
            incident(I::Unfreeze {
                id: 40,
                polkit: true,
                vault: false
            })
        );
        for bad in [
            &["incident"][..],
            &["incident", "list", "1"],
            &["incident", "show"],
            &["incident", "show", "0"],
            &["incident", "show", "x"],
            &["incident", "show", "-1"],
            &["incident", "show", "40", "41"],
            &["incident", "close", "40", "--whole"],
            &["incident", "rollback", "40", "--dry-run", "--polkit"],
            &["incident", "rotate", "40", "--whole-vault"],
            &["incident", "revoke", "40", "3"],
            &["incident", "close", "40", "--whole-vault"],
            &["incident", "explode", "40"],
        ] {
            let error = parsed(bad).expect_err("refused");
            assert_eq!(error.exit_code(), 2, "{bad:?}");
        }
    }

    #[test]
    fn the_snapshot_and_restore_commands_parse() {
        assert_eq!(
            parsed(&["snapshot", "list"]).expect("p").1,
            Command::SnapshotList
        );
        assert_eq!(
            parsed(&["snapshot", "create"]).expect("p").1,
            Command::SnapshotCreate
        );
        assert_eq!(
            parsed(&["restore", "a/b", "--at", "12"]).expect("p").1,
            Command::Restore {
                path: Some("a/b".into()),
                at: At::Seq(12)
            }
        );
        assert_eq!(
            parsed(&["restore", "--at", "@1700000000", "a"])
                .expect("p")
                .1,
            Command::Restore {
                path: Some("a".into()),
                at: At::Time(1_700_000_000)
            }
        );
        assert_eq!(
            parsed(&["restore", "--all", "--at", "2026-12-07T00:00:00Z"])
                .expect("p")
                .1,
            Command::Restore {
                path: None,
                at: At::Time(1_796_601_600)
            }
        );
        // After `--`, a path may begin with two dashes.
        assert_eq!(
            parsed(&["restore", "--at", "3", "--", "--odd"])
                .expect("p")
                .1,
            Command::Restore {
                path: Some("--odd".into()),
                at: At::Seq(3)
            }
        );
        for bad in [
            &["snapshot"][..],
            &["snapshot", "delete"],
            &["snapshot", "prune"],
            &["snapshot", "pin"],
            &["snapshot", "list", "x"],
            &["snapshot", "create", "--pinned"],
            &["restore", "a"],
            &["restore", "--at", "1"],
            &["restore", "--all"],
            &["restore", "--all", "a", "--at", "1"],
            &["restore", "a", "b", "--at", "1"],
            &["restore", "a", "--at"],
            &["restore", "a", "--at", "0"],
            &["restore", "a", "--at", "soon"],
            &["restore", "a", "--at", "--all"],
            &["restore", "a", "--at", "1", "--at", "2"],
        ] {
            assert_eq!(parsed(bad).expect_err("usage").exit_code(), 2, "{bad:?}");
        }
    }

    #[test]
    fn a_time_is_a_unix_second_an_iso_date_and_time_or_a_date() {
        let at = |text: &str| parse_at(text).ok();
        assert_eq!(at("7"), Some(At::Seq(7)));
        assert_eq!(at("18446744073709551615"), Some(At::Seq(u64::MAX)));
        assert_eq!(at("@0"), Some(At::Time(0)));
        assert_eq!(at("1970-01-01T00:00:00Z"), Some(At::Time(0)));
        assert_eq!(at("2024-02-29T23:59:59Z"), Some(At::Time(1_709_251_199)));
        assert_eq!(at("2026-12-07"), Some(At::Time(1_796_601_600)));
        assert_eq!(at("2100-01-01T00:00:00Z"), Some(At::Time(4_102_444_800)));
        for bad in [
            "",
            "0",
            "-1",
            "+1",
            "1.5",
            "@",
            "@-1",
            "@x",
            "18446744073709551616",
            "2026-13-01",
            "2026-12-32",
            "2026-02-30",
            "2025-02-29",
            "2026-12-07T24:00:00Z",
            "2026-12-07T00:60:00Z",
            "2026-12-07T00:00:60Z",
            "2026-12-07T00:00:00",
            "2026-12-07T00:00:00+01:00",
            "2026-12-07 00:00:00Z",
            "1969-12-31",
            "２０２６-12-07",
            "2026-1-7",
        ] {
            assert!(parse_at(bad).is_err(), "{bad:?}");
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

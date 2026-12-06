//! The commands through the daemon's socket (T-19, M-29).
//!
//! The passphrase, the file to store and the file to write travel as descriptors, so the
//! daemon's front process never reads them and the key holder gets them directly. A daemon that
//! answers is used for every command but `init`; a daemon that refuses the user is an error that
//! names `--direct`, never a silent open of the vault in this process.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crypthix_api::client::Client;
use crypthix_api::json::Value;
use crypthix_api::request::{
    Answer, Coverage, Decision, ErrorCode, Offer, Request, RollbackMode, RollbackScope, SnapshotAt,
};
use crypthix_crypto::wipe::wipe_string;

use crate::args::{Command, Global};
use crate::commands::{
    TemporaryFile, io_failed, place_file, restored_text, say, snapshot_made_text, temporary_path,
};
use crate::error::CliError;
use crate::secret_input;
use crypthix_vault::read;
use crypthix_vault::snapshot::At;

/// The socket when neither `--socket` nor `CRYPTHIX_SOCKET` says otherwise.
pub const DEFAULT_SOCKET: &str = "/run/crypthix/api.sock";

/// The socket this run would use.
#[must_use]
pub fn socket_path(global: &Global) -> PathBuf {
    global.socket.clone().unwrap_or_else(|| {
        std::env::var_os("CRYPTHIX_SOCKET")
            .map_or_else(|| PathBuf::from(DEFAULT_SOCKET), PathBuf::from)
    })
}

/// Connects to the daemon, if one answers: `Ok(None)` when there is none (no socket, or nobody
/// behind it), an error for any other failure.
///
/// # Errors
///
/// [`CliError::Failed`] when the socket is there and cannot be used.
pub fn connect(global: &Global) -> Result<Option<Client>, CliError> {
    if global.direct {
        return Ok(None);
    }
    match Client::connect(&socket_path(global)) {
        Ok(client) => Ok(Some(client)),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(io_failed("the daemon's socket", &e)),
    }
}

fn answer_error(answer: &Answer) -> CliError {
    let text = format!("{}: {}", answer.code, answer.message);
    match answer.code.parse::<ErrorCode>() {
        Ok(ErrorCode::Locked) => CliError::Failed(format!("{text}; run `crypthix unlock`")),
        Ok(ErrorCode::Refused) => CliError::Failed(format!(
            "the daemon refused this user ({}); use --direct to open a vault you own yourself",
            answer.message
        )),
        Ok(ErrorCode::Damage) => CliError::Damage(text),
        Ok(ErrorCode::Usage | ErrorCode::NoTpm | ErrorCode::TpmPin) => CliError::Usage(text),
        _ => CliError::Failed(text),
    }
}

fn call(
    client: &mut Client,
    request: &Request,
    fds: &[std::os::fd::BorrowedFd<'_>],
) -> Result<Answer, CliError> {
    let answer = client
        .call(request, fds)
        .map_err(|e| io_failed("the daemon", &e))?;
    if answer.ok {
        Ok(answer)
    } else {
        Err(answer_error(&answer))
    }
}

fn text<'a>(answer: &'a Answer, key: &str) -> &'a str {
    match answer.fields.get(key) {
        Some(Value::Str(s)) => s,
        _ => "?",
    }
}

fn number(answer: &Answer, key: &str) -> u64 {
    match answer.fields.get(key) {
        Some(Value::Int(n)) => u64::try_from(*n).unwrap_or(0),
        _ => 0,
    }
}

fn flag(answer: &Answer, key: &str) -> bool {
    matches!(answer.fields.get(key), Some(Value::Bool(true)))
}

/// Runs `command` through the daemon.
///
/// # Errors
///
/// [`CliError`].
#[expect(clippy::too_many_lines, reason = "a flat dispatch over every command")]
pub fn run(
    client: &mut Client,
    global: &Global,
    command: &Command,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    match command {
        Command::Status => status(client, out),
        Command::Unlock => unlock(client, global, out),
        Command::TpmStatus => tpm_status(client, out),
        Command::TpmEnrol {
            pcrs,
            pin,
            single_factor,
            polkit,
        } => tpm_enrol(client, (pcrs, *pin, *single_factor, *polkit), out),
        Command::TpmRemove { polkit } => {
            with_presence(client, &Request::TpmRemove { polkit: *polkit })?;
            say(
                out,
                "removed: the TPM slot is gone and the change is in the log; the passphrase and the recovery text still open the vault\n",
            )
        }
        Command::TpmReseal {
            states,
            pin,
            polkit,
        } => tpm_reseal(client, states, *pin, *polkit, out),
        Command::NotifyList => notify_list(client, out),
        Command::NotifyAdd {
            format,
            url,
            polkit,
        } => notify_add(client, format, url.as_deref(), *polkit, out),
        Command::NotifyRemove { id, polkit } => {
            let request = Request::NotifyRemove {
                id: *id,
                polkit: *polkit,
            };
            with_presence(client, &request)?;
            say(
                out,
                "removed: the destination gets no more alerts, and the change is in the log\n",
            )
        }
        Command::NotifyKey { id, polkit } => {
            let request = Request::NotifyKey {
                id: *id,
                polkit: *polkit,
            };
            let (_, key) = with_key_pipe(client, &request)?;
            if key.0.is_empty() {
                return Err(CliError::Failed(
                    "the daemon logged the request but wrote no key; ask again".to_owned(),
                ));
            }
            show_key(&key, out)
        }
        Command::NotifyTest { id } => {
            let a = call(client, &Request::NotifyTest { id: *id }, &[])?;
            say(
                out,
                &format!(
                    "queued {} test notice(s); the receiver gets them signed like any alert, and `crypthix status` counts what was delivered\n",
                    number(&a, "queued")
                ),
            )
        }
        Command::Lock => {
            call(client, &Request::Lock, &[])?;
            say(out, "locked: the daemon dropped the vault's keys\n")
        }
        Command::Mount { path } => mount(client, path, out),
        Command::Prompts => prompts(client, out),
        Command::AgentFeed { agent } => agent_feed(client, agent.as_deref(), out),
        Command::AgentAdd { file, polkit } => agent_add(client, file, *polkit, out),
        Command::Review { polkit } => review(client, *polkit, out),
        Command::Revoke { rule } => revoke(client, *rule, out),
        Command::Guard { canaries } => guard(client, *canaries, out),
        Command::DoctorLeaks => Err(CliError::Failed(
            "doctor leaks reads this machine and does not go through the daemon".to_owned(),
        )),
        Command::AgentRun { .. } => Err(CliError::Failed(
            "agent run starts a program here and does not go through the daemon".to_owned(),
        )),
        Command::Approve {
            id,
            decision,
            polkit,
        } => approve(client, *id, *decision, *polkit, out),
        Command::Unmount { path } => {
            call(
                client,
                &Request::Unmount {
                    path: mount_text(path)?,
                },
                &[],
            )?;
            say(out, "unmounted\n")
        }
        Command::Put {
            source,
            path,
            secret,
        } => put(client, source, path, *secret, out),
        Command::Get {
            path,
            out: target,
            force,
        } => get(client, path, target, *force, out),
        Command::SnapshotList => snapshot_list(client, out),
        Command::SnapshotCreate => snapshot_create(client, out),
        Command::Restore {
            path: Some(path),
            at,
        } => snapshot_restore(client, path, *at, out),
        Command::Restore { path: None, at } => snapshot_restore_all(client, *at, out),
        Command::Rollback {
            program,
            scope,
            mode,
        } => rollback(
            client,
            &mut std::io::stdin().lock(),
            (*program, *scope, *mode),
            out,
        ),
        Command::SnapshotPending => {
            let a = call(client, &Request::SnapshotPending, &[])?;
            say(
                out,
                &crate::commands::pending_text(
                    text(&a, "lines"),
                    number(&a, "count"),
                    [
                        number(&a, "hourly"),
                        number(&a, "daily"),
                        number(&a, "weekly"),
                    ],
                ),
            )
        }
        Command::SnapshotCancel { id } => {
            call(client, &Request::SnapshotCancel { id: *id }, &[])?;
            say(out, &crate::commands::cancelled_text(*id))
        }
        Command::SnapshotDelete { seq, polkit } => {
            let request = Request::SnapshotDelete {
                seq: *seq,
                polkit: *polkit,
            };
            protected(client, &request, out)
        }
        Command::GuardLearning => guard_learning(client, out),
        Command::GuardUnfreeze { scope, polkit } => unfreeze(client, *scope, *polkit, out),
        Command::GuardConfig { file, polkit } => {
            let text = crate::agent_add::read_proposal(file)?;
            say(
                out,
                &format!(
                    "proposed guard.toml:\n{text}\nread all of it before you give your passphrase; it is used only once the log names it\n"
                ),
            )?;
            with_presence(
                client,
                &Request::GuardConfig {
                    text,
                    polkit: *polkit,
                },
            )?;
            say(out, "changed: guard.toml is in the log and in force now\n")
        }
        Command::GuardExcept { program, polkit } => {
            let request = Request::GuardExcept {
                program: *program,
                polkit: *polkit,
            };
            let pipe = if request.descriptors() == 1 {
                Some(credential_pipe("Passphrase: ")?)
            } else {
                None
            };
            let fds: Vec<_> = pipe.iter().map(AsFd::as_fd).collect();
            let a = call(client, &request, &fds)?;
            say(
                out,
                &format!(
                    "exception made: it lowers the weight of the program's behaviour signals and never excuses a canary touch ({} held); it covers every script an interpreter or shell runs, so name a tool and not one of those\n",
                    number(&a, "exceptions")
                ),
            )
        }
        Command::SnapshotUnpin { seq, polkit } => {
            let request = Request::SnapshotUnpin {
                seq: *seq,
                polkit: *polkit,
            };
            protected(client, &request, out)
        }
        Command::RetentionSet {
            hourly,
            daily,
            weekly,
            polkit,
        } => retention_set(client, [*hourly, *daily, *weekly], *polkit, out),
        Command::Verify => {
            let answer = call(client, &Request::Verify, &[])?;
            say(out, &format!("{}\n", text(&answer, "summary")))
        }
        Command::Log { verify, all } => {
            if *all {
                return Err(CliError::Usage(
                    "--all lists every entry and only a command that opens the vault itself can: \
                     give --direct"
                        .to_owned(),
                ));
            }
            let answer = call(client, &Request::Log, &[])?;
            if !verify {
                let lines = text(&answer, "lines");
                if !lines.is_empty() {
                    say(out, &format!("{lines}\n"))?;
                }
            }
            say(out, &format!("{}\n", text(&answer, "summary")))
        }
        Command::Rotate { root } => {
            if *root {
                return Err(CliError::Usage(read::ROOT_ROTATION_REFUSAL.to_owned()));
            }
            rotate(client, out)
        }
        Command::Incident(sub) => incident(client, *sub, out),
        Command::Init { .. } | Command::SecretsImport { .. } | Command::Help => Err(
            CliError::Failed("this command does not go through the daemon".to_owned()),
        ),
    }
}

fn snapshot_create(client: &mut Client, out: &mut dyn Write) -> Result<(), CliError> {
    let a = call(client, &Request::SnapshotCreate, &[])?;
    say(
        out,
        &snapshot_made_text(number(&a, "snapshot"), number(&a, "root")),
    )
}

fn snapshot_restore(
    client: &mut Client,
    path: &str,
    at: At,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let wanted = match at {
        At::Seq(n) => SnapshotAt::Seq(n),
        At::Time(t) => SnapshotAt::Time(t),
    };
    let request = Request::SnapshotRestore {
        path: path.to_owned(),
        at: wanted,
    };
    let a = call(client, &request, &[])?;
    let root = Some(number(&a, "root")).filter(|r| *r != 0);
    say(
        out,
        &restored_text(
            Some(path),
            at,
            root,
            number(&a, "changes"),
            None,
            number(&a, "left"),
        ),
    )
}

/// The whole vault, with presence: the passphrase goes to the daemon as a pipe (A14).
fn snapshot_restore_all(client: &mut Client, at: At, out: &mut dyn Write) -> Result<(), CliError> {
    let wanted = match at {
        At::Seq(n) => SnapshotAt::Seq(n),
        At::Time(t) => SnapshotAt::Time(t),
    };
    let request = Request::SnapshotRestoreAll {
        at: wanted,
        polkit: false,
    };
    let pipe = credential_pipe("Passphrase: ")?;
    let a = call(client, &request, &[pipe.as_fd()])?;
    let root = Some(number(&a, "root")).filter(|r| *r != 0);
    let kept = Some(number(&a, "kept")).filter(|k| *k != 0);
    say(
        out,
        &restored_text(None, at, root, number(&a, "changes"), kept, 0),
    )
}

/// Lifts the freeze of `scope` with presence (A8, W29).
fn unfreeze(
    client: &mut Client,
    scope: Option<[u8; 32]>,
    polkit: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let request = Request::GuardUnfreeze { scope, polkit };
    say(
        out,
        &format!(
            "lifting the freeze of {}: the playbook will not freeze it again for a while\n",
            crypthix_api::request::scope_text(scope.as_ref())
        ),
    )?;
    with_presence(client, &request)?;
    say(out, "unfrozen: the log holds the entry\n")
}

/// Rotates the vault key.
fn rotate(client: &mut Client, out: &mut dyn Write) -> Result<(), CliError> {
    let answer = call(client, &Request::Rotate, &[])?;
    say(
        out,
        &format!(
            "rotated to epoch {} (root {}): {} nodes\n",
            number(&answer, "epoch"),
            number(&answer, "root"),
            number(&answer, "nodes")
        ),
    )
}

/// The incident workflow (A15). The list and the view are reads of the signed log. Closing, the
/// rotation and the revocation are protected requests of their own that show presence, and each
/// is refused for an incident the log does not show open before presence is asked. The rollback
/// and the unfreeze are the commands that exist, run for the program the log's incident names,
/// each with the presence its own request asks for, so none is a new privileged path.
fn incident(
    client: &mut Client,
    sub: crate::args::IncidentCommand,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    use crate::args::IncidentCommand as I;
    match sub {
        I::List => {
            let a = call(client, &Request::IncidentList, &[])?;
            if number(&a, "count") > 0 {
                say(out, text(&a, "lines"))?;
            } else {
                say(out, "no incident in the log\n")?;
            }
            match number(&a, "withheld") {
                0 => Ok(()),
                n => say(
                    out,
                    &format!(
                        "{n} more program(s) set off enough alerts or a freeze to open an incident, \
                         but the open incidents are at their limit: close one and they open\n"
                    ),
                ),
            }
        }
        I::Show { id } => {
            let a = call(client, &Request::IncidentShow { incident: id }, &[])?;
            say(out, text(&a, "text"))
        }
        I::Close { id, polkit } => {
            let shown = call(client, &Request::IncidentShow { incident: id }, &[])?;
            say(out, text(&shown, "text"))?;
            let a = with_presence(
                client,
                &Request::IncidentClose {
                    incident: id,
                    polkit,
                },
            )?;
            say(
                out,
                &format!(
                    "incident {id} closed: the log holds its report (entry {}), actions taken: {}\n",
                    number(&a, "entry"),
                    crypthix_log::action_words(u8::try_from(number(&a, "actions")).unwrap_or(0)),
                ),
            )
        }
        I::Rotate { id, polkit } => incident_rotate_or_revoke(client, id, polkit, true, out),
        I::Revoke { id, polkit } => incident_rotate_or_revoke(client, id, polkit, false, out),
        I::Rollback { id, scope, mode } => {
            let (program, clean, _) = open_incident_of(client, id)?;
            say(
                out,
                &format!("incident {id}: the suggested clean snapshot is {clean}\n"),
            )?;
            rollback(
                client,
                &mut std::io::stdin().lock(),
                (Some(program), scope, mode),
                out,
            )
        }
        I::Unfreeze { id, polkit, vault } => {
            let (program, _, frozen) = open_incident_of(client, id)?;
            if vault && !frozen {
                return Err(CliError::Failed(format!(
                    "incident {id}: the log shows no freeze of the whole vault, or it was lifted"
                )));
            }
            if !vault && frozen {
                say(
                    out,
                    &format!(
                        "incident {id}: the playbook froze the whole vault; add --whole-vault to lift that\n"
                    ),
                )?;
            }
            unfreeze(client, (!vault).then_some(program), polkit, out)
        }
    }
}

/// A rotation or a revocation for an open incident, each a protected request of its own that
/// shows presence; an incident the log does not show open is refused before presence is asked.
fn incident_rotate_or_revoke(
    client: &mut Client,
    incident: u64,
    polkit: bool,
    rotate: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    open_incident_of(client, incident)?;
    if rotate {
        let a = with_presence(client, &Request::IncidentRotate { incident, polkit })?;
        say(
            out,
            &format!(
                "incident {incident}: rotated to epoch {} (root {}), the log names it as the incident's\n",
                number(&a, "epoch"),
                number(&a, "root"),
            ),
        )
    } else {
        let a = with_presence(client, &Request::IncidentRevoke { incident, polkit })?;
        say(
            out,
            if flag(&a, "withdrawn") {
                "revoked: the approvals of the program are out of the policy and the log\n"
            } else {
                "nothing to revoke: the program has no standing approval\n"
            },
        )
    }
}

/// The program, clean snapshot and whether the vault is frozen of the incident an action names,
/// from the log. An incident the log does not show, or shows closed, is refused before anything
/// is asked.
fn open_incident_of(client: &mut Client, id: u64) -> Result<([u8; 32], u64, bool), CliError> {
    let a = call(client, &Request::IncidentShow { incident: id }, &[])?;
    if !flag(&a, "open") {
        return Err(CliError::Failed(format!(
            "incident {id} is closed: an action is for an open incident"
        )));
    }
    let program = crypthix_api::request::hash_from_hex(text(&a, "program")).ok_or_else(|| {
        CliError::Failed("the daemon sent no program for the incident".to_owned())
    })?;
    Ok((program, number(&a, "clean"), flag(&a, "vault_frozen")))
}

/// A rollback (U3). A dry run lists what would change and asks for no presence. A real one first
/// runs that dry run and shows it, asks the user to type y, and only then asks for presence for
/// the snapshot the list named: the daemon shows presence for that one rollback, and refuses it
/// if the log has come to point at another snapshot meanwhile.
fn rollback(
    client: &mut Client,
    input: &mut dyn std::io::BufRead,
    (program, scope, mode): (Option<[u8; 32]>, RollbackScope, RollbackMode),
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let planned = |snapshot: Option<u64>, mode: RollbackMode| Request::Rollback {
        offender: program,
        scope,
        mode,
        snapshot,
    };
    let shown = call(client, &planned(None, RollbackMode::DryRun), &[])?;
    let plan = rollback_report(&shown)?;
    say(out, &crate::commands::rollback_text(&plan))?;
    if mode == RollbackMode::DryRun {
        return Ok(());
    }
    if plan.changes == 0 {
        // Nothing would be put back: there is no change to ask presence for.
        return say(
            out,
            "nothing to put back: no rollback was made, and none asked for presence\n",
        );
    }
    if !confirm_rollback(input, out, plan.snapshot)? {
        return say(out, "nothing was changed\n");
    }
    let request = planned(Some(plan.snapshot), mode);
    let a = with_presence(client, &request)?;
    say(out, &crate::commands::rollback_text(&rollback_report(&a)?))
}

/// Asks whether to roll back to `snapshot`, and reads one line; only `y` or `yes` is a yes.
fn confirm_rollback(
    input: &mut dyn std::io::BufRead,
    out: &mut dyn Write,
    snapshot: u64,
) -> Result<bool, CliError> {
    use std::io::{BufRead, Read};
    say(
        out,
        &format!("roll back to snapshot {snapshot} as listed above? Type y to confirm: "),
    )?;
    let mut line = String::new();
    input
        .take(16)
        .read_line(&mut line)
        .map_err(|e| io_failed("the confirmation", &e))?;
    Ok(matches!(line.trim(), "y" | "yes"))
}

/// What a rollback answered. An attribution word this command does not know is an error, not a
/// guess: the warning about a short record must never be lost to a newer daemon.
fn rollback_report(a: &Answer) -> Result<crate::commands::RollbackReport, CliError> {
    let attribution = Coverage::from_word(text(a, "attribution")).ok_or_else(|| {
        CliError::Failed("the daemon answered a rollback this command does not understand".into())
    })?;
    Ok(crate::commands::RollbackReport {
        dry_run: flag(a, "dry_run"),
        snapshot: number(a, "snapshot"),
        first_anomaly: number(a, "first_anomaly"),
        changes: number(a, "changes"),
        collisions: number(a, "collisions"),
        kept_clean: number(a, "kept_clean"),
        unattributed: number(a, "unattributed"),
        canaries: number(a, "canaries"),
        flagged: number(a, "flagged"),
        attribution,
        root: number(a, "root"),
        pinned: number(a, "pinned"),
        lines: text(a, "text").to_owned(),
    })
}

/// Sends a protected request with the presence it needs: the passphrase on a pipe, or none for
/// polkit.
fn with_presence(client: &mut Client, request: &Request) -> Result<Answer, CliError> {
    let pipe = if request.descriptors() == 1 {
        Some(credential_pipe("Passphrase: ")?)
    } else {
        None
    };
    let fds: Vec<_> = pipe.iter().map(AsFd::as_fd).collect();
    call(client, request, &fds)
}

/// A delete or an unpin: the presence is the passphrase as a pipe, or polkit (A14).
fn protected(client: &mut Client, request: &Request, out: &mut dyn Write) -> Result<(), CliError> {
    let a = with_presence(client, request)?;
    say(
        out,
        &crate::commands::requested_text(number(&a, "pending"), text(&a, "text")),
    )
}

/// A retention change: the daemon says what is in force, and only a shortening asks for
/// presence here; the daemon decides again and refuses a shortening that comes without it.
fn retention_set(
    client: &mut Client,
    windows: [u64; 3],
    polkit: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    use crypthix_vault::lock::{Policy, RetentionChange, classify_retention};
    let now = call(client, &Request::SnapshotPending, &[])?;
    let current = Policy::new(
        number(&now, "hourly"),
        number(&now, "daily"),
        number(&now, "weekly"),
    )
    .map_err(|_| CliError::Failed("the daemon sent no retention".to_owned()))?;
    let wanted = Policy::new(windows[0], windows[1], windows[2])
        .map_err(|error| CliError::Usage(error.to_string()))?;
    let presence = if classify_retention(current, wanted) != RetentionChange::Loosening {
        Offer::None
    } else if polkit {
        Offer::Polkit
    } else {
        Offer::Passphrase
    };
    let request = Request::RetentionSet {
        hourly: windows[0],
        daily: windows[1],
        weekly: windows[2],
        presence,
    };
    let pipe = if request.descriptors() == 1 {
        Some(credential_pipe("Passphrase: ")?)
    } else {
        None
    };
    let fds: Vec<_> = pipe.iter().map(AsFd::as_fd).collect();
    let a = call(client, &request, &fds)?;
    match text(&a, "text") {
        "unchanged" => say(out, "retention is already so\n"),
        "applied" => say(out, "retention keeps more: in force at once\n"),
        line => say(
            out,
            &crate::commands::requested_text(number(&a, "pending"), line),
        ),
    }
}

fn snapshot_list(client: &mut Client, out: &mut dyn Write) -> Result<(), CliError> {
    let a = call(client, &Request::SnapshotList, &[])?;
    let (count, lines) = (number(&a, "count"), text(&a, "lines"));
    if count == 0 {
        return say(out, "no snapshots\n");
    }
    let shown = u64::try_from(lines.lines().count()).unwrap_or(0);
    if shown < count {
        say(
            out,
            &format!("{} older snapshots are not shown\n", count - shown),
        )?;
    }
    say(out, &format!("{lines}\n"))
}

fn mount_text(path: &std::path::Path) -> Result<String, CliError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| CliError::Usage("the mount point is not text".to_owned()))
}

fn mount(client: &mut Client, path: &std::path::Path, out: &mut dyn Write) -> Result<(), CliError> {
    let text = mount_text(path)?;
    call(client, &Request::Mount { path: text.clone() }, &[])?;
    say(out, &format!("mounted at {text}\n"))?;
    match crate::doctor::hint() {
        Some(hint) => say(out, &format!("{hint}\n")),
        None => Ok(()),
    }
}

fn status(client: &mut Client, out: &mut dyn Write) -> Result<(), CliError> {
    let a = call(client, &Request::Status, &[])?;
    let unlocked = flag(&a, "unlocked");
    say(
        out,
        "access: daemon (this command went through the daemon's socket)\n",
    )?;
    say(
        out,
        &format!("unlocked: {}\n", if unlocked { "yes" } else { "no" }),
    )?;
    if unlocked {
        say(out, &format!("vault: {}\n", text(&a, "vault")))?;
        say(
            out,
            &format!(
                "root: {} (hash {})\n",
                number(&a, "root"),
                text(&a, "root_hash")
            ),
        )?;
        say(
            out,
            &format!(
                "active epoch: {} (keyring generation {})\n",
                number(&a, "epoch"),
                number(&a, "keyring_gen")
            ),
        )?;
        say(out, &format!("epochs listed: {}\n", number(&a, "epochs")))?;
        say(
            out,
            &format!("files and folders: {}\n", number(&a, "entries")),
        )?;
        // Only a user with destinations has the line: the counters of the notices, with what
        // was dropped before it was sent (M4).
        if let Some(Value::Str(what)) = a.fields.get("notify") {
            say(out, &format!("notices: {what}\n"))?;
        }
        say(
            out,
            &format!(
                "keys: {}  locations: {}  packs: {}\n",
                number(&a, "keys"),
                number(&a, "locations"),
                number(&a, "packs")
            ),
        )?;
    }
    say(
        out,
        &format!(
            "hardening mode: {} ({}; BPF-LSM {})\n",
            text(&a, "mode"),
            text(&a, "mode_why"),
            if flag(&a, "bpf_lsm") {
                "active"
            } else {
                "not active"
            }
        ),
    )?;
    say(
        out,
        &format!(
            "secure memory: keys {}, buffers {}, minimum {}\n",
            text(&a, "keys_level"),
            text(&a, "buffers_level"),
            text(&a, "minimum_level")
        ),
    )?;
    // What each process is bound by (O2) and what each executable is (O5), where the daemon says.
    for name in [
        "front",
        "key_holder",
        "mount_process",
        "decider",
        "notifier",
    ] {
        if let Some(Value::Str(what)) = a.fields.get(&format!("sandbox_{name}")) {
            say(out, &format!("sandbox {name}: {what}\n"))?;
        }
    }
    if let Some(Value::Str(what)) = a.fields.get("binaries") {
        say(out, &format!("binaries: {what}\n"))?;
    }
    let dumps = flag(&a, "core_dumps") || flag(&a, "front_core_dumps");
    say(
        out,
        &format!(
            "core dumps: {}\n",
            if dumps { "possible" } else { "disabled" }
        ),
    )?;
    if let Some(Value::Str(state)) = a.fields.get("sleep_wipe") {
        say(out, &format!("keys wiped before sleep: {state}\n"))?;
    }
    Ok(())
}

/// Reads a passphrase or recovery text and puts it in a pipe the daemon reads, wiping it here at
/// once; the read end is what travels.
fn credential_pipe(prompt: &str) -> Result<std::os::fd::OwnedFd, CliError> {
    let secret =
        secret_input::prompt(prompt).map_err(|e| CliError::Failed(format!("no input: {e:?}")))?;
    let (read_end, write_end) =
        rustix::pipe::pipe().map_err(|e| CliError::Failed(format!("pipe: {e}")))?;
    let mut writer = File::from(write_end);
    let written = writer.write_all(secret.as_bytes());
    wipe_string(secret);
    written.map_err(|e| io_failed("the credential pipe", &e))?;
    Ok(read_end)
}

fn prompts(client: &mut Client, out: &mut dyn Write) -> Result<(), CliError> {
    let a = call(client, &Request::Prompts, &[])?;
    let (count, shown) = (number(&a, "count"), number(&a, "shown"));
    let notice = text(&a, "notice");
    if !notice.is_empty() && notice != "?" {
        say(out, &format!("notice: {notice}\n"))?;
    }
    if count == 0 {
        return say(out, "no program is waiting for an answer\n");
    }
    say(out, text(&a, "lines"))?;
    if shown < count {
        say(out, &format!("{} more are not shown\n", count - shown))?;
    }
    Ok(())
}

fn agent_feed(
    client: &mut Client,
    agent: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let a = call(
        client,
        &Request::AgentFeed {
            agent: agent.unwrap_or_default().to_owned(),
        },
        &[],
    )?;
    let (count, shown) = (number(&a, "count"), number(&a, "shown"));
    if count == 0 {
        return say(
            out,
            if agent.is_some() {
                "that agent has asked for nothing\n"
            } else {
                "no agent has asked for anything yet\n"
            },
        );
    }
    say(out, text(&a, "lines"))?;
    if shown < count {
        say(out, &format!("{} older are not shown\n", count - shown))?;
    }
    Ok(())
}

/// Shows the proposed tables, then sends them with presence: the daemon checks that this process
/// is the installed command line on a terminal, and the passphrase or polkit is asked for after
/// the user has seen exactly what is proposed (A14, M-26).
fn agent_add(
    client: &mut Client,
    file: &Path,
    polkit: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let section = crate::agent_add::read_proposal(file)?;
    // The count comes after the text, so that nothing above it can say otherwise.
    let tables = section
        .lines()
        .filter(|line| line.trim_start().starts_with("[[agent]]"))
        .count();
    say(
        out,
        &format!(
            "proposed for your policy (agent profiles give a tree the paths in allow):\n{section}\n{tables} agent table(s) in {} line(s): read all of them before you give your passphrase\n",
            section.lines().count()
        ),
    )?;
    let request = Request::AgentAdd { section, polkit };
    let pipe = if request.descriptors() == 1 {
        Some(credential_pipe("Passphrase: ")?)
    } else {
        None
    };
    let fds: Vec<_> = pipe.iter().map(AsFd::as_fd).collect();
    call(client, &request, &fds)?;
    say(
        out,
        "added: the profiles are in the policy and the log, and in force now\n",
    )
}

fn review(client: &mut Client, polkit: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let request = Request::Review { polkit };
    let pipe = if request.descriptors() == 1 {
        Some(credential_pipe("Passphrase: ")?)
    } else {
        None
    };
    let fds: Vec<_> = pipe.iter().map(AsFd::as_fd).collect();
    call(client, &request, &fds)?;
    say(
        out,
        "reviewed: secret reads in projects an agent wrote in are no longer asked about until it writes again\n",
    )
}

fn approve(
    client: &mut Client,
    id: u64,
    decision: Decision,
    polkit: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    // The user sees what is being answered, from the daemon, before anything is sent: the ID is
    // all the typed command holds, and the line is the program, the operation and the path
    // (T-11, T-141, M-91).
    let waiting = call(client, &Request::Prompts, &[])?;
    let wanted = format!("{id}: ");
    let Some(line) = text(&waiting, "lines")
        .lines()
        .find(|line| line.starts_with(&wanted))
    else {
        return Err(CliError::Failed(
            "no such prompt: it may have ended, see `crypthix prompts`".to_owned(),
        ));
    };
    say(out, &format!("{line}\n"))?;
    if decision != Decision::Deny && !confirmed(out, decision)? {
        return Err(CliError::Usage(
            "not confirmed: nothing was answered".to_owned(),
        ));
    }
    let request = Request::Approve {
        id,
        decision,
        polkit,
    };
    // Only an always answer without polkit brings the passphrase, as a pipe.
    let pipe = if request.descriptors() == 1 {
        Some(credential_pipe("Passphrase: ")?)
    } else {
        None
    };
    let fds: Vec<_> = pipe.iter().map(AsFd::as_fd).collect();
    call(client, &request, &fds)?;
    say(
        out,
        match decision {
            Decision::Once => "allowed once\n",
            Decision::Always => "allowed always: the rule is in the policy and the log\n",
            _ => "denied\n",
        },
    )
}

/// Asks whether to give `decision` to the prompt that was just shown, and reads one line from
/// standard input; only `y` or `yes` is a yes.
fn confirmed(out: &mut dyn Write, decision: Decision) -> Result<bool, CliError> {
    confirm_from(&mut std::io::stdin().lock(), out, decision)
}

fn confirm_from(
    input: &mut dyn std::io::BufRead,
    out: &mut dyn Write,
    decision: Decision,
) -> Result<bool, CliError> {
    use std::io::{BufRead, Read};
    say(
        out,
        &format!(
            "answer {} for the line above? Type y to confirm: ",
            decision.as_str()
        ),
    )?;
    let mut line = String::new();
    input
        .take(16)
        .read_line(&mut line)
        .map_err(|e| io_failed("the confirmation", &e))?;
    Ok(matches!(line.trim(), "y" | "yes"))
}

/// What the guard counts, or with `canaries_only` the number of canaries alone: numbers, never a
/// path (A6, A-14).
fn guard(client: &mut Client, canaries_only: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let a = call(client, &Request::GuardStatus, &[])?;
    if canaries_only {
        return say(out, &format!("{}\n", number(&a, "canaries")));
    }
    say(
        out,
        &format!(
            "canaries watched: {}\nalerts raised: {}\nalerts held back by the rate bound: {}\nprograms with a score: {}\n",
            number(&a, "canaries"),
            number(&a, "alerts"),
            number(&a, "suppressed"),
            number(&a, "programs"),
        ),
    )?;
    // What the playbook holds, by scope: a hash and a level, never a path.
    let scopes = text(&a, "scopes");
    if scopes.is_empty() {
        return say(
            out,
            "playbook: nothing frozen, throttled or in a quiet period\n",
        );
    }
    say(
        out,
        &format!("playbook (scope, level, seconds left of a cooldown):\n{scopes}"),
    )
}

/// The learning state of the guard: numbers and times only (A16, W7).
fn guard_learning(client: &mut Client, out: &mut dyn Write) -> Result<(), CliError> {
    let a = call(client, &Request::GuardLearning, &[])?;
    let started = number(&a, "started");
    let held = number(&a, "exceptions");
    if started == 0 {
        return say(
            out,
            &format!("learning mode: waiting for the first unlock\nexceptions: {held}\n"),
        );
    }
    let state = if number(&a, "learning") == 1 {
        "alert-only"
    } else {
        "over"
    };
    say(
        out,
        &format!(
            "learning mode: {state}\nbegan (Unix seconds): {started}\nends (Unix seconds): {}\nexceptions: {held}\n",
            number(&a, "ends"),
        ),
    )
}

/// Lists the standing approvals, or takes back the one with number `rule` (A5, A14): a
/// tightening, so no presence is asked; the daemon takes it only from the installed command line
/// on a terminal. The approval is shown before it is taken back.
fn revoke(client: &mut Client, rule: Option<u32>, out: &mut dyn Write) -> Result<(), CliError> {
    let listed = call(client, &Request::Rules, &[])?;
    let (count, shown) = (number(&listed, "count"), number(&listed, "shown"));
    let Some(rule) = rule else {
        if count == 0 {
            return say(out, "no standing approval is in the policy\n");
        }
        say(out, text(&listed, "lines"))?;
        if shown < count {
            say(out, &format!("{} more are not shown\n", count - shown))?;
        }
        return say(out, "take one back with `crypthix revoke <number>`\n");
    };
    let wanted = format!("{rule}: ");
    let Some(line) = text(&listed, "lines")
        .lines()
        .find(|line| line.starts_with(&wanted))
    else {
        return Err(CliError::Usage(
            "no standing approval of that number: see `crypthix revoke`".to_owned(),
        ));
    };
    let policy = crypthix_api::request::hash_from_hex(text(&listed, "policy"))
        .ok_or_else(|| CliError::Failed("the daemon sent no policy hash".to_owned()))?;
    say(out, &format!("taking back {line}\n"))?;
    call(client, &Request::Revoke { rule, policy }, &[])?;
    say(
        out,
        "revoked: the rule is out of the policy and the log, and out of force now\n",
    )
}

/// Secret text that is wiped when it is dropped, whichever way the function leaves (R-28).
struct Wiping(String);

impl Drop for Wiping {
    fn drop(&mut self) {
        wipe_string(std::mem::take(&mut self.0));
    }
}

/// The text a pipe carries to the daemon: each line of `lines`, wiped here once written or when
/// the write fails.
fn secrets_pipe(lines: &[Wiping]) -> Result<std::os::fd::OwnedFd, CliError> {
    let (read_end, write_end) =
        rustix::pipe::pipe().map_err(|e| CliError::Failed(format!("pipe: {e}")))?;
    let mut writer = File::from(write_end);
    let mut failed = None;
    for line in lines {
        if failed.is_none() {
            failed = writer
                .write_all(line.0.as_bytes())
                .and_then(|()| writer.write_all(b"\n"))
                .err();
        }
    }
    failed.map_or(Ok(read_end), |e| Err(io_failed("the secrets pipe", &e)))
}

/// A line of text for the user to answer, or an error that says there was no input.
fn ask_line(prompt: &str) -> Result<String, CliError> {
    secret_input::prompt(prompt).map_err(|e| CliError::Failed(format!("no input: {e:?}")))
}

/// As [`ask_line`], for a secret: the answer is wiped on every path.
fn ask_secret(prompt: &str) -> Result<Wiping, CliError> {
    ask_line(prompt).map(Wiping)
}

/// Sends a protected TPM request: the presence pipe first (none for polkit), then the secrets.
fn tpm_call(
    client: &mut Client,
    request: &Request,
    secrets: Option<&std::os::fd::OwnedFd>,
) -> Result<Answer, CliError> {
    let presence = if matches!(
        request,
        Request::TpmEnrol { polkit: false, .. } | Request::TpmReseal { polkit: false, .. }
    ) {
        Some(credential_pipe(
            "Passphrase (shown as the proof that you are here): ",
        )?)
    } else {
        None
    };
    let fds: Vec<_> = presence.iter().chain(secrets).map(AsFd::as_fd).collect();
    call(client, request, &fds)
}

/// The destinations in use, one line each: the ID, the format and the host.
fn notify_list(client: &mut Client, out: &mut dyn Write) -> Result<(), CliError> {
    let a = call(client, &Request::NotifyList, &[])?;
    if flag(&a, "unusable") {
        say(
            out,
            "the list in the vault's folder is not the one the log names, so no destination is in use; `crypthix notify add` starts a new one\n",
        )?;
    }
    if number(&a, "count") == 0 {
        return say(out, "no destinations: no alert leaves the machine\n");
    }
    say(out, text(&a, "lines"))
}

/// The host of an `https` URL as it is shown before the daemon has checked the URL: only what
/// follows any `user@` (user information is a secret and is never printed) and only if it is
/// made of host characters, else `?`, so a URL that the daemon will refuse prints nothing odd.
fn shown_host(url: &str) -> String {
    let host = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .and_then(|authority| authority.rsplit('@').next())
        .unwrap_or("?");
    let plain = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    if plain {
        host.to_owned()
    } else {
        "?".to_owned()
    }
}

/// The most bytes of the URL read from standard input: the daemon's own limit is lower.
const MAX_STDIN_URL: u64 = 4096;

/// Adds a destination. The URL may be a secret (a chat's webhook is), so `-` reads it from
/// standard input and it is never printed back; the host is, so the user sees where the alerts
/// will go before the passphrase is asked for.
fn notify_add(
    client: &mut Client,
    format: &str,
    url: Option<&str>,
    polkit: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    notify_add_from(
        client,
        format,
        url,
        polkit,
        &mut std::io::stdin().lock(),
        out,
    )
}

/// As [`notify_add`], reading a URL that was not given from `input`.
fn notify_add_from(
    client: &mut Client,
    format: &str,
    url: Option<&str>,
    polkit: bool,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let url = if let Some(url) = url {
        url.to_owned()
    } else {
        let mut line = String::new();
        Read::take(&mut *input, MAX_STDIN_URL)
            .read_line(&mut line)
            .map_err(|e| io_failed("standard input", &e))?;
        line.trim_end_matches(['\n', '\r']).to_owned()
    };
    if url.is_empty() {
        return Err(CliError::Usage(
            "the URL is empty: give it, or pipe it in with `-`".to_owned(),
        ));
    }
    let host = shown_host(&url);
    say(
        out,
        &format!(
            "Alerts about this vault, with the names of programs and counts and nothing from inside the vault, will be sent to {host} as {format}.\n"
        ),
    )?;
    let request = Request::NotifyAdd {
        format: format.to_owned(),
        url,
        polkit,
    };
    let (a, key) = with_key_pipe(client, &request)?;
    if flag(&a, "started_empty") {
        say(
            out,
            "the old list was not the one the log names, so it is gone and this is the only destination\n",
        )?;
    }
    say(
        out,
        &format!(
            "added: destination {} ({} in all) and the change is in the log; `crypthix notify test` sends a test notice\n",
            text(&a, "id"),
            number(&a, "count")
        ),
    )?;
    if key.0.is_empty() {
        return say(
            out,
            &format!(
                "the signing key could not be shown now; `crypthix notify key {}` shows it with presence\n",
                text(&a, "id")
            ),
        );
    }
    show_key(&key, out)
}

/// The most bytes read back as a key: 64 digits and a newline, and one more to see that an
/// answer is too long.
const KEY_BYTES: u64 = 66;

/// Sends a request that carries a pipe for a destination's key (K-1): the presence pipe first
/// unless polkit, then the write end of a pipe the daemon writes the key to. The key is read
/// here into text that is wiped when it is dropped; an answer that does not hold a key (the
/// daemon could not write it) gives an empty one.
fn with_key_pipe(client: &mut Client, request: &Request) -> Result<(Answer, Wiping), CliError> {
    let presence = if request.descriptors() == 2 {
        Some(credential_pipe("Passphrase: ")?)
    } else {
        None
    };
    let (read_end, write_end) =
        rustix::pipe::pipe().map_err(|e| CliError::Failed(format!("pipe: {e}")))?;
    let fds: Vec<_> = presence
        .iter()
        .map(AsFd::as_fd)
        .chain(std::iter::once(write_end.as_fd()))
        .collect();
    let answer = call(client, request, &fds);
    // The daemon's copy is closed when it is done, and this one now, so the read ends.
    drop(write_end);
    let answer = answer?;
    let mut key = Wiping(String::new());
    Read::take(File::from(read_end), KEY_BYTES)
        .read_to_string(&mut key.0)
        .map_err(|e| io_failed("the key's pipe", &e))?;
    let digits = key.0.strip_suffix('\n').unwrap_or("");
    if digits.len() != 64
        || !digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        key.0.clear();
    }
    Ok((answer, key))
}

/// Prints a destination's signing key and how a receiver uses it. The key is written on its own,
/// never inside a longer text, so no copy of it is made here, and the caller's text is wiped when
/// it is dropped.
fn show_key(key: &Wiping, out: &mut dyn Write) -> Result<(), CliError> {
    say(
        out,
        "signing key (64 hex digits, the 32 bytes of an HMAC-SHA-256 key; anyone who has it can forge notices, so keep it where only the receiver reads it):\n",
    )?;
    out.write_all(key.0.as_bytes())
        .map_err(|e| io_failed("the output", &e))?;
    say(
        out,
        "a receiver checks a notice by computing HMAC-SHA-256 over `<X-CryptHix-Id>.<X-CryptHix-Timestamp>.<raw body>` with these bytes, comparing the hex with X-CryptHix-Signature (`v1=<hex>`) in constant time, refusing a timestamp more than 300 seconds from its clock and an id it has seen already (docs/threat-model.md, R-149)\n",
    )
}

fn tpm_status(client: &mut Client, out: &mut dyn Write) -> Result<(), CliError> {
    let a = call(client, &Request::TpmStatus, &[])?;
    say(
        out,
        &format!(
            "TPM in the daemon: {}\n",
            if flag(&a, "tpm_device") {
                "yes"
            } else {
                "no (the daemon was not started with --tpm-device, or the chip did not answer)"
            }
        ),
    )?;
    if !flag(&a, "tpm_enrolled") {
        return say(out, "TPM slot: none\n");
    }
    say(
        out,
        &format!(
            "TPM slot: yes\nPIN: {}\nPCRs: {}\nboot states signed: {}\n",
            if flag(&a, "tpm_pin") {
                "yes (the chip counts wrong tries and locks)"
            } else {
                "no (the TPM alone opens the vault, also for every program of yours)"
            },
            text(&a, "tpm_pcrs"),
            number(&a, "tpm_states")
        ),
    )
}

/// What the PCRs stand for and what a lockout means, said before a PIN or a consent is asked
/// (R-136, R-137).
const TPM_EXPLAINED: &str = "The vault's key will be sealed in the TPM to this boot's state (PCR 7: Secure Boot\n\
policy; PCR 4: the boot loader). A changed boot loader or Secure Boot setting means the TPM\n\
refuses until you sign the new state with `crypthix tpm reseal` (before the change) or enrol\n\
again; the passphrase and the recovery text always work. A PIN is counted by the chip: after\n\
a few wrong tries it locks for a while, and only the passphrase and the recovery text open\n\
the vault meanwhile.\n";

fn tpm_enrol(
    client: &mut Client,
    (pcrs, pin, single_factor, polkit): (&[u8], bool, bool, bool),
    out: &mut dyn Write,
) -> Result<(), CliError> {
    say(out, TPM_EXPLAINED)?;
    let consent = if pin {
        false
    } else if single_factor {
        true
    } else {
        say(
            out,
            "With no PIN the TPM alone opens the vault, on this boot state and with no secret and no\n\
question: anyone who boots this machine in this state can unlock it, and so can every program\n\
that runs as you, at any time, also right after `crypthix lock` or a sleep (the lock then\n\
protects nothing against such a program). A PIN closes that.\n",
        )?;
        let answer = ask_line("Type `single factor` to agree, anything else to stop: ")?;
        let agreed = answer.trim() == "single factor";
        wipe_string(answer);
        if !agreed {
            return Err(CliError::Usage(
                "not agreed: use --pin to add a PIN, or agree to the TPM alone".to_owned(),
            ));
        }
        true
    };
    say(
        out,
        "Type the recovery text from your printed sheet. The TPM slot is made only when it matches.\n",
    )?;
    let mut lines = vec![ask_secret("Recovery text: ")?];
    if pin {
        let first = ask_secret("New TPM PIN: ")?;
        let again = ask_secret("TPM PIN again: ")?;
        if first.0 != again.0 {
            return Err(CliError::Usage("the two PINs differ".to_owned()));
        }
        lines.push(first);
    }
    let secrets = secrets_pipe(&lines)?;
    tpm_call(
        client,
        &Request::TpmEnrol {
            pcrs: pcrs.to_vec(),
            pin,
            consent,
            polkit,
        },
        Some(&secrets),
    )?;
    say(
        out,
        "enrolled: the TPM slot is made and the change is in the log; `crypthix unlock` tries the TPM first\n",
    )
}

fn tpm_reseal(
    client: &mut Client,
    states: &[Vec<[u8; 32]>],
    pin: bool,
    polkit: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let secrets = if pin {
        Some(secrets_pipe(&[ask_secret("TPM PIN: ")?])?)
    } else {
        None
    };
    tpm_call(
        client,
        &Request::TpmReseal {
            states: states.to_vec(),
            pin,
            polkit,
        },
        secrets.as_ref(),
    )?;
    say(
        out,
        "resealed: the slot is signed for the states given and the change is in the log\n",
    )
}

/// Unlocks through the TPM slot when one is enrolled, and says nothing when there is none. A TPM
/// that fails (a lockout, a cleared chip, a boot nobody signed) is said, and the caller asks for
/// the passphrase (T-51).
fn unlock_with_tpm(
    client: &mut Client,
    global: &Global,
    out: &mut dyn Write,
) -> Result<Option<Answer>, CliError> {
    // The recovery text is asked for by name: the TPM is not tried then.
    if global.recovery {
        return Ok(None);
    }
    let mut pin = None;
    loop {
        let request = Request::UnlockTpm { pin: pin.is_some() };
        let fds: Vec<_> = pin.iter().map(AsFd::as_fd).collect();
        let answer = client
            .call(&request, &fds)
            .map_err(|e| io_failed("the daemon", &e))?;
        if answer.ok {
            return Ok(Some(answer));
        }
        // The code decides, never the text: the text is for the user and may be reworded.
        let code = answer.code.parse::<ErrorCode>();
        if code == Ok(ErrorCode::NoTpm) {
            return Ok(None);
        }
        if code == Ok(ErrorCode::TpmPin) && pin.is_none() {
            pin = Some(secrets_pipe(&[ask_secret("TPM PIN: ")?])?);
            continue;
        }
        say(
            out,
            &format!(
                "the TPM did not unlock ({}): the passphrase is asked for instead\n",
                answer.message
            ),
        )?;
        return Ok(None);
    }
}

fn unlock(client: &mut Client, global: &Global, out: &mut dyn Write) -> Result<(), CliError> {
    if let Some(answer) = unlock_with_tpm(client, global, out)? {
        return say(
            out,
            &format!(
                "unlocked vault {} at root {} through the TPM\n",
                text(&answer, "vault"),
                number(&answer, "root")
            ),
        );
    }
    let prompt = if global.recovery {
        "Recovery text: "
    } else {
        "Passphrase: "
    };
    let read_end = credential_pipe(prompt)?;
    let answer = call(
        client,
        &Request::Unlock {
            recovery: global.recovery,
        },
        &[read_end.as_fd()],
    )?;
    say(
        out,
        &format!(
            "unlocked vault {} at root {}\n",
            text(&answer, "vault"),
            number(&answer, "root")
        ),
    )
}

fn put(
    client: &mut Client,
    source: &Path,
    path: &str,
    secret: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    // `O_NONBLOCK` so that a FIFO or a device is looked at and refused rather than waited for.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(rustix::fs::OFlags::NONBLOCK.bits()).unwrap_or(0))
        .open(source)
        .map_err(|e| io_failed("opening the source file", &e))?;
    if !file
        .metadata()
        .map_err(|e| io_failed("the source file", &e))?
        .is_file()
    {
        return Err(CliError::Usage(
            "the source is not a regular file".to_owned(),
        ));
    }
    let answer = call(
        client,
        &Request::Put {
            path: path.to_owned(),
            secret,
        },
        &[file.as_fd()],
    )?;
    say(
        out,
        &format!(
            "committed root {} (with {} file{} in the commit)\n",
            number(&answer, "root"),
            number(&answer, "group"),
            if number(&answer, "group") == 1 {
                ""
            } else {
                "s"
            }
        ),
    )
}

fn get(
    client: &mut Client,
    path: &str,
    target: &Path,
    force: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    if target.exists() && !force {
        return Err(CliError::Failed(
            "the target exists; use --force to replace it".to_owned(),
        ));
    }
    let (parent, tmp) = temporary_path(target)?;
    // The daemon writes the plaintext here before the plaintext MAC is checked: whatever ends the
    // command before the file is placed removes it.
    let mut temporary = TemporaryFile {
        path: &tmp,
        placed: false,
    };
    let result = (|| {
        let sink = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| io_failed("creating the temporary file", &e))?;
        let answer = call(
            client,
            &Request::Get {
                path: path.to_owned(),
            },
            &[sink.as_fd()],
        )?;
        sink.sync_all()
            .map_err(|e| io_failed("syncing the file", &e))?;
        drop(sink);
        place_file(&tmp, target, &parent, force)?;
        Ok::<u64, CliError>(number(&answer, "bytes"))
    })();
    temporary.placed = result.is_ok();
    drop(temporary);
    say(out, &format!("wrote {} bytes\n", result?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(input: &[u8]) -> (bool, String) {
        let mut out = Vec::new();
        let yes = confirm_from(&mut &input[..], &mut out, Decision::Always).expect("read");
        (yes, String::from_utf8(out).expect("text"))
    }

    #[test]
    fn only_y_or_yes_confirms_an_answer_and_anything_else_or_nothing_does_not() {
        for yes in [&b"y\n"[..], b"yes\n", b"  y \n", b"y"] {
            assert!(asked(yes).0, "{yes:?}");
        }
        for no in [
            &b"\n"[..],
            b"",
            b"n\n",
            b"Y\n",
            b"yess\n",
            b"yes please\n",
            &[b'y'; 64][..],
        ] {
            assert!(!asked(no).0, "{no:?}");
        }
        assert!(asked(b"y\n").1.contains("answer always for the line above"));
    }

    /// A daemon that answers each rollback request with the next scripted answer and keeps the
    /// requests it was sent.
    fn fake_daemon(
        name: &str,
        attribution: &'static str,
        changes: u64,
        calls: usize,
    ) -> (Client, std::thread::JoinHandle<Vec<Request>>) {
        use crypthix_api::fds::{recv_frame, send_frame};
        use crypthix_api::request::{Field, MAX_ANSWER, ok_response, parse_request};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("the workspace root")
            .join(format!("target/tmp-tests/rb-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut seen = Vec::new();
            for _ in 0..calls {
                let Ok((body, _)) = recv_frame(&stream, MAX_ANSWER, 1) else {
                    break;
                };
                let (id, request) = parse_request(&body).expect("parses");
                let dry = matches!(
                    request,
                    Request::Rollback {
                        mode: RollbackMode::DryRun,
                        ..
                    }
                );
                seen.push(request);
                let answer = ok_response(
                    id,
                    &[
                        ("dry_run", Field::Bool(dry)),
                        ("snapshot", Field::Int(7)),
                        ("first_anomaly", Field::Int(100)),
                        ("changes", Field::Int(changes)),
                        ("collisions", Field::Int(0)),
                        ("kept_clean", Field::Int(0)),
                        ("unattributed", Field::Int(0)),
                        ("canaries", Field::Int(0)),
                        ("flagged", Field::Int(0)),
                        ("attribution", Field::Str(attribution.to_owned())),
                        ("root", Field::Int(if dry { 0 } else { 12 })),
                        ("pinned", Field::Int(0)),
                        ("text", Field::Str("restore a\n".to_owned())),
                    ],
                );
                send_frame(&stream, &answer, &[]).expect("answer");
            }
            seen
        });
        (Client::connect(&path).expect("connects"), server)
    }

    /// A daemon that answers one status with `fields`.
    fn status_daemon(
        name: &str,
        fields: Vec<(&'static str, crypthix_api::request::Field)>,
    ) -> (Client, std::thread::JoinHandle<()>) {
        use crypthix_api::fds::{recv_frame, send_frame};
        use crypthix_api::request::{MAX_ANSWER, ok_response, parse_request};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("the workspace root")
            .join(format!("target/tmp-tests/st-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let (body, _) = recv_frame(&stream, MAX_ANSWER, 1).expect("asked");
            let (id, _) = parse_request(&body).expect("parses");
            send_frame(&stream, &ok_response(id, &fields), &[]).expect("answer");
        });
        (Client::connect(&path).expect("connects"), server)
    }

    /// A daemon that answers each request with the next scripted answer and keeps the requests;
    /// a request that carries a pipe for a key (a notice destination's) gets `key` written to its last descriptor, as the daemon writes it.
    fn script_daemon(
        name: &str,
        answers: Vec<Vec<(&'static str, crypthix_api::request::Field)>>,
        key: Option<&'static str>,
    ) -> (Client, std::thread::JoinHandle<Vec<Request>>) {
        use crypthix_api::fds::{MAX_REQUEST_FDS, recv_frame, send_frame};
        use crypthix_api::request::{MAX_ANSWER, ok_response, parse_request};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("the workspace root")
            .join(format!("target/tmp-tests/sc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut seen = Vec::new();
            for fields in answers {
                let Ok((body, mut fds)) = recv_frame(&stream, MAX_ANSWER, MAX_REQUEST_FDS) else {
                    break;
                };
                let (id, request) = parse_request(&body).expect("parses");
                assert_eq!(fds.len(), request.descriptors(), "{request:?}");
                if let (Some(key), Some(sink)) = (key, fds.pop())
                    && matches!(
                        request,
                        Request::NotifyAdd { .. } | Request::NotifyKey { .. }
                    )
                {
                    Write::write_all(&mut File::from(sink), key.as_bytes()).expect("key");
                }
                seen.push(request);
                send_frame(&stream, &ok_response(id, &fields), &[]).expect("answer");
            }
            seen
        });
        (Client::connect(&path).expect("connects"), server)
    }

    fn run_notify(
        name: &str,
        command: &Command,
        input: &[u8],
        answers: Vec<Vec<(&'static str, crypthix_api::request::Field)>>,
    ) -> (Result<(), CliError>, String, Vec<Request>) {
        run_notify_with_key(name, command, input, answers, None)
    }

    fn run_notify_with_key(
        name: &str,
        command: &Command,
        input: &[u8],
        answers: Vec<Vec<(&'static str, crypthix_api::request::Field)>>,
        key: Option<&'static str>,
    ) -> (Result<(), CliError>, String, Vec<Request>) {
        let (mut client, server) = script_daemon(name, answers, key);
        let mut out = Vec::new();
        let result = match command {
            Command::NotifyAdd {
                format,
                url,
                polkit,
            } => {
                let mut input = input;
                notify_add_from(
                    &mut client,
                    format,
                    url.as_deref(),
                    *polkit,
                    &mut input,
                    &mut out,
                )
            }
            other => {
                let global = Global {
                    store: PathBuf::new(),
                    vault: None,
                    retrust: false,
                    recovery: false,
                    socket: None,
                    direct: false,
                };
                run(&mut client, &global, other, &mut out)
            }
        };
        drop(client);
        let seen = server.join().expect("server");
        (result, String::from_utf8(out).expect("text"), seen)
    }

    #[test]
    fn notify_add_shows_the_host_never_the_user_information_or_the_path_and_sends_the_url_whole() {
        use crypthix_api::request::Field;
        let add = |url: &str| Command::NotifyAdd {
            format: "slack".to_owned(),
            url: Some(url.to_owned()),
            polkit: true,
        };
        let answer = vec![
            ("id", Field::Str("ab".repeat(16))),
            ("count", Field::Int(2)),
        ];
        let (result, text, seen) = run_notify(
            "add-arg",
            &add("https://hooks.example.com/services/T000/SECRET"),
            b"",
            vec![answer.clone()],
        );
        result.expect("added");
        assert!(
            text.contains("sent to hooks.example.com as slack"),
            "{text}"
        );
        assert!(
            !text.contains("SECRET") && !text.contains("services"),
            "{text}"
        );
        assert!(text.contains(&format!(
            "added: destination {} (2 in all)",
            "ab".repeat(16)
        )));
        assert_eq!(
            seen,
            vec![Request::NotifyAdd {
                format: "slack".to_owned(),
                url: "https://hooks.example.com/services/T000/SECRET".to_owned(),
                polkit: true,
            }]
        );
        // User information is never printed, though the daemon will refuse the URL after.
        let (_, text, _) = run_notify(
            "add-userinfo",
            &add("https://user:pw@hooks.example.com/x"),
            b"",
            vec![answer.clone()],
        );
        assert!(!text.contains("user") && !text.contains("pw@"), "{text}");
        assert!(text.contains("sent to hooks.example.com"), "{text}");
        // A host with a control character or a space prints a question mark.
        let (_, text, _) = run_notify(
            "add-odd",
            &add("https://exa mple\u{1b}[2J.com/x"),
            b"",
            vec![answer.clone()],
        );
        assert!(
            text.contains("sent to ? as slack") && !text.contains('\u{1b}'),
            "{text:?}"
        );
        let (_, text, _) = run_notify("add-http", &add("http://example.com/x"), b"", vec![answer]);
        assert!(text.contains("sent to ? as slack"), "{text}");
    }

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn notify_add_and_notify_key_print_the_key_once_with_the_way_to_check_a_notice() {
        use crypthix_api::request::Field;
        let add = Command::NotifyAdd {
            format: "generic".to_owned(),
            url: Some("https://siem.example.com/in?token=T".to_owned()),
            polkit: true,
        };
        let answer = vec![
            ("id", Field::Str("ab".repeat(16))),
            ("count", Field::Int(1)),
            ("key_shown", Field::Bool(true)),
        ];
        let text_of = |key: &'static str| format!("{key}\n").leak() as &'static str;
        let (result, text, _) = run_notify_with_key(
            "key-add",
            &add,
            b"",
            vec![answer.clone()],
            Some(text_of(KEY)),
        );
        result.expect("added");
        assert_eq!(
            text.matches(KEY).count(),
            1,
            "the key is printed once: {text}"
        );
        assert!(
            text.contains("X-CryptHix-Signature") && text.contains("300 seconds"),
            "{text}"
        );
        assert!(!text.contains("token"), "{text}");
        // No key written: the add still stands and says how to get the key.
        let (result, text, _) =
            run_notify_with_key("key-none", &add, b"", vec![answer.clone()], None);
        result.expect("added");
        assert!(text.contains("notify key abab"), "{text}");
        // A key of another shape is never printed.
        let (_, text, _) =
            run_notify_with_key("key-odd", &add, b"", vec![answer], Some("not a key\n"));
        assert!(!text.contains("not a key"), "{text}");
        assert!(text.contains("notify key abab"), "{text}");

        let id = [0xab_u8; 16];
        let show = Command::NotifyKey { id, polkit: true };
        let (result, text, seen) = run_notify_with_key(
            "key-show",
            &show,
            b"",
            vec![vec![("id", Field::Str("ab".repeat(16)))]],
            Some(text_of(KEY)),
        );
        result.expect("shown");
        assert_eq!(text.matches(KEY).count(), 1, "{text}");
        assert_eq!(seen, vec![Request::NotifyKey { id, polkit: true }]);
        let (result, _, _) = run_notify_with_key(
            "key-show-empty",
            &show,
            b"",
            vec![vec![("id", Field::Str("ab".repeat(16)))]],
            None,
        );
        assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
    }

    #[test]
    fn notify_add_reads_the_url_from_standard_input_for_a_dash_and_refuses_an_empty_one() {
        use crypthix_api::request::Field;
        let dash = Command::NotifyAdd {
            format: "generic".to_owned(),
            url: None,
            polkit: true,
        };
        let answer = vec![
            ("id", Field::Str("cd".repeat(16))),
            ("count", Field::Int(1)),
            ("started_empty", Field::Bool(true)),
        ];
        let (result, text, seen) = run_notify(
            "add-stdin",
            &dash,
            b"https://siem.example.com/in?token=T\n",
            vec![answer],
        );
        result.expect("added");
        assert_eq!(
            seen,
            vec![Request::NotifyAdd {
                format: "generic".to_owned(),
                url: "https://siem.example.com/in?token=T".to_owned(),
                polkit: true,
            }],
            "the line without its newline is the URL"
        );
        assert!(
            !text.contains("token"),
            "the URL is never printed back: {text}"
        );
        assert!(
            text.contains("the old list was not the one the log names"),
            "{text}"
        );
        let (result, text, seen) = run_notify("add-empty", &dash, b"\n", Vec::new());
        assert!(matches!(result, Err(CliError::Usage(_))), "{result:?}");
        assert!(
            seen.is_empty() && text.is_empty(),
            "nothing is asked or said: {text}"
        );
        let (result, _, seen) = run_notify("add-eof", &dash, b"", Vec::new());
        assert!(matches!(result, Err(CliError::Usage(_))));
        assert_eq!(seen.len(), 0, "nothing is asked");
    }

    #[test]
    fn notify_list_says_none_unusable_or_the_lines_and_remove_and_test_say_what_happened() {
        use crypthix_api::request::Field;
        let list = Command::NotifyList;
        let (result, text, seen) = run_notify(
            "list-none",
            &list,
            b"",
            vec![vec![
                ("count", Field::Int(0)),
                ("lines", Field::Str(String::new())),
            ]],
        );
        result.expect("lists");
        assert_eq!(seen, vec![Request::NotifyList]);
        assert!(
            text.contains("no destinations: no alert leaves the machine"),
            "{text}"
        );
        let (_, text, _) = run_notify(
            "list-unusable",
            &list,
            b"",
            vec![vec![
                ("count", Field::Int(0)),
                ("unusable", Field::Bool(true)),
                ("lines", Field::Str(String::new())),
            ]],
        );
        assert!(text.contains("not the one the log names"), "{text}");
        assert!(text.contains("no destinations"), "{text}");
        let (_, text, _) = run_notify(
            "list-one",
            &list,
            b"",
            vec![vec![
                ("count", Field::Int(1)),
                (
                    "lines",
                    Field::Str("abcd generic hooks.example.com\n".to_owned()),
                ),
            ]],
        );
        assert_eq!(text, "abcd generic hooks.example.com\n");
        let id = [7_u8; 16];
        let remove = Command::NotifyRemove { id, polkit: true };
        let (result, text, seen) = run_notify("remove", &remove, b"", vec![vec![]]);
        result.expect("removed");
        assert_eq!(seen, vec![Request::NotifyRemove { id, polkit: true }]);
        assert!(
            text.starts_with("removed: the destination gets no more alerts"),
            "{text}"
        );
        let probe = Command::NotifyTest { id: Some(id) };
        let (result, text, seen) =
            run_notify("probe", &probe, b"", vec![vec![("queued", Field::Int(1))]]);
        result.expect("tested");
        assert_eq!(seen, vec![Request::NotifyTest { id: Some(id) }]);
        assert!(text.contains("queued 1 test notice(s)"), "{text}");
    }

    /// M4: the `notices:` line is the daemon's text as it is, and only a user with destinations
    /// has one.
    #[test]
    fn the_status_shows_the_notices_line_with_what_was_dropped_and_none_without_destinations() {
        use crypthix_api::request::Field;
        let base = |extra: Option<&str>| {
            let mut fields = vec![
                ("unlocked", Field::Bool(true)),
                ("vault", Field::Str("v".to_owned())),
            ];
            if let Some(what) = extra {
                fields.push(("notify", Field::Str(what.to_owned())));
            }
            fields
        };
        let what = "1 destination, 7 notices dropped before they were sent, 2 waiting";
        let (mut client, server) = status_daemon("with", base(Some(what)));
        let mut out = Vec::new();
        let _ = status(&mut client, &mut out);
        server.join().expect("server");
        let text = String::from_utf8(out).expect("text");
        assert!(text.contains(&format!("notices: {what}\n")), "{text}");
        let (mut client, server) = status_daemon("without", base(None));
        let mut out = Vec::new();
        let _ = status(&mut client, &mut out);
        server.join().expect("server");
        let text = String::from_utf8(out).expect("text");
        assert!(!text.contains("notices:"), "{text}");
    }

    #[test]
    fn a_real_rollback_shows_the_dry_run_first_and_asks_for_presence_for_that_snapshot_only_after_a_y()
     {
        let (mut client, server) = fake_daemon("yes", "complete", 2, 2);
        let mut out = Vec::new();
        rollback(
            &mut client,
            &mut &b"y\n"[..],
            (None, RollbackScope::Affected, RollbackMode::Polkit),
            &mut out,
        )
        .expect("rolls back");
        let seen = server.join().expect("server");
        assert_eq!(seen.len(), 2);
        assert!(matches!(
            seen[0],
            Request::Rollback {
                mode: RollbackMode::DryRun,
                snapshot: None,
                ..
            }
        ));
        assert!(matches!(
            seen[1],
            Request::Rollback {
                mode: RollbackMode::Polkit,
                snapshot: Some(7),
                ..
            }
        ));
        let text = String::from_utf8(out).expect("text");
        assert!(text.contains("dry run, nothing was changed"), "{text}");
        assert!(text.contains("Type y to confirm"), "{text}");
        assert!(text.contains("rolled back to snapshot 7"), "{text}");
    }

    #[test]
    fn a_real_rollback_without_a_y_asks_for_no_presence_and_changes_nothing() {
        for input in [&b"n\n"[..], b"", b"yes please\n"] {
            let (mut client, server) = fake_daemon("no", "complete", 2, 1);
            let mut out = Vec::new();
            let mut input = input;
            rollback(
                &mut client,
                &mut input,
                (None, RollbackScope::Vault, RollbackMode::Polkit),
                &mut out,
            )
            .expect("answers");
            assert_eq!(server.join().expect("server").len(), 1, "only the dry run");
            assert!(
                String::from_utf8(out)
                    .expect("text")
                    .ends_with("nothing was changed\n")
            );
        }
    }

    #[test]
    fn a_dry_run_never_asks_and_a_plan_with_no_change_asks_for_no_presence() {
        let (mut client, server) = fake_daemon("dry", "complete", 2, 1);
        let mut out = Vec::new();
        rollback(
            &mut client,
            &mut &b"y\n"[..],
            (None, RollbackScope::Affected, RollbackMode::DryRun),
            &mut out,
        )
        .expect("lists");
        assert_eq!(server.join().expect("server").len(), 1);
        assert!(!String::from_utf8(out).expect("text").contains("Type y"));
        let (mut client, server) = fake_daemon("idle", "complete", 0, 1);
        let mut out = Vec::new();
        rollback(
            &mut client,
            &mut &b"y\n"[..],
            (None, RollbackScope::Affected, RollbackMode::Polkit),
            &mut out,
        )
        .expect("answers");
        assert_eq!(server.join().expect("server").len(), 1);
        assert!(
            String::from_utf8(out)
                .expect("text")
                .contains("no rollback was made")
        );
    }

    #[test]
    fn an_attribution_word_this_command_does_not_know_is_an_error_and_not_a_guess() {
        let (mut client, server) = fake_daemon("word", "mostly", 2, 1);
        let mut out = Vec::new();
        let error = rollback(
            &mut client,
            &mut &b"y\n"[..],
            (None, RollbackScope::Affected, RollbackMode::DryRun),
            &mut out,
        )
        .expect_err("refused");
        assert!(error.to_string().contains("does not understand"), "{error}");
        server.join().expect("server");
    }

    /// A daemon that answers an incident view with `open` or closed and any other request with a
    /// rollback plan, and keeps what it was sent.
    fn incident_daemon(
        name: &str,
        open: bool,
        calls: usize,
    ) -> (Client, std::thread::JoinHandle<Vec<Request>>) {
        use crypthix_api::fds::{recv_frame, send_frame};
        use crypthix_api::request::{Field, MAX_ANSWER, ok_response, parse_request};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("the workspace root")
            .join(format!("target/tmp-tests/in-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut seen = Vec::new();
            for _ in 0..calls {
                let Ok((body, _)) = recv_frame(&stream, MAX_ANSWER, 1) else {
                    break;
                };
                let (id, request) = parse_request(&body).expect("parses");
                let answer = if matches!(request, Request::IncidentShow { .. }) {
                    ok_response(
                        id,
                        &[
                            ("incident", Field::Int(40)),
                            ("open", Field::Bool(open)),
                            ("program", Field::Str("ab".repeat(32))),
                            ("clean", Field::Int(7)),
                            ("pinned", Field::Int(0)),
                            ("actions", Field::Int(0)),
                            ("text", Field::Str("40: open\n".to_owned())),
                        ],
                    )
                } else {
                    ok_response(
                        id,
                        &[
                            ("dry_run", Field::Bool(true)),
                            ("snapshot", Field::Int(7)),
                            ("first_anomaly", Field::Int(100)),
                            ("changes", Field::Int(1)),
                            ("collisions", Field::Int(0)),
                            ("kept_clean", Field::Int(0)),
                            ("unattributed", Field::Int(0)),
                            ("canaries", Field::Int(0)),
                            ("flagged", Field::Int(0)),
                            ("attribution", Field::Str("complete".to_owned())),
                            ("root", Field::Int(0)),
                            ("pinned", Field::Int(0)),
                            ("text", Field::Str("restore a\n".to_owned())),
                        ],
                    )
                };
                seen.push(request);
                send_frame(&stream, &answer, &[]).expect("answer");
            }
            seen
        });
        (Client::connect(&path).expect("connects"), server)
    }

    #[test]
    fn an_incident_rollback_names_the_incidents_program_and_asks_nothing_for_a_dry_run() {
        use crate::args::IncidentCommand;
        let (mut client, server) = incident_daemon("dry", true, 2);
        let mut out = Vec::new();
        incident(
            &mut client,
            IncidentCommand::Rollback {
                id: 40,
                scope: RollbackScope::Affected,
                mode: RollbackMode::DryRun,
            },
            &mut out,
        )
        .expect("plans");
        let seen = server.join().expect("server");
        assert_eq!(seen[0], Request::IncidentShow { incident: 40 });
        assert_eq!(
            seen[1],
            Request::Rollback {
                offender: Some([0xab; 32]),
                scope: RollbackScope::Affected,
                mode: RollbackMode::DryRun,
                snapshot: None,
            }
        );
        assert!(
            String::from_utf8(out)
                .expect("text")
                .contains("clean snapshot is 7")
        );
    }

    #[test]
    fn an_action_for_a_closed_incident_is_refused_before_any_request_that_asks_for_presence() {
        use crate::args::IncidentCommand as I;
        for action in [
            I::Rollback {
                id: 40,
                scope: RollbackScope::Affected,
                mode: RollbackMode::Polkit,
            },
            I::Rotate {
                id: 40,
                polkit: false,
            },
            I::Revoke {
                id: 40,
                polkit: true,
            },
            I::Unfreeze {
                id: 40,
                polkit: true,
                vault: false,
            },
        ] {
            let (mut client, server) = incident_daemon("closed", false, 1);
            let mut out = Vec::new();
            let error = incident(&mut client, action, &mut out).expect_err("refused");
            assert!(error.to_string().contains("is closed"), "{error}");
            let seen = server.join().expect("server");
            assert_eq!(
                seen,
                vec![Request::IncidentShow { incident: 40 }],
                "{action:?}: only the view was asked"
            );
        }
    }
}

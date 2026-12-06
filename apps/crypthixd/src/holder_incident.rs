//! The incident workflow in the key holder (A15): the list and the view are reads of the signed
//! log, and closing an incident is a protected action that shows presence through the gate of
//! A14, then writes the report in one commit with the release of the holds. Nothing here makes
//! a program, a decider or a caller able to name an incident: only the log opens one, and an
//! incident the log does not show open is refused before presence is asked.

use std::fmt::Write as _;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use crypthix_api::internal::{HolderReply, MAX_TEXT};
use crypthix_api::presence::PolkitSubject;
use crypthix_api::request::{ErrorCode, Field, hash_hex};
use crypthix_guard::incident::MAX_TIMELINE;
use crypthix_log::{
    DenySummary, KIND_GUARD_ALERT, OP_RESPONSE_REVOKE, OP_RESPONSE_ROTATE, Trigger, action_words,
};
use crypthix_vault::held::Summary;
use crypthix_vault::incident::{IncidentDetail, IncidentInfo};
use crypthix_vault::snapshot::Response;

use crate::approve::withdraw_on_emergency;
use crate::holder::{
    Duty, Secret, fail, field, from_vault_error, now, set_summary, show_presence, success,
    tagged_hash, unusable, with_vault,
};
use crate::holder_admin::VaultLedger;
use crypthix_fs::vault_backend::SharedVault;

/// What an incident request asks the owner thread to do.
pub(crate) enum IncidentCmd {
    List(Sender<HolderReply>),
    Show {
        incident: u64,
        reply: Sender<HolderReply>,
    },
    Act(ActCmd),
}

/// What a protected incident request does once presence is shown.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Act {
    /// Writes the report and frees the holds.
    Close,
    /// Rotates the vault key and logs it as the incident's response.
    Rotate,
    /// Takes back the standing approvals of the incident's program.
    Revoke,
}

/// A protected act with the presence that goes with it: the passphrase from a pipe or polkit.
pub(crate) struct ActCmd {
    pub(crate) act: Act,
    pub(crate) uid: u32,
    pub(crate) now_ms: u64,
    pub(crate) incident: u64,
    pub(crate) polkit: Option<PolkitSubject>,
    pub(crate) credential: Option<Secret>,
    pub(crate) reply: Sender<HolderReply>,
}

/// What polkit is asked about for an act: the act and the incident, so a verdict holds for that
/// one and for nothing else.
fn act_action(act: Act, incident: u64) -> [u8; 32] {
    let tag = match act {
        Act::Close => "incident-close",
        Act::Rotate => "incident-rotate",
        Act::Revoke => "incident-revoke",
    };
    tagged_hash(tag, &incident.to_be_bytes())
}

fn trigger_word(trigger: Trigger) -> &'static str {
    match trigger {
        Trigger::Freeze => "a freeze",
        Trigger::Alerts => "alerts",
    }
}

/// One line of the list: the number, the state, what opened it and the program in short.
pub(crate) fn list_line(info: &IncidentInfo) -> String {
    let state = info
        .closed
        .as_ref()
        .map_or("open".to_owned(), |c| format!("closed at {}", c.time));
    let clean = info
        .open
        .clean
        .map_or("none".to_owned(), |seq| seq.to_string());
    let short: String = hash_hex(&info.open.offender).chars().take(12).collect();
    format!(
        "{}: {state}, opened {} by {}, {} anomalies, clean snapshot {clean}, program {short}",
        info.id,
        info.time,
        trigger_word(info.open.trigger),
        info.open.alerts,
    )
}

/// The lines of a list, as many as fit in one answer.
pub(crate) fn list_text(list: &[IncidentInfo]) -> String {
    let mut out = String::new();
    for (n, info) in list.iter().enumerate() {
        let line = list_line(info);
        if out.len() + line.len() + 1 > MAX_TEXT - 64 {
            let _ = writeln!(out, "{} more not listed", list.len() - n);
            break;
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// The view of one incident: its header, the programs of its tree by hash, the actions the log
/// shows and the timeline by entry number. Never a path: the log holds none (FS-84).
pub(crate) fn detail_text(detail: &IncidentDetail) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", list_line(&detail.info));
    for program in &detail.tree {
        let _ = writeln!(out, "program {}", hash_hex(program));
    }
    let _ = writeln!(out, "actions taken: {}", action_words(detail.actions));
    if let Some(closed) = &detail.info.closed {
        let _ = writeln!(
            out,
            "closed by entry {}, report names: {}",
            closed.seq,
            action_words(closed.report.actions)
        );
    }
    for (shown, entry) in detail.timeline.iter().enumerate() {
        let line = if entry.kind == KIND_GUARD_ALERT {
            format!(
                "entry {} at {}: guard operation {} x{}",
                entry.seq, entry.time, entry.operation, entry.count
            )
        } else {
            format!("entry {} at {}: kind {}", entry.seq, entry.time, entry.kind)
        };
        if out.len() + line.len() + 1 > MAX_TEXT - 64 || shown >= MAX_TIMELINE {
            let _ = writeln!(out, "{} more not listed", detail.timeline.len() - shown);
            break;
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn show_reply(detail: &IncidentDetail) -> HolderReply {
    let open = &detail.info.open;
    success(vec![
        field("incident", Field::Int(detail.info.id)),
        field("open", Field::Bool(detail.info.closed.is_none())),
        field("program", Field::Str(hash_hex(&open.offender))),
        field("clean", Field::Int(open.clean.unwrap_or(0))),
        field("pinned", Field::Int(open.pinned.unwrap_or(0))),
        field("actions", Field::Int(u64::from(detail.actions))),
        field("vault_frozen", Field::Bool(detail.vault_frozen)),
        field("text", Field::Str(detail_text(detail))),
    ])
}

/// Serves one incident request; false when the vault must be given up.
pub(crate) fn serve_incident(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    cmd: IncidentCmd,
) -> bool {
    match cmd {
        IncidentCmd::List(reply) => {
            let Some((result, behind)) = with_vault(vault, |v| {
                (
                    v.incidents(now()).map(|l| (l, v.incidents_withheld())),
                    v.is_behind(),
                )
            }) else {
                let _ = reply.send(unusable());
                return false;
            };
            let _ = reply.send(result.map_or_else(
                |error| from_vault_error(&error),
                |(list, withheld)| {
                    success(vec![
                        field("count", Field::Int(list.len() as u64)),
                        field("withheld", Field::Int(withheld as u64)),
                        field("lines", Field::Str(list_text(&list))),
                    ])
                },
            ));
            !behind
        }
        IncidentCmd::Show { incident, reply } => {
            let Some((result, behind)) = with_vault(vault, |v| {
                (v.incident_detail(incident, now()), v.is_behind())
            }) else {
                let _ = reply.send(unusable());
                return false;
            };
            let _ = reply
                .send(result.map_or_else(|error| from_vault_error(&error), |d| show_reply(&d)));
            !behind
        }
        IncidentCmd::Act(given) => act(duty, vault, summary, given),
    }
}

pub(crate) fn act(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: ActCmd,
) -> bool {
    let ActCmd {
        act,
        uid,
        now_ms,
        incident,
        polkit,
        credential,
        reply,
    } = given;
    let at = now();
    let mut present = || {
        show_presence(
            duty,
            vault,
            uid,
            now_ms,
            polkit,
            credential.as_ref(),
            &act_action(act, incident),
        )
    };
    let answered = match act {
        Act::Close => close_incident(vault, incident, at, &mut present),
        Act::Rotate => rotate_incident(vault, incident, at, &mut present),
        Act::Revoke => revoke_incident(duty, vault, uid, incident, at, &mut present),
    };
    drop(credential);
    let Some((answer, behind)) = answered else {
        let _ = reply.send(unusable());
        return false;
    };
    if let Some(summed) = with_vault(vault, |v| v.summary()) {
        set_summary(summary, Some(summed));
    }
    if answer.ok {
        // What the owner did for the incident is told as what it is: a close, a rotation of the
        // KEK, a withdrawal of the program's approvals.
        duty.notice(&match act {
            Act::Close => crate::notify::Event::IncidentClosed(incident),
            Act::Rotate => crate::notify::Event::KekRotation,
            Act::Revoke => crate::notify::Event::Revoke,
        });
    }
    let _ = reply.send(answer);
    !behind
}

/// The first two steps of every protected act (A15), in this order: the log is asked first, so an
/// incident it does not show open gets no prompt, no attempt on the presence limiter and no
/// write and spends nothing of the playbook's budget; then `present` shows presence, whose
/// refusal writes nothing. Returns the incident and the presence, or the answer to send, or none
/// when the vault cannot be used.
fn admitted(
    vault: &SharedVault,
    incident: u64,
    at: u64,
    present: &mut dyn FnMut() -> Result<crypthix_log::Presence, String>,
) -> Option<Result<(IncidentInfo, crypthix_log::Presence), HolderReply>> {
    let info = match with_vault(vault, |v| v.incident_info(incident, at))? {
        Err(error) => return Some(Err(from_vault_error(&error))),
        Ok(info) if info.closed.is_some() => {
            return Some(Err(fail(
                ErrorCode::Refused,
                format!("incident {incident} is already closed"),
            )));
        }
        Ok(info) => info,
    };
    Some(match present() {
        Ok(presence) => Ok((info, presence)),
        Err(why) => Err(fail(ErrorCode::Refused, why)),
    })
}

/// Closes an incident in three steps (A15): the log is asked first, then presence, then the close
/// is written with the presence that was shown. Returns the answer and whether the vault fell behind, or none when
/// the vault cannot be used.
pub fn close_incident(
    vault: &SharedVault,
    incident: u64,
    at: u64,
    present: &mut dyn FnMut() -> Result<crypthix_log::Presence, String>,
) -> Option<(HolderReply, bool)> {
    let presence = match admitted(vault, incident, at, present)? {
        Ok((_, presence)) => presence,
        Err(answer) => return Some((answer, false)),
    };
    let (done, behind) = with_vault(vault, |v| {
        (v.incident_close(incident, at, presence), v.is_behind())
    })?;
    let answer = done.map_or_else(
        |error| from_vault_error(&error),
        |closed| {
            success(vec![
                field("incident", Field::Int(incident)),
                field("entry", Field::Int(closed.seq)),
                field("actions", Field::Int(u64::from(closed.report.actions))),
            ])
        },
    );
    Some((answer, behind))
}

/// Rotates the vault key for an incident, with presence: the rotation and the entry that names
/// the incident's program are the playbook's own response, written by the key holder, so a
/// rotation made some other way never counts as this incident's. Nothing here asks the decider,
/// so nothing is spent of the budget the playbook keeps for its own responses.
pub fn rotate_incident(
    vault: &SharedVault,
    incident: u64,
    at: u64,
    present: &mut dyn FnMut() -> Result<crypthix_log::Presence, String>,
) -> Option<(HolderReply, bool)> {
    let info = match admitted(vault, incident, at, present)? {
        Ok((info, _)) => info,
        Err(answer) => return Some((answer, false)),
    };
    let response = Response {
        operation: OP_RESPONSE_ROTATE,
        program: info.open.offender,
        path: [0; 32],
        tree: Vec::new(),
    };
    let (done, summed, behind) = with_vault(vault, |v| {
        (
            v.apply_responses(at, &[response]),
            v.summary(),
            v.is_behind(),
        )
    })?;
    let answer = done.map_or_else(
        |error| from_vault_error(&error),
        |_| {
            success(vec![
                field("incident", Field::Int(incident)),
                field("epoch", Field::Int(u64::from(summed.epoch))),
                field("root", Field::Int(summed.root_seq)),
            ])
        },
    );
    Some((answer, behind))
}

/// Takes back the standing approvals of an incident's program, with presence, through the policy
/// path of the playbook's own withdrawal: the log gets the tightening, carrying the presence that
/// was shown, and the summary in one commit, and only then does the decider change the file.
fn revoke_incident(
    duty: &Duty,
    vault: &SharedVault,
    uid: u32,
    incident: u64,
    at: u64,
    present: &mut dyn FnMut() -> Result<crypthix_log::Presence, String>,
) -> Option<(HolderReply, bool)> {
    let (info, presence) = match admitted(vault, incident, at, present)? {
        Ok(admitted) => admitted,
        Err(answer) => return Some((answer, false)),
    };
    let summary = DenySummary {
        program: info.open.offender,
        path: [0; 32],
        operation: OP_RESPONSE_REVOKE,
        count: 1,
        since: at,
        until: at,
        tree: Vec::new(),
    };
    let mut ledger = VaultLedger { vault, now: at };
    let answer =
        match withdraw_on_emergency(&duty.shared.admin, &mut ledger, uid, &summary, presence) {
            Ok(withdrawn) => success(vec![
                field("incident", Field::Int(incident)),
                field("withdrawn", Field::Bool(withdrawn)),
            ]),
            Err(failure) => fail(failure.code, failure.message),
        };
    let behind = with_vault(vault, |v| v.is_behind())?;
    Some((answer, behind))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypthix_log::IncidentOpen;

    fn info(id: u64, trigger: Trigger, clean: Option<u64>) -> IncidentInfo {
        IncidentInfo {
            id,
            time: 1_700_000_100,
            open: IncidentOpen {
                trigger,
                offender: [0xab; 32],
                first_anomaly: 1_700_000_000,
                alerts: 5,
                clean,
                pinned: None,
            },
            closed: None,
        }
    }

    #[test]
    fn a_list_line_names_the_incident_and_shows_the_program_in_short_and_no_path() {
        let line = list_line(&info(40, Trigger::Freeze, Some(3)));
        assert_eq!(
            line,
            "40: open, opened 1700000100 by a freeze, 5 anomalies, clean snapshot 3, program abababababab"
        );
        assert!(list_line(&info(41, Trigger::Alerts, None)).contains("clean snapshot none"));
    }

    #[test]
    fn a_long_list_is_cut_at_the_answer_size_and_says_how_many_are_left() {
        let many: Vec<IncidentInfo> = (1..=200)
            .map(|n| info(n, Trigger::Alerts, Some(1)))
            .collect();
        let text = list_text(&many);
        assert!(text.len() <= MAX_TEXT, "{}", text.len());
        assert!(text.contains(" more not listed"), "{text}");
    }

    #[test]
    fn the_action_differs_per_incident_and_per_act() {
        assert_ne!(act_action(Act::Close, 1), act_action(Act::Close, 2));
        assert_eq!(act_action(Act::Close, 7), act_action(Act::Close, 7));
        assert_ne!(act_action(Act::Close, 7), act_action(Act::Rotate, 7));
        assert_ne!(act_action(Act::Rotate, 7), act_action(Act::Revoke, 7));
    }
}

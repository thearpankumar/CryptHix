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
    ACTION_REVOKE, ACTION_ROLLBACK, ACTION_ROTATE, ACTION_UNFREEZE, KIND_GUARD_ALERT, Trigger,
};
use crypthix_vault::held::Summary;
use crypthix_vault::incident::{IncidentDetail, IncidentInfo};

use crate::holder::{
    Duty, Secret, fail, field, from_vault_error, now, set_summary, show_presence, success,
    tagged_hash, unusable, with_vault,
};
use crypthix_fs::vault_backend::SharedVault;

/// What an incident request asks the owner thread to do.
pub(crate) enum IncidentCmd {
    List(Sender<HolderReply>),
    Show {
        incident: u64,
        reply: Sender<HolderReply>,
    },
    Close(CloseCmd),
}

/// A close with the presence that goes with it: the passphrase from a pipe or polkit.
pub(crate) struct CloseCmd {
    pub(crate) uid: u32,
    pub(crate) now_ms: u64,
    pub(crate) incident: u64,
    pub(crate) polkit: Option<PolkitSubject>,
    pub(crate) credential: Option<Secret>,
    pub(crate) reply: Sender<HolderReply>,
}

/// What polkit is asked about for a close: the incident, so a verdict holds for that one.
fn close_action(incident: u64) -> [u8; 32] {
    tagged_hash("incident-close", &incident.to_be_bytes())
}

fn trigger_word(trigger: Trigger) -> &'static str {
    match trigger {
        Trigger::Freeze => "a freeze",
        Trigger::Alerts => "alerts",
    }
}

/// The names of the actions in a report's bits.
pub(crate) fn action_words(actions: u8) -> String {
    let all = [
        (ACTION_ROLLBACK, "rollback"),
        (ACTION_ROTATE, "rotate"),
        (ACTION_REVOKE, "revoke"),
        (ACTION_UNFREEZE, "unfreeze"),
    ];
    let words: Vec<&str> = all
        .iter()
        .filter(|(bit, _)| actions & bit != 0)
        .map(|(_, word)| *word)
        .collect();
    if words.is_empty() {
        "none".to_owned()
    } else {
        words.join(", ")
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
            let Some((result, behind)) = with_vault(vault, |v| (v.incidents(now()), v.is_behind()))
            else {
                let _ = reply.send(unusable());
                return false;
            };
            let _ = reply.send(result.map_or_else(
                |error| from_vault_error(&error),
                |list| {
                    success(vec![
                        field("count", Field::Int(list.len() as u64)),
                        field("lines", Field::Str(list_text(&list))),
                    ])
                },
            ));
            !behind
        }
        IncidentCmd::Show { incident, reply } => {
            let Some((result, behind)) =
                with_vault(vault, |v| (v.incident_detail(incident), v.is_behind()))
            else {
                let _ = reply.send(unusable());
                return false;
            };
            let _ = reply
                .send(result.map_or_else(|error| from_vault_error(&error), |d| show_reply(&d)));
            !behind
        }
        IncidentCmd::Close(given) => close(duty, vault, summary, given),
    }
}

fn close(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: CloseCmd,
) -> bool {
    let CloseCmd {
        uid,
        now_ms,
        incident,
        polkit,
        credential,
        reply,
    } = given;
    let answered = close_incident(vault, incident, now(), &mut || {
        show_presence(
            duty,
            vault,
            uid,
            now_ms,
            polkit,
            credential.as_ref(),
            &close_action(incident),
        )
    });
    drop(credential);
    let Some((answer, behind)) = answered else {
        let _ = reply.send(unusable());
        return false;
    };
    if let Some(summed) = with_vault(vault, |v| v.summary()) {
        set_summary(summary, Some(summed));
    }
    let _ = reply.send(answer);
    !behind
}

/// Closes an incident in three steps, in this order (A15): the log is asked first, so an incident
/// it does not show open gets no prompt, no attempt on the presence limiter and no write; then
/// `present` shows presence, whose refusal writes nothing; then the close is written with the
/// presence that was shown. Returns the answer and whether the vault fell behind, or none when
/// the vault cannot be used.
pub fn close_incident(
    vault: &SharedVault,
    incident: u64,
    at: u64,
    present: &mut dyn FnMut() -> Result<crypthix_log::Presence, String>,
) -> Option<(HolderReply, bool)> {
    match with_vault(vault, |v| v.incident_detail(incident))? {
        Err(error) => return Some((from_vault_error(&error), false)),
        Ok(detail) if detail.info.closed.is_some() => {
            return Some((
                fail(
                    ErrorCode::Refused,
                    format!("incident {incident} is already closed"),
                ),
                false,
            ));
        }
        Ok(_) => {}
    }
    let presence = match present() {
        Ok(presence) => presence,
        Err(why) => return Some((fail(ErrorCode::Refused, why), false)),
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
    fn the_words_of_the_actions_follow_the_bits() {
        assert_eq!(action_words(0), "none");
        assert_eq!(
            action_words(ACTION_ROLLBACK | ACTION_UNFREEZE),
            "rollback, unfreeze"
        );
        assert_eq!(
            action_words(ACTION_ROLLBACK | ACTION_ROTATE | ACTION_REVOKE | ACTION_UNFREEZE),
            "rollback, rotate, revoke, unfreeze"
        );
    }

    #[test]
    fn the_close_action_differs_per_incident() {
        assert_ne!(close_action(1), close_action(2));
        assert_eq!(close_action(7), close_action(7));
    }
}

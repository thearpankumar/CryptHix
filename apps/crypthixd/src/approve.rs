//! Answering a prompt as a protected action (A3, A14, M-26, M-31): who answered, whether the
//! user was present, what the log says, and only then what changes.
//!
//! The order is the point. The decider is asked to check the answer's sender and to prepare the
//! change; presence is checked for an "always" answer; the log gets the signed entries (an
//! approval, and for "always" a policy change that names the new policy's hash); the decider is
//! told which hash to expect; and only then does it write the file and close the prompt. A
//! change that is not in the log is never made, and a failure at any step leaves the policy as
//! it was, or, after the log, a file the next load will not accept (the defaults apply).

use std::sync::Mutex;

use crypthix_api::admin_channel::{AdminAsk, AdminReply, Answer, Prepared};
use crypthix_api::presence::{Attempt, Method, PolkitCheck, PresenceGate, run_attempt};
use crypthix_api::request::ErrorCode;
use crypthix_log::{
    AdminRecord, Draft, KIND_APPROVAL, KIND_GUARD_ALERT, KIND_POLICY_CHANGE, Presence,
    ProtectedAction, TaintSet,
};
use crypthix_policy::denylog::tagged_hash;

use crate::admin::NOT_AN_APPROVER;

/// The decider, as the key holder asks it.
pub trait Decider {
    /// Asks one question.
    ///
    /// # Errors
    ///
    /// A text when the decider did not answer.
    fn call(&self, ask: &AdminAsk) -> Result<AdminReply, String>;
}

/// The log, as an answer writes it.
pub trait Ledger {
    /// Appends `drafts` in one commit of their own, or none.
    ///
    /// # Errors
    ///
    /// A text when they did not land.
    fn append(&mut self, drafts: Vec<Draft>) -> Result<(), String>;
}

/// What the caller offers as presence.
pub enum Offer<'a> {
    /// Nothing: enough for "once" and "deny".
    Nothing,
    /// A passphrase check, run only when the user may try.
    Passphrase(&'a dyn Fn() -> bool),
    /// The calling process, for polkit.
    Polkit(crypthix_api::presence::PolkitSubject),
}

impl<'a> Offer<'a> {
    /// The proof the caller brought: polkit when it named itself for it, else the passphrase.
    pub fn proof(
        polkit: Option<crypthix_api::presence::PolkitSubject>,
        check: &'a dyn Fn() -> bool,
    ) -> Self {
        match polkit {
            Some(subject) => Self::Polkit(subject),
            None => Self::Passphrase(check),
        }
    }
}

/// Who answers what.
#[derive(Clone, Copy, Debug)]
pub struct Who {
    /// The user.
    pub uid: u32,
    /// The process the front took from the kernel's record.
    pub pid: u32,
    /// The prompt.
    pub id: u64,
    /// The answer.
    pub answer: Answer,
    /// Milliseconds on the holder's clock, for the limiter.
    pub now_ms: u64,
}

/// Why an answer was not taken.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Failure {
    /// The code on the API.
    pub code: ErrorCode,
    /// The text for the user.
    pub message: String,
}

fn fail(code: ErrorCode, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}

fn presence_of(method: Method) -> Presence {
    match method {
        Method::Passphrase => Presence::Passphrase,
        Method::Polkit => Presence::Polkit,
    }
}

fn action_of(answer: Answer) -> ProtectedAction {
    if answer == Answer::Always {
        ProtectedAction::AlwaysApproval
    } else {
        ProtectedAction::OnceApproval
    }
}

fn nonzero(hash: [u8; 32]) -> Option<[u8; 32]> {
    (hash != [0; 32]).then_some(hash)
}

fn record(
    who: &Who,
    prepared: &Prepared,
    presence: Presence,
    action: ProtectedAction,
) -> AdminRecord {
    AdminRecord {
        action,
        answer: Some(match who.answer {
            Answer::Always => crypthix_log::Answer::Always,
            Answer::Deny => crypthix_log::Answer::Deny,
            _ => crypthix_log::Answer::Once,
        }),
        presence,
        approver_uid: who.uid,
        approver_program: prepared.approver_program,
        subject_program: Some(prepared.subject_program),
        subject_path: Some(prepared.subject_path),
        operation: Some(prepared.operation),
        policy: nonzero(prepared.new_policy),
        previous_policy: nonzero(prepared.old_policy),
        taint: None,
        snapshot_seq: None,
        pending_id: None,
        windows: None,
    }
}

/// An attempt that was refused, as an entry of the ordinary quota: no presence, no subject.
fn attempt(who: &Who) -> Option<Draft> {
    let record = AdminRecord {
        action: action_of(who.answer),
        answer: None,
        presence: Presence::None,
        approver_uid: who.uid,
        approver_program: [0; 32],
        subject_program: None,
        subject_path: None,
        operation: None,
        policy: None,
        previous_policy: None,
        taint: None,
        snapshot_seq: None,
        pending_id: None,
        windows: None,
    };
    record.encode().ok().map(|details| Draft {
        kind: KIND_GUARD_ALERT,
        details,
    })
}

/// Logs a refused attempt the first time and then each time the failures in a row double, so a
/// guesser fills the log with a logarithm of its tries and not with each of them.
fn log_attempt(ledger: &mut dyn Ledger, who: &Who, failures: u32) {
    if failures.is_power_of_two()
        && let Some(draft) = attempt(who)
    {
        let _ = ledger.append(vec![draft]);
    }
}

fn draft(kind: u64, record: &AdminRecord) -> Result<Draft, Failure> {
    record
        .encode()
        .map(|details| Draft { kind, details })
        .map_err(|_| fail(ErrorCode::Failed, "the approval could not be written"))
}

fn unanswered(why: String) -> Failure {
    fail(ErrorCode::Failed, why)
}

fn protocol() -> Failure {
    fail(
        ErrorCode::Internal,
        "the decider's answer is not one of the protocol",
    )
}

/// Has the decider check who answered and prepare the change.
fn prepare(
    decider: &dyn Decider,
    ledger: &mut dyn Ledger,
    gate: &Mutex<PresenceGate>,
    who: &Who,
) -> Result<Prepared, Failure> {
    let asked = decider
        .call(&AdminAsk::Prepare {
            uid: who.uid,
            id: who.id,
            answer: who.answer,
            approver_pid: who.pid,
        })
        .map_err(unanswered)?;
    match asked {
        AdminReply::Prepared(prepared) => Ok(prepared),
        AdminReply::Refused(why) if why == NOT_AN_APPROVER => {
            let refusals = gate
                .lock()
                .expect("the presence gate is not poisoned")
                .count_refusal(who.uid);
            log_attempt(ledger, who, refusals);
            Err(fail(ErrorCode::Refused, why))
        }
        AdminReply::Refused(why) => Err(fail(ErrorCode::Usage, why)),
        _ => Err(protocol()),
    }
}

/// Checks presence for an "always" answer and says how it was shown.
///
/// The gate is locked to ask whether the user may try and again to count the result, and never
/// while the check runs: a polkit dialog that nobody answers holds up no one else (A14).
fn show_presence(
    ledger: &mut dyn Ledger,
    gate: &Mutex<PresenceGate>,
    polkit: &dyn PolkitCheck,
    who: &Who,
    offer: &Offer<'_>,
    action: &[u8; 32],
) -> Result<Presence, Failure> {
    let attempt = match offer {
        Offer::Nothing => {
            return Err(fail(
                ErrorCode::Usage,
                "an always answer needs presence: the passphrase or polkit",
            ));
        }
        Offer::Passphrase(check) => Attempt::Passphrase(*check),
        Offer::Polkit(subject) => Attempt::Polkit(*subject),
    };
    let gate_locked = || gate.lock().expect("the presence gate is not poisoned");
    if let Err(wait) = gate_locked().begin(who.now_ms, who.uid) {
        return Err(fail(ErrorCode::Refused, wait.to_string()));
    }
    let method = run_attempt(polkit, who.uid, &attempt, action);
    let mut locked = gate_locked();
    match locked.finish(who.now_ms, who.uid, method) {
        Ok(proof) => Ok(presence_of(proof.method())),
        Err(refused) => {
            let failures = locked.failures(who.uid);
            drop(locked);
            log_attempt(ledger, who, failures);
            Err(fail(ErrorCode::Refused, refused.to_string()))
        }
    }
}

/// Writes the approval, and for "always" the policy change, in one commit of the log.
fn log_approval(
    ledger: &mut dyn Ledger,
    who: &Who,
    prepared: &Prepared,
    presence: Presence,
) -> Result<(), Failure> {
    // Only an answer that took presence is a protected entry (M-31). A "once" needs none, so
    // anyone who can answer could fill the room reserved for approvals and policy changes with
    // them: it is an ordinary entry, and its action says what it is.
    let kind = if who.answer == Answer::Always {
        KIND_APPROVAL
    } else {
        KIND_GUARD_ALERT
    };
    let mut drafts = vec![draft(
        kind,
        &record(who, prepared, presence, action_of(who.answer)),
    )?];
    if who.answer == Answer::Always {
        drafts.push(draft(
            KIND_POLICY_CHANGE,
            &record(who, prepared, presence, ProtectedAction::PolicyLoosen),
        )?);
    }
    ledger.append(drafts).map_err(|why| {
        fail(
            ErrorCode::Failed,
            format!("the approval could not be logged, so nothing was changed: {why}"),
        )
    })
}

/// Takes one answer to a prompt.
///
/// # Errors
///
/// A [`Failure`] with the text to show; the policy is as it was before unless the text says the
/// approval is logged.
///
/// # Panics
///
/// If a thread panicked while it held the presence gate, which is a bug.
pub fn approve(
    decider: &dyn Decider,
    ledger: &mut dyn Ledger,
    gate: &Mutex<PresenceGate>,
    polkit: &dyn PolkitCheck,
    who: &Who,
    offer: &Offer<'_>,
) -> Result<(), Failure> {
    let prepared = prepare(decider, ledger, gate, who)?;
    let always = who.answer == Answer::Always;
    let presence = if always {
        show_presence(ledger, gate, polkit, who, offer, &prepared.new_policy)?
    } else {
        Presence::None
    };
    if who.answer != Answer::Deny {
        log_approval(ledger, who, &prepared, presence)?;
    }
    if always {
        let told = decider
            .call(&AdminAsk::Expect {
                uid: who.uid,
                policy: nonzero(prepared.new_policy),
            })
            .map_err(unanswered)?;
        if told != AdminReply::Done {
            return Err(fail(
                ErrorCode::Internal,
                "the decider did not take the policy hash",
            ));
        }
    }
    let logged = if always {
        " The approval is logged, but the policy file was not changed, so the built-in defaults \
         apply until it is approved again."
    } else {
        ""
    };
    let committed = decider
        .call(&AdminAsk::Commit {
            uid: who.uid,
            id: who.id,
            answer: who.answer,
        })
        .map_err(|why| fail(ErrorCode::Failed, format!("{why}.{logged}")))?;
    match committed {
        AdminReply::Done => Ok(()),
        AdminReply::Refused(why) => Err(fail(ErrorCode::Failed, format!("{why}.{logged}"))),
        _ => Err(protocol()),
    }
}

/// Takes `[[agent]]` tables for the policy (U1, A14, M-7): the decider checks who sends them and
/// works out the new policy, presence is shown for exactly that policy's hash, the log gets a
/// signed policy change, the decider is told the hash to expect, and only then does it write the
/// file. The extension of the editor never gets here (M-26): the sender is the installed command
/// line on a terminal or nothing.
///
/// # Errors
///
/// A [`Failure`] with the text to show; the policy is as it was before unless the text says the
/// change is logged.
///
/// # Panics
///
/// If a thread panicked while it held the presence gate, which is a bug.
pub fn add_agent_tables(
    decider: &dyn Decider,
    ledger: &mut dyn Ledger,
    gate: &Mutex<PresenceGate>,
    polkit: &dyn PolkitCheck,
    who: &Who,
    offer: &Offer<'_>,
    section: &[u8],
) -> Result<(), Failure> {
    let asked = decider
        .call(&AdminAsk::PreparePolicy {
            uid: who.uid,
            approver_pid: who.pid,
            section: section.to_vec(),
        })
        .map_err(unanswered)?;
    let prepared = prepared_or_refused(asked, ledger, gate, who)?;
    let presence = show_presence(ledger, gate, polkit, who, offer, &prepared.new_policy)?;
    log_and_write_policy(
        decider,
        ledger,
        who,
        &prepared,
        ProtectedAction::PolicyLoosen,
        presence,
    )
}

/// The decider's answer to a prepared change of the policy: what it would change, or the failure
/// to show. A sender that is no approver is counted and logged as an attempt, whatever it asked
/// (T-124); any other refusal is a usage error and changes nothing.
fn prepared_or_refused(
    asked: AdminReply,
    ledger: &mut dyn Ledger,
    gate: &Mutex<PresenceGate>,
    who: &Who,
) -> Result<Prepared, Failure> {
    match asked {
        AdminReply::Prepared(prepared) => Ok(prepared),
        AdminReply::Refused(why) if why == NOT_AN_APPROVER => {
            let refusals = gate
                .lock()
                .expect("the presence gate is not poisoned")
                .count_refusal(who.uid);
            log_attempt(ledger, who, refusals);
            Err(fail(ErrorCode::Refused, why))
        }
        AdminReply::Refused(why) => Err(fail(ErrorCode::Usage, why)),
        _ => Err(protocol()),
    }
}

/// Logs the change of the policy as a signed entry, tells the decider the hash to expect, and
/// only then has it write the file: a failure before the log leaves the policy as it was, and a
/// failure after it is said to leave a file the next load does not accept (R-52).
fn log_and_write_policy(
    decider: &dyn Decider,
    ledger: &mut dyn Ledger,
    who: &Who,
    prepared: &Prepared,
    action: ProtectedAction,
    presence: Presence,
) -> Result<(), Failure> {
    let change = AdminRecord {
        action,
        answer: None,
        presence,
        approver_uid: who.uid,
        approver_program: prepared.approver_program,
        subject_program: None,
        subject_path: None,
        operation: None,
        policy: nonzero(prepared.new_policy),
        previous_policy: nonzero(prepared.old_policy),
        taint: None,
        snapshot_seq: None,
        pending_id: None,
        windows: None,
    };
    ledger
        .append(vec![draft(KIND_POLICY_CHANGE, &change)?])
        .map_err(|why| {
            fail(
                ErrorCode::Failed,
                format!("the change could not be logged, so nothing was changed: {why}"),
            )
        })?;
    let told = decider
        .call(&AdminAsk::Expect {
            uid: who.uid,
            policy: nonzero(prepared.new_policy),
        })
        .map_err(unanswered)?;
    if told != AdminReply::Done {
        return Err(fail(
            ErrorCode::Internal,
            "the decider did not take the policy hash",
        ));
    }
    let logged = " The change is logged, but the policy file was not changed, so the built-in \
                  defaults apply until it is approved again.";
    match decider
        .call(&AdminAsk::CommitPolicy { uid: who.uid })
        .map_err(|why| fail(ErrorCode::Failed, format!("{why}.{logged}")))?
    {
        AdminReply::Done => Ok(()),
        AdminReply::Refused(why) => Err(fail(ErrorCode::Failed, format!("{why}.{logged}"))),
        _ => Err(protocol()),
    }
}

/// Takes back one standing approval (A5, A14): the decider checks who asks and cuts the rule out
/// of the policy it has in force, the log gets a signed policy change, the decider is told the
/// hash to expect, and only then does it write the file. A tightening needs no presence (A14);
/// the sender is the installed command line on a terminal or nothing (M-26), and the log entry
/// names the approver and says no presence was shown.
///
/// # Errors
///
/// A [`Failure`] with the text to show; the policy is as it was before unless the text says the
/// change is logged.
///
/// # Panics
///
/// If a thread panicked while it held the presence gate, which is a bug.
pub fn revoke_standing_rule(
    decider: &dyn Decider,
    ledger: &mut dyn Ledger,
    gate: &Mutex<PresenceGate>,
    who: &Who,
    rule: u32,
    policy: [u8; 32],
) -> Result<(), Failure> {
    let asked = decider
        .call(&AdminAsk::PrepareRevoke {
            uid: who.uid,
            approver_pid: who.pid,
            rule,
            policy,
        })
        .map_err(unanswered)?;
    let prepared = prepared_or_refused(asked, ledger, gate, who)?;
    log_and_write_policy(
        decider,
        ledger,
        who,
        &prepared,
        ProtectedAction::PolicyTighten,
        Presence::None,
    )
}

/// Takes a review of an agent's changes (M-24): the decider checks who asks, presence is shown,
/// the log gets a signed review, and only then does the decider forget the taint. A review that
/// is not in the log clears nothing, so a vault that cannot take the entry stays tainted.
///
/// # Errors
///
/// A [`Failure`] with the text to show; the taint is as it was.
///
/// # Panics
///
/// If a thread panicked while it held the presence gate, which is a bug.
pub fn review(
    decider: &dyn Decider,
    ledger: &mut dyn Ledger,
    gate: &Mutex<PresenceGate>,
    polkit: &dyn PolkitCheck,
    who: &Who,
    offer: &Offer<'_>,
) -> Result<(), Failure> {
    let ask = |commit, writes| AdminAsk::Review {
        uid: who.uid,
        approver_pid: who.pid,
        commit,
        writes,
    };
    // The check says how many writes of the agent it has seen; the commit clears the taint only
    // if there were no more by then, since a presence dialog can stay open for a minute.
    let writes = match decider.call(&ask(false, 0)).map_err(unanswered)? {
        AdminReply::Summaries(list) => list
            .first()
            .and_then(|count| count.get(..8))
            .and_then(|count| <[u8; 8]>::try_from(count).ok())
            .map(u64::from_be_bytes)
            .ok_or_else(protocol)?,
        AdminReply::Refused(why) if why == NOT_AN_APPROVER => {
            let refusals = gate
                .lock()
                .expect("the presence gate is not poisoned")
                .count_refusal(who.uid);
            log_attempt(ledger, who, refusals);
            return Err(fail(ErrorCode::Refused, why));
        }
        AdminReply::Refused(why) => return Err(fail(ErrorCode::Usage, why)),
        _ => return Err(protocol()),
    };
    let action = tagged_hash("review", b"agent changes");
    let presence = show_presence(ledger, gate, polkit, who, offer, &action)?;
    let details = crate::holder_admin::taint_details(
        who.uid,
        ProtectedAction::AgentReview,
        TaintSet::default(),
        presence,
    )
    .map_err(|_| fail(ErrorCode::Internal, "the review cannot be written"))?;
    ledger
        .append(vec![Draft {
            kind: KIND_APPROVAL,
            details,
        }])
        .map_err(|why| {
            fail(
                ErrorCode::Failed,
                format!("the review could not be logged, so nothing was cleared: {why}"),
            )
        })?;
    match decider.call(&ask(true, writes)).map_err(|why| {
        fail(
            ErrorCode::Failed,
            format!("{why}. The review is logged, but the decider kept the taint."),
        )
    })? {
        AdminReply::Done => Ok(()),
        AdminReply::Refused(why) => Err(fail(ErrorCode::Failed, why)),
        _ => Err(protocol()),
    }
}

/// The record of a protected action of the playbook that names no program or path of the
/// prompt: the approver, the presence, the program the unfreeze is for and the hashes of a
/// settings file.
fn playbook_record(
    who: &Who,
    approver_program: [u8; 32],
    action: ProtectedAction,
    presence: Presence,
    subject: Option<[u8; 32]>,
    settings: Option<([u8; 32], [u8; 32])>,
) -> AdminRecord {
    AdminRecord {
        action,
        answer: None,
        presence,
        approver_uid: who.uid,
        approver_program,
        subject_program: subject,
        subject_path: None,
        operation: None,
        policy: settings.and_then(|(new, _)| nonzero(new)),
        previous_policy: settings.and_then(|(_, old)| nonzero(old)),
        taint: None,
        snapshot_seq: None,
        pending_id: None,
        windows: None,
    }
}

/// Lifts a freeze (A8, W29): the decider checks who asks (the installed command line on a
/// terminal, outside every agent's tree and not frozen itself) and that something is frozen
/// there, presence is shown, the log gets a signed approval that names the scope, and only then
/// does the decider lift the freeze. An unfreeze that is not in the log lifts nothing, and a
/// freeze never ends by a socket call alone. `scope` is a tree's hash, or none for the vault.
///
/// # Errors
///
/// A [`Failure`] with the text to show; the freeze is as it was.
///
/// # Panics
///
/// If a thread panicked while it held the presence gate, which is a bug.
pub fn unfreeze(
    decider: &dyn Decider,
    ledger: &mut dyn Ledger,
    gate: &Mutex<PresenceGate>,
    polkit: &dyn PolkitCheck,
    who: &Who,
    offer: &Offer<'_>,
    scope: Option<[u8; 32]>,
) -> Result<(), Failure> {
    let ask = |commit| AdminAsk::Unfreeze {
        uid: who.uid,
        approver_pid: who.pid,
        scope,
        commit,
    };
    let approver = match decider.call(&ask(false)).map_err(unanswered)? {
        AdminReply::Summaries(list) => list
            .first()
            .and_then(|program| <[u8; 32]>::try_from(program.as_slice()).ok())
            .ok_or_else(protocol)?,
        AdminReply::Refused(why) if why == NOT_AN_APPROVER => {
            let refusals = gate
                .lock()
                .expect("the presence gate is not poisoned")
                .count_refusal(who.uid);
            log_attempt(ledger, who, refusals);
            return Err(fail(ErrorCode::Refused, why));
        }
        AdminReply::Refused(why) => return Err(fail(ErrorCode::Usage, why)),
        _ => return Err(protocol()),
    };
    let action = tagged_hash("unfreeze", &scope.unwrap_or([0; 32]));
    let presence = show_presence(ledger, gate, polkit, who, offer, &action)?;
    let entry = playbook_record(
        who,
        approver,
        ProtectedAction::Unfreeze,
        presence,
        scope,
        None,
    );
    ledger
        .append(vec![draft(KIND_APPROVAL, &entry)?])
        .map_err(|why| {
            fail(
                ErrorCode::Failed,
                format!("the unfreeze could not be logged, so nothing was lifted: {why}"),
            )
        })?;
    match decider.call(&ask(true)).map_err(|why| {
        fail(
            ErrorCode::Failed,
            format!("{why}. The unfreeze is logged, but the freeze stays."),
        )
    })? {
        AdminReply::Done => Ok(()),
        AdminReply::Refused(why) => Err(fail(ErrorCode::Failed, why)),
        _ => Err(protocol()),
    }
}

/// Changes the accepted `guard.toml` (A8): the decider checks who proposes it and that the
/// guard accepts the text, presence is shown, the log gets a signed approval with the hash of
/// the text, and only then is the file written and put in force. The levels and budgets of the
/// playbook can be loosened by it, so it needs presence like any weakening (A14).
///
/// # Errors
///
/// A [`Failure`] with the text to show; the settings are as they were unless the text says the
/// change is logged.
///
/// # Panics
///
/// If a thread panicked while it held the presence gate, which is a bug.
pub fn change_guard_settings(
    decider: &dyn Decider,
    ledger: &mut dyn Ledger,
    gate: &Mutex<PresenceGate>,
    polkit: &dyn PolkitCheck,
    who: &Who,
    offer: &Offer<'_>,
    text: &[u8],
) -> Result<(), Failure> {
    let asked = decider
        .call(&AdminAsk::PrepareGuard {
            uid: who.uid,
            approver_pid: who.pid,
            text: text.to_vec(),
        })
        .map_err(unanswered)?;
    let prepared = prepared_or_refused(asked, ledger, gate, who)?;
    let action = tagged_hash("guard-settings", &prepared.new_policy);
    let presence = show_presence(ledger, gate, polkit, who, offer, &action)?;
    let entry = playbook_record(
        who,
        prepared.approver_program,
        ProtectedAction::GuardSettings,
        presence,
        None,
        Some((prepared.new_policy, prepared.old_policy)),
    );
    ledger
        .append(vec![draft(KIND_APPROVAL, &entry)?])
        .map_err(|why| {
            fail(
                ErrorCode::Failed,
                format!("the change could not be logged, so nothing was changed: {why}"),
            )
        })?;
    let logged = " The change is logged, but guard.toml was not changed, so the built-in \
                  defaults apply until it is approved again.";
    match decider
        .call(&AdminAsk::GuardConfig {
            uid: who.uid,
            accepted: nonzero(prepared.new_policy),
        })
        .map_err(|why| fail(ErrorCode::Failed, format!("{why}.{logged}")))?
    {
        AdminReply::Done => Ok(()),
        AdminReply::Refused(why) => Err(fail(ErrorCode::Failed, format!("{why}.{logged}"))),
        _ => Err(protocol()),
    }
}

/// Changes a protected setting that is kept apart from the policy, the vault's TPM slot (O3,
/// M-16, M-19, A14) or the list of notice destinations (M4, M-163): a protected action, so the decider checks
/// who asks (the installed command line on a terminal, outside every agent's tree), `prepare`
/// runs the checks that need no presence and change nothing (the recovery text typed back, a TPM
/// that answers) and gives the digest of what will change (the PCRs, the PIN flag, the consent,
/// the boot states, the slot), presence is shown, the log gets a signed approval that names the
/// action, and only then does `apply` change the slot. The digest goes into the action hash that
/// polkit shows, so a verdict holds for that one change and not for another of its kind (R-77,
/// M-74); the log entry names the kind and the slot file holds the rest. A change that is not in
/// the log is not made, and a text that does not match costs no passphrase.
///
/// # Errors
///
/// A [`Failure`] with the text to show; the slot is as it was unless the text says the change is
/// logged and then failed.
///
/// # Panics
///
/// If a thread panicked while it held the presence gate, which is a bug.
#[expect(
    clippy::too_many_arguments,
    reason = "the parts of one protected action, each of a different kind"
)]
pub fn protected_change<T>(
    decider: &dyn Decider,
    ledger: &mut dyn Ledger,
    gate: &Mutex<PresenceGate>,
    polkit: &dyn PolkitCheck,
    who: &Who,
    offer: &Offer<'_>,
    action: ProtectedAction,
    prepare: impl FnOnce() -> Result<(T, [u8; 32]), Failure>,
    apply: impl FnOnce(T) -> Result<(), Failure>,
) -> Result<(), Failure> {
    // The decider's check of the asker is the review's, which only reads when `commit` is off.
    match decider
        .call(&AdminAsk::Review {
            uid: who.uid,
            approver_pid: who.pid,
            commit: false,
            writes: 0,
        })
        .map_err(unanswered)?
    {
        AdminReply::Summaries(_) => {}
        AdminReply::Refused(why) if why == NOT_AN_APPROVER => {
            let refusals = gate
                .lock()
                .expect("the presence gate is not poisoned")
                .count_refusal(who.uid);
            log_attempt(ledger, who, refusals);
            return Err(fail(ErrorCode::Refused, why));
        }
        AdminReply::Refused(why) => return Err(fail(ErrorCode::Usage, why)),
        _ => return Err(protocol()),
    }
    let (prepared, change) = prepare()?;
    let hash = tagged_hash(action.name(), &change);
    let presence = show_presence(ledger, gate, polkit, who, offer, &hash)?;
    // Key -9 holds the digest of the change: what the PCRs, flags and boot states were (R-77).
    let entry = playbook_record(who, [0; 32], action, presence, None, Some((hash, [0; 32])));
    ledger
        .append(vec![draft(KIND_APPROVAL, &entry)?])
        .map_err(|why| {
            fail(
                ErrorCode::Failed,
                format!("the change could not be logged, so nothing was changed: {why}"),
            )
        })?;
    let unchanged = match action {
        ProtectedAction::NotifyConfig => "the notice destinations were not changed",
        ProtectedAction::NotifyKey => "the key was not shown: ask for it again",
        _ => "the TPM slot was not changed",
    };
    apply(prepared).map_err(|failure| Failure {
        code: failure.code,
        message: format!("{} The change is logged, but {unchanged}.", failure.message),
    })
}

/// Withdraws a program's standing approvals on an emergency (A8): the decider works out the
/// policy without them, refusing the user's own command line and the key holder; the log gets,
/// in one commit, a signed policy change (a tightening, with the `presence` it was asked with: none
/// for the playbook's own, which is a response and no act of the owner, and the owner's for an
/// incident's revocation) and the summary that the
/// revocation was applied; the decider is told the hash and writes the file. Nothing is logged
/// for a program with nothing to withdraw, so no entry says what did not happen. Returns whether
/// approvals were withdrawn.
///
/// # Errors
///
/// A [`Failure`]; the policy is as it was unless the text says the change is logged.
pub fn withdraw_on_emergency(
    decider: &dyn Decider,
    ledger: &mut dyn Ledger,
    uid: u32,
    summary: &crypthix_log::DenySummary,
    presence: Presence,
) -> Result<bool, Failure> {
    let prepared = match decider
        .call(&AdminAsk::PrepareWithdraw {
            uid,
            program: summary.program,
        })
        .map_err(unanswered)?
    {
        AdminReply::Prepared(prepared) => prepared,
        // Nothing to withdraw, or the program is the user's own: not an error, and not logged.
        AdminReply::Refused(_) => return Ok(false),
        _ => return Err(protocol()),
    };
    let who = Who {
        uid,
        pid: 0,
        id: 0,
        answer: Answer::Once,
        now_ms: 0,
    };
    let tighten = playbook_record(
        &who,
        [0; 32],
        ProtectedAction::PolicyTighten,
        presence,
        Some(summary.program),
        Some((prepared.new_policy, prepared.old_policy)),
    );
    let applied = summary
        .encode()
        .map_err(|_| fail(ErrorCode::Failed, "the revocation could not be written"))?;
    ledger
        .append(vec![
            draft(KIND_POLICY_CHANGE, &tighten)?,
            Draft {
                kind: KIND_GUARD_ALERT,
                details: applied,
            },
        ])
        .map_err(|why| {
            fail(
                ErrorCode::Failed,
                format!("the revocation could not be logged, so nothing was withdrawn: {why}"),
            )
        })?;
    let logged = " The revocation is logged, but the policy file was not changed, so the \
                  built-in defaults apply until it is approved again.";
    for ask in [
        AdminAsk::Expect {
            uid,
            policy: nonzero(prepared.new_policy),
        },
        AdminAsk::CommitPolicy { uid },
    ] {
        match decider
            .call(&ask)
            .map_err(|why| fail(ErrorCode::Failed, format!("{why}.{logged}")))?
        {
            AdminReply::Done => {}
            AdminReply::Refused(why) => {
                return Err(fail(ErrorCode::Failed, format!("{why}.{logged}")));
            }
            _ => return Err(protocol()),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use crypthix_api::presence::{PolkitAnswer, PolkitSubject};

    use super::*;

    thread_local! {
        /// The hashes the decider was told to expect, in this test's thread.
        static EXPECTED: RefCell<Vec<Option<[u8; 32]>>> = const { RefCell::new(Vec::new()) };
    }

    struct FakeDecider<'a> {
        log: &'a RefCell<Vec<String>>,
        prepare: AdminReply,
        commit: AdminReply,
    }

    impl Decider for FakeDecider<'_> {
        fn call(&self, ask: &AdminAsk) -> Result<AdminReply, String> {
            let (name, reply) = match ask {
                AdminAsk::Prepare { .. } => ("prepare", self.prepare.clone()),
                AdminAsk::Expect { policy, .. } => {
                    EXPECTED.with(|seen| seen.borrow_mut().push(*policy));
                    ("expect", AdminReply::Done)
                }
                AdminAsk::Commit { .. } => ("commit", self.commit.clone()),
                AdminAsk::Review { commit: false, .. } => (
                    "check",
                    match &self.commit {
                        AdminReply::Done => AdminReply::Summaries(vec![vec![0; 8]]),
                        other => other.clone(),
                    },
                ),
                AdminAsk::Review { commit: true, .. } => ("clear", self.commit.clone()),
                AdminAsk::Unfreeze { commit: false, .. } => (
                    "unfreeze-check",
                    match &self.commit {
                        AdminReply::Done => AdminReply::Summaries(vec![vec![7; 32]]),
                        other => other.clone(),
                    },
                ),
                AdminAsk::Unfreeze { commit: true, .. } => ("unfreeze", self.commit.clone()),
                AdminAsk::PrepareGuard { .. } => ("prepare-guard", self.prepare.clone()),
                AdminAsk::GuardConfig { .. } => ("guard-config", self.commit.clone()),
                AdminAsk::PrepareWithdraw { .. } => ("prepare-withdraw", self.prepare.clone()),
                AdminAsk::PreparePolicy { .. } => ("prepare-policy", self.prepare.clone()),
                AdminAsk::PrepareRevoke { .. } => ("prepare-revoke", self.prepare.clone()),
                AdminAsk::CommitPolicy { .. } => ("commit-policy", self.commit.clone()),
                _ => ("other", AdminReply::Done),
            };
            self.log.borrow_mut().push(name.to_owned());
            Ok(reply)
        }
    }

    struct FakeLedger<'a> {
        log: &'a RefCell<Vec<String>>,
        kinds: Vec<u64>,
        fails: bool,
    }

    impl Ledger for FakeLedger<'_> {
        fn append(&mut self, drafts: Vec<Draft>) -> Result<(), String> {
            if self.fails {
                return Err("disk full".to_owned());
            }
            self.log.borrow_mut().push("append".to_owned());
            self.kinds.extend(drafts.iter().map(|d| d.kind));
            Ok(())
        }
    }

    struct Mock(PolkitAnswer);

    impl PolkitCheck for Mock {
        fn check(&self, _: &PolkitSubject, _: &[u8; 32]) -> PolkitAnswer {
            self.0
        }
    }

    fn prepared() -> Prepared {
        Prepared {
            approver_program: [1; 32],
            subject_program: [2; 32],
            subject_path: [3; 32],
            operation: 5,
            old_policy: [0; 32],
            new_policy: [9; 32],
        }
    }

    fn who(answer: Answer) -> Who {
        Who {
            uid: 1000,
            pid: 31,
            id: 4,
            answer,
            now_ms: 0,
        }
    }

    fn gate() -> Mutex<PresenceGate> {
        Mutex::new(PresenceGate::new())
    }

    struct Run {
        result: Result<(), Failure>,
        calls: Vec<String>,
        kinds: Vec<u64>,
    }

    fn run(
        who: &Who,
        offer: &Offer<'_>,
        prepare: AdminReply,
        commit: AdminReply,
        gate: &Mutex<PresenceGate>,
        ledger_fails: bool,
    ) -> Run {
        run_with(
            &Mock(PolkitAnswer::Refused),
            who,
            offer,
            prepare,
            commit,
            gate,
            ledger_fails,
        )
    }

    fn run_with(
        polkit: &dyn PolkitCheck,
        who: &Who,
        offer: &Offer<'_>,
        prepare: AdminReply,
        commit: AdminReply,
        gate: &Mutex<PresenceGate>,
        ledger_fails: bool,
    ) -> Run {
        let log = RefCell::new(Vec::new());
        let decider = FakeDecider {
            log: &log,
            prepare,
            commit,
        };
        let mut ledger = FakeLedger {
            log: &log,
            kinds: Vec::new(),
            fails: ledger_fails,
        };
        let result = approve(&decider, &mut ledger, gate, polkit, who, offer);
        let kinds = ledger.kinds;
        Run {
            result,
            calls: log.into_inner(),
            kinds,
        }
    }

    fn good() -> AdminReply {
        AdminReply::Prepared(prepared())
    }

    fn review_run(
        offer: &Offer<'_>,
        check: AdminReply,
        ledger_fails: bool,
    ) -> (Result<(), Failure>, Vec<String>, Vec<u64>) {
        let log = RefCell::new(Vec::new());
        let decider = FakeDecider {
            log: &log,
            prepare: good(),
            commit: check,
        };
        let mut ledger = FakeLedger {
            log: &log,
            kinds: Vec::new(),
            fails: ledger_fails,
        };
        let result = review(
            &decider,
            &mut ledger,
            &gate(),
            &Mock(PolkitAnswer::Refused),
            &who(Answer::Always),
            offer,
        );
        let kinds = ledger.kinds;
        (result, log.into_inner(), kinds)
    }

    fn add_run(
        offer: &Offer<'_>,
        prepare: AdminReply,
        commit: AdminReply,
        ledger_fails: bool,
    ) -> (Result<(), Failure>, Vec<String>, Vec<u64>) {
        let log = RefCell::new(Vec::new());
        let decider = FakeDecider {
            log: &log,
            prepare,
            commit,
        };
        let mut ledger = FakeLedger {
            log: &log,
            kinds: Vec::new(),
            fails: ledger_fails,
        };
        let result = add_agent_tables(
            &decider,
            &mut ledger,
            &gate(),
            &Mock(PolkitAnswer::Authorized),
            &who(Answer::Always),
            offer,
            b"[[agent]]\nname = \"mine\"\n",
        );
        let kinds = ledger.kinds;
        (result, log.into_inner(), kinds)
    }

    #[test]
    fn agent_tables_check_the_sender_show_presence_log_a_policy_change_and_only_then_write() {
        let (result, calls, kinds) = add_run(
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Done,
            false,
        );
        assert_eq!(result, Ok(()));
        assert_eq!(
            calls,
            ["prepare-policy", "append", "expect", "commit-policy"]
        );
        assert_eq!(kinds, [KIND_POLICY_CHANGE], "a protected entry (M-31)");
        assert_eq!(
            EXPECTED.with(|seen| seen.borrow().clone()),
            [Some([9; 32])],
            "the decider is told the hash of the policy the log names, before the file is written"
        );
        let (polkit, ..) = add_run(
            &Offer::Polkit(PolkitSubject {
                pid: 31,
                start_ticks: 5,
                uid: 1000,
            }),
            good(),
            AdminReply::Done,
            false,
        );
        assert_eq!(polkit, Ok(()));
    }

    #[test]
    fn agent_tables_without_presence_from_a_non_approver_or_that_the_log_refuses_change_nothing() {
        let asked = std::cell::Cell::new(false);
        let (result, calls, kinds) = add_run(
            &Offer::Passphrase(&|| {
                asked.set(true);
                true
            }),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned()),
            AdminReply::Done,
            false,
        );
        assert_eq!(result.expect_err("refused").code, ErrorCode::Refused);
        assert!(
            !asked.get(),
            "presence is not asked of a sender that is refused"
        );
        assert_eq!(
            calls,
            ["prepare-policy", "append"],
            "only the attempt is logged"
        );
        assert_eq!(kinds, [KIND_GUARD_ALERT]);
        let (result, calls, _) = add_run(&Offer::Nothing, good(), AdminReply::Done, false);
        assert_eq!(result.expect_err("no presence").code, ErrorCode::Usage);
        assert_eq!(calls, ["prepare-policy"]);
        let (result, calls, _) = add_run(
            &Offer::Passphrase(&|| false),
            good(),
            AdminReply::Done,
            false,
        );
        assert_eq!(result.expect_err("wrong").code, ErrorCode::Refused);
        assert!(!calls.contains(&"commit-policy".to_owned()), "{calls:?}");
        let (result, calls, _) =
            add_run(&Offer::Passphrase(&|| true), good(), AdminReply::Done, true);
        assert_eq!(result.expect_err("log").code, ErrorCode::Failed);
        assert_eq!(calls, ["prepare-policy"], "no expect and no commit");
        let (result, calls, _) = add_run(
            &Offer::Passphrase(&|| true),
            AdminReply::Refused("a name in use".to_owned()),
            AdminReply::Done,
            false,
        );
        assert_eq!(result.expect_err("usage").code, ErrorCode::Usage);
        assert_eq!(calls, ["prepare-policy"]);
    }

    #[test]
    fn a_proposal_that_cannot_be_written_after_the_log_says_so() {
        let (result, ..) = add_run(
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Refused("the policy folder: PermissionDenied".to_owned()),
            false,
        );
        let failure = result.expect_err("failed");
        assert_eq!(failure.code, ErrorCode::Failed);
        assert!(failure.message.contains("is logged"), "{}", failure.message);
    }

    fn revoke_run(
        prepare: AdminReply,
        commit: AdminReply,
        ledger_fails: bool,
    ) -> (Result<(), Failure>, Vec<String>, Vec<u64>) {
        let log = RefCell::new(Vec::new());
        let decider = FakeDecider {
            log: &log,
            prepare,
            commit,
        };
        let mut ledger = FakeLedger {
            log: &log,
            kinds: Vec::new(),
            fails: ledger_fails,
        };
        let result = revoke_standing_rule(
            &decider,
            &mut ledger,
            &gate(),
            &who(Answer::Always),
            0,
            [3; 32],
        );
        let kinds = ledger.kinds;
        (result, log.into_inner(), kinds)
    }

    #[test]
    fn a_revoke_checks_the_sender_logs_a_tightening_without_presence_and_only_then_writes() {
        let (result, calls, kinds) = revoke_run(good(), AdminReply::Done, false);
        assert_eq!(result, Ok(()));
        assert_eq!(
            calls,
            ["prepare-revoke", "append", "expect", "commit-policy"],
            "no presence is asked for a tightening"
        );
        assert_eq!(kinds, [KIND_POLICY_CHANGE], "a protected entry (M-31)");
    }

    #[test]
    fn a_revoke_from_a_non_approver_that_the_log_refuses_or_that_cannot_be_written_says_so() {
        let (result, calls, kinds) = revoke_run(
            AdminReply::Refused(NOT_AN_APPROVER.to_owned()),
            AdminReply::Done,
            false,
        );
        assert_eq!(result.expect_err("refused").code, ErrorCode::Refused);
        assert_eq!(
            calls,
            ["prepare-revoke", "append"],
            "only the attempt is logged"
        );
        assert_eq!(kinds, [KIND_GUARD_ALERT]);
        let (result, calls, _) = revoke_run(good(), AdminReply::Done, true);
        assert_eq!(result.expect_err("log").code, ErrorCode::Failed);
        assert_eq!(calls, ["prepare-revoke"], "no expect and no commit");
        let (result, calls, _) = revoke_run(
            AdminReply::Refused("no such rule".to_owned()),
            AdminReply::Done,
            false,
        );
        assert_eq!(result.expect_err("usage").code, ErrorCode::Usage);
        assert_eq!(calls, ["prepare-revoke"]);
        let (result, ..) = revoke_run(
            good(),
            AdminReply::Refused("the policy folder: PermissionDenied".to_owned()),
            false,
        );
        assert!(result.expect_err("failed").message.contains("is logged"));
    }

    #[test]
    fn a_review_checks_the_asker_shows_presence_logs_and_only_then_clears() {
        let (result, calls, kinds) =
            review_run(&Offer::Passphrase(&|| true), AdminReply::Done, false);
        assert_eq!(result, Ok(()));
        assert_eq!(calls, ["check", "append", "clear"]);
        assert_eq!(kinds, [KIND_APPROVAL], "a protected entry");
    }

    #[test]
    fn a_review_without_presence_or_with_a_wrong_passphrase_clears_nothing() {
        let (result, calls, kinds) = review_run(&Offer::Nothing, AdminReply::Done, false);
        assert_eq!(result.expect_err("refused").code, ErrorCode::Usage);
        assert_eq!(
            (calls.as_slice(), kinds.len()),
            (&["check".to_owned()][..], 0)
        );
        let (result, calls, _) = review_run(&Offer::Passphrase(&|| false), AdminReply::Done, false);
        assert_eq!(result.expect_err("refused").code, ErrorCode::Refused);
        assert!(!calls.contains(&"clear".to_owned()), "{calls:?}");
    }

    #[test]
    fn a_review_from_what_is_not_an_approver_or_that_the_log_refuses_clears_nothing() {
        let (result, calls, _) = review_run(
            &Offer::Passphrase(&|| true),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned()),
            false,
        );
        assert_eq!(result.expect_err("refused").code, ErrorCode::Refused);
        assert!(!calls.contains(&"clear".to_owned()), "{calls:?}");
        let (result, calls, _) = review_run(&Offer::Passphrase(&|| true), AdminReply::Done, true);
        assert_eq!(result.expect_err("failed").code, ErrorCode::Failed);
        assert!(!calls.contains(&"clear".to_owned()), "{calls:?}");
    }

    #[test]
    fn once_is_logged_without_presence_and_then_committed() {
        let r = run(
            &who(Answer::Once),
            &Offer::Nothing,
            good(),
            AdminReply::Done,
            &gate(),
            false,
        );
        assert_eq!(r.result, Ok(()));
        assert_eq!(r.calls, ["prepare", "append", "commit"]);
        // Not the protected class: a presence-free answer cannot fill the room of the ones that
        // took presence (M-31).
        assert_eq!(r.kinds, [KIND_GUARD_ALERT]);
        assert_eq!(
            crypthix_log::class_of(r.kinds[0]),
            crypthix_log::Class::Ordinary
        );
    }

    #[test]
    fn deny_is_committed_and_logs_nothing() {
        let r = run(
            &who(Answer::Deny),
            &Offer::Nothing,
            good(),
            AdminReply::Done,
            &gate(),
            false,
        );
        assert_eq!(r.result, Ok(()));
        assert_eq!(r.calls, ["prepare", "commit"]);
        assert_eq!(r.kinds.len(), 0);
    }

    #[test]
    fn always_with_presence_logs_an_approval_and_a_policy_change_before_anything_changes() {
        let r = run(
            &who(Answer::Always),
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Done,
            &gate(),
            false,
        );
        assert_eq!(r.result, Ok(()));
        assert_eq!(r.calls, ["prepare", "append", "expect", "commit"]);
        assert_eq!(r.kinds, [KIND_APPROVAL, KIND_POLICY_CHANGE]);
    }

    #[test]
    fn always_without_presence_changes_nothing_and_a_wrong_passphrase_and_a_refused_polkit_read_alike()
     {
        let wrong = run(
            &who(Answer::Always),
            &Offer::Passphrase(&|| false),
            good(),
            AdminReply::Done,
            &gate(),
            false,
        );
        let polkit = run(
            &who(Answer::Always),
            &Offer::Polkit(PolkitSubject {
                pid: 31,
                start_ticks: 5,
                uid: 1000,
            }),
            good(),
            AdminReply::Done,
            &gate(),
            false,
        );
        assert_eq!(wrong.result, polkit.result);
        let failure = wrong.result.expect_err("refused");
        assert_eq!(failure.message, crypthix_api::presence::NOT_PRESENT);
        // Nothing was written or committed; the first failure is logged as an attempt.
        assert_eq!(wrong.calls, ["prepare", "append"]);
        assert_eq!(wrong.kinds, [KIND_GUARD_ALERT]);
        let none = run(
            &who(Answer::Always),
            &Offer::Nothing,
            good(),
            AdminReply::Done,
            &gate(),
            false,
        );
        assert_eq!(none.result.expect_err("refused").code, ErrorCode::Usage);
        assert_eq!(none.calls, ["prepare"]);
    }

    #[test]
    fn failed_presence_is_slowed_and_the_log_gets_a_logarithm_of_the_attempts() {
        let shared = gate();
        let mut logged = 0;
        for n in 1..=16 {
            let mut at = who(Answer::Always);
            at.now_ms = 1_000_000 * n;
            let r = run(
                &at,
                &Offer::Passphrase(&|| false),
                good(),
                AdminReply::Done,
                &shared,
                false,
            );
            assert!(r.result.is_err());
            logged += r.kinds.len();
        }
        // Failures 1, 2, 4, 8 and 16 are entries.
        assert_eq!(logged, 5);
        // Right after a streak, even the right passphrase waits.
        let mut at = who(Answer::Always);
        at.now_ms = 16_000_000;
        let ran = std::cell::Cell::new(false);
        let r = run(
            &at,
            &Offer::Passphrase(&|| {
                ran.set(true);
                true
            }),
            good(),
            AdminReply::Done,
            &shared,
            false,
        );
        assert!(
            r.result
                .expect_err("waits")
                .message
                .starts_with("too many attempts")
        );
        assert!(!ran.get(), "no derivation while the user waits");
        assert_eq!(r.calls, ["prepare"]);
    }

    #[test]
    fn what_is_not_an_approver_is_refused_counted_and_logged_once() {
        let shared = gate();
        let refuse = AdminReply::Refused(NOT_AN_APPROVER.to_owned());
        let r = run(
            &who(Answer::Once),
            &Offer::Nothing,
            refuse.clone(),
            AdminReply::Done,
            &shared,
            false,
        );
        assert_eq!(r.result.expect_err("refused").message, NOT_AN_APPROVER);
        assert_eq!(r.calls, ["prepare", "append"]);
        assert_eq!(r.kinds, [KIND_GUARD_ALERT]);
        assert_eq!(shared.lock().expect("lock").refusals(1000), 1);
        // A prompt that is gone is not an attack and costs the user nothing.
        let gone = run(
            &who(Answer::Once),
            &Offer::Nothing,
            AdminReply::Refused("no such prompt".to_owned()),
            AdminReply::Done,
            &shared,
            false,
        );
        assert!(gone.result.is_err());
        assert_eq!(gone.kinds.len(), 0);
        assert_eq!(shared.lock().expect("lock").refusals(1000), 1);
    }

    #[test]
    fn a_log_that_fails_stops_the_change_and_a_late_failure_says_the_defaults_apply() {
        let r = run(
            &who(Answer::Always),
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Done,
            &gate(),
            true,
        );
        let failure = r.result.expect_err("fails");
        assert!(failure.message.contains("nothing was changed"));
        assert_eq!(r.calls, ["prepare"], "no expect, no commit");
        let late = run(
            &who(Answer::Always),
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Refused("the policy folder: PermissionDenied".to_owned()),
            &gate(),
            false,
        );
        let message = late.result.expect_err("fails").message;
        assert!(message.contains("defaults apply"), "{message}");
        assert_eq!(late.kinds, [KIND_APPROVAL, KIND_POLICY_CHANGE]);
    }

    #[test]
    fn polkit_authorises_a_process_with_a_start_time_and_never_one_without() {
        let polkit = Mock(PolkitAnswer::Authorized);
        let subject = |start_ticks| {
            Offer::Polkit(PolkitSubject {
                pid: 31,
                start_ticks,
                uid: 1000,
            })
        };
        let shown = run_with(
            &polkit,
            &who(Answer::Always),
            &subject(5),
            good(),
            AdminReply::Done,
            &gate(),
            false,
        );
        assert_eq!(shown.result, Ok(()));
        // The start time could not be read: the process may be another one with that ID.
        let unknown = run_with(
            &polkit,
            &who(Answer::Always),
            &subject(0),
            good(),
            AdminReply::Done,
            &gate(),
            false,
        );
        assert_eq!(
            unknown.result.expect_err("refused").message,
            crypthix_api::presence::NOT_PRESENT
        );
        assert_eq!(unknown.calls, ["prepare", "append"]);
    }

    #[test]
    fn a_polkit_dialog_that_nobody_answers_holds_the_gate_for_no_one() {
        // A14: the check runs between two short locks, so the next user's attempt is not held.
        struct Blocked(
            std::sync::mpsc::Sender<()>,
            Mutex<std::sync::mpsc::Receiver<()>>,
        );
        impl PolkitCheck for Blocked {
            fn check(&self, _: &PolkitSubject, _: &[u8; 32]) -> PolkitAnswer {
                let _ = self.0.send(());
                let _ = self
                    .1
                    .lock()
                    .expect("lock")
                    .recv_timeout(std::time::Duration::from_secs(20));
                PolkitAnswer::Refused
            }
        }
        let shared = std::sync::Arc::new(gate());
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let first = {
            let shared = std::sync::Arc::clone(&shared);
            std::thread::spawn(move || {
                let polkit = Blocked(started_tx, Mutex::new(release_rx));
                run_with(
                    &polkit,
                    &who(Answer::Always),
                    &Offer::Polkit(PolkitSubject {
                        pid: 31,
                        start_ticks: 5,
                        uid: 1000,
                    }),
                    good(),
                    AdminReply::Done,
                    &shared,
                    false,
                )
                .result
            })
        };
        started_rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the first check is running");
        // While it waits, another user's attempt goes through the same gate at once.
        let mut other = who(Answer::Always);
        other.uid = 1001;
        let second = run(
            &other,
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Done,
            &shared,
            false,
        );
        assert_eq!(second.result, Ok(()));
        release_tx.send(()).expect("released");
        assert!(first.join().expect("joined").is_err());
    }

    fn playbook_run(
        what: &str,
        offer: &Offer<'_>,
        prepare: AdminReply,
        commit: AdminReply,
        ledger_fails: bool,
    ) -> (Result<(), Failure>, Vec<String>, Vec<u64>) {
        let log = RefCell::new(Vec::new());
        let decider = FakeDecider {
            log: &log,
            prepare,
            commit,
        };
        let mut ledger = FakeLedger {
            log: &log,
            kinds: Vec::new(),
            fails: ledger_fails,
        };
        let polkit = Mock(PolkitAnswer::Refused);
        let result = match what {
            "unfreeze" => unfreeze(
                &decider,
                &mut ledger,
                &gate(),
                &polkit,
                &who(Answer::Always),
                offer,
                Some([6; 32]),
            ),
            _ => change_guard_settings(
                &decider,
                &mut ledger,
                &gate(),
                &polkit,
                &who(Answer::Always),
                offer,
                b"[playbook]\n",
            ),
        };
        let kinds = ledger.kinds;
        (result, log.into_inner(), kinds)
    }

    #[test]
    fn an_unfreeze_checks_the_asker_shows_presence_logs_and_only_then_lifts() {
        let (result, calls, kinds) = playbook_run(
            "unfreeze",
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Done,
            false,
        );
        assert_eq!(result, Ok(()));
        assert_eq!(calls, ["unfreeze-check", "append", "unfreeze"]);
        assert_eq!(
            kinds,
            [KIND_APPROVAL],
            "a protected entry in the same commit"
        );
    }

    #[test]
    fn an_unfreeze_without_presence_from_a_non_approver_or_that_the_log_refuses_lifts_nothing() {
        let (result, calls, kinds) =
            playbook_run("unfreeze", &Offer::Nothing, good(), AdminReply::Done, false);
        assert_eq!(result.expect_err("refused").code, ErrorCode::Usage);
        assert_eq!(
            (calls.as_slice(), kinds.len()),
            (&["unfreeze-check".to_owned()][..], 0)
        );
        let (result, calls, _) = playbook_run(
            "unfreeze",
            &Offer::Passphrase(&|| false),
            good(),
            AdminReply::Done,
            false,
        );
        assert_eq!(result.expect_err("refused").code, ErrorCode::Refused);
        assert!(!calls.contains(&"unfreeze".to_owned()), "{calls:?}");
        let (result, calls, kinds) = playbook_run(
            "unfreeze",
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned()),
            false,
        );
        assert_eq!(result.expect_err("refused").code, ErrorCode::Refused);
        assert!(!calls.contains(&"unfreeze".to_owned()), "{calls:?}");
        assert_eq!(
            kinds,
            [crypthix_log::KIND_GUARD_ALERT],
            "the attempt is logged"
        );
        let (result, calls, _) = playbook_run(
            "unfreeze",
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Done,
            true,
        );
        assert_eq!(result.expect_err("failed").code, ErrorCode::Failed);
        assert!(!calls.contains(&"unfreeze".to_owned()), "{calls:?}");
    }

    #[test]
    fn a_guard_settings_change_takes_presence_and_is_logged_before_it_is_put_in_force() {
        let (result, calls, kinds) = playbook_run(
            "guard",
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Done,
            false,
        );
        assert_eq!(result, Ok(()));
        assert_eq!(calls, ["prepare-guard", "append", "guard-config"]);
        assert_eq!(kinds, [KIND_APPROVAL], "never a policy change");
        let (result, calls, _) =
            playbook_run("guard", &Offer::Nothing, good(), AdminReply::Done, false);
        assert_eq!(result.expect_err("refused").code, ErrorCode::Usage);
        assert_eq!(calls, ["prepare-guard"]);
        let (result, calls, _) = playbook_run(
            "guard",
            &Offer::Passphrase(&|| true),
            good(),
            AdminReply::Done,
            true,
        );
        assert_eq!(result.expect_err("failed").code, ErrorCode::Failed);
        assert_eq!(calls, ["prepare-guard"], "no log, no change");
        let (result, calls, _) = playbook_run(
            "guard",
            &Offer::Passphrase(&|| true),
            AdminReply::Refused("guard.toml is refused".to_owned()),
            AdminReply::Done,
            false,
        );
        assert_eq!(result.expect_err("usage").code, ErrorCode::Usage);
        assert_eq!(calls, ["prepare-guard"]);
    }

    fn withdraw_run(
        prepare: AdminReply,
        commit: AdminReply,
        ledger_fails: bool,
    ) -> (Result<bool, Failure>, Vec<String>, Vec<u64>) {
        let log = RefCell::new(Vec::new());
        let decider = FakeDecider {
            log: &log,
            prepare,
            commit,
        };
        let mut ledger = FakeLedger {
            log: &log,
            kinds: Vec::new(),
            fails: ledger_fails,
        };
        let summary = crypthix_log::DenySummary {
            program: [4; 32],
            path: [0; 32],
            operation: crypthix_log::OP_RESPONSE_REVOKE,
            count: 1,
            since: 5,
            until: 5,
            tree: Vec::new(),
        };
        let result = withdraw_on_emergency(&decider, &mut ledger, 1000, &summary, Presence::None);
        let kinds = ledger.kinds;
        (result, log.into_inner(), kinds)
    }

    #[test]
    fn a_withdrawal_logs_the_tightening_and_the_revocation_in_one_commit_before_the_file_changes() {
        let (result, calls, kinds) = withdraw_run(good(), AdminReply::Done, false);
        assert_eq!(result, Ok(true));
        assert_eq!(
            calls,
            ["prepare-withdraw", "append", "expect", "commit-policy"]
        );
        assert_eq!(kinds, [KIND_POLICY_CHANGE, KIND_GUARD_ALERT], "one commit");
    }

    #[test]
    fn nothing_to_withdraw_or_a_program_of_the_user_logs_nothing_and_a_failing_log_changes_nothing()
    {
        let (result, calls, kinds) = withdraw_run(
            AdminReply::Refused("nothing to withdraw".to_owned()),
            AdminReply::Done,
            false,
        );
        assert_eq!(result, Ok(false));
        assert_eq!(
            (calls.as_slice(), kinds.len()),
            (&["prepare-withdraw".to_owned()][..], 0)
        );
        let (result, calls, _) = withdraw_run(good(), AdminReply::Done, true);
        assert_eq!(result.expect_err("failed").code, ErrorCode::Failed);
        assert_eq!(
            calls,
            ["prepare-withdraw"],
            "no file change without the log"
        );
        let (result, calls, _) =
            withdraw_run(good(), AdminReply::Refused("disk".to_owned()), false);
        assert!(
            result
                .expect_err("failed")
                .message
                .contains("defaults apply")
        );
        assert_eq!(calls.len(), 4);
    }

    /// A ledger that keeps what it was given, to read the entry back.
    struct Recording<'a> {
        log: &'a RefCell<Vec<String>>,
        drafts: Vec<Draft>,
    }

    impl Ledger for Recording<'_> {
        fn append(&mut self, drafts: Vec<Draft>) -> Result<(), String> {
            self.log.borrow_mut().push("append".to_owned());
            self.drafts.extend(drafts);
            Ok(())
        }
    }

    type TpmRun = (Result<(), Failure>, Vec<String>, Vec<Draft>);

    fn tpm_run(
        offer: &Offer<'_>,
        check: AdminReply,
        prepare_fails: bool,
        apply_fails: bool,
    ) -> TpmRun {
        let log = RefCell::new(Vec::new());
        let decider = FakeDecider {
            log: &log,
            prepare: good(),
            commit: check,
        };
        let mut ledger = Recording {
            log: &log,
            drafts: Vec::new(),
        };
        let result = protected_change(
            &decider,
            &mut ledger,
            &gate(),
            &Mock(PolkitAnswer::Refused),
            &who(Answer::Always),
            offer,
            ProtectedAction::TpmEnrol,
            || {
                log.borrow_mut().push("prepare".to_owned());
                if prepare_fails {
                    Err(fail(
                        ErrorCode::Usage,
                        "the recovery text is not this vault's",
                    ))
                } else {
                    Ok((7_u8, [9; 32]))
                }
            },
            |seven| {
                assert_eq!(seven, 7, "what prepare made goes to apply");
                log.borrow_mut().push("apply".to_owned());
                if apply_fails {
                    Err(fail(ErrorCode::Failed, "the TPM is locked out"))
                } else {
                    Ok(())
                }
            },
        );
        let calls = log.borrow().clone();
        (result, calls, ledger.drafts)
    }

    /// A polkit that remembers the action hash it was asked about.
    struct Seeing<'a>(&'a RefCell<Vec<[u8; 32]>>);

    impl PolkitCheck for Seeing<'_> {
        fn check(&self, _: &PolkitSubject, action: &[u8; 32]) -> PolkitAnswer {
            self.0.borrow_mut().push(*action);
            PolkitAnswer::Authorized
        }
    }

    /// R-77: the verdict of polkit names the change. Two enrolments that differ in what they
    /// change (here the digest `prepare` gives) are two actions, and so are two kinds.
    #[test]
    fn the_polkit_action_of_a_tpm_change_names_what_it_changes() {
        let seen = RefCell::new(Vec::new());
        let run = |action: ProtectedAction, digest: [u8; 32]| {
            let log = RefCell::new(Vec::new());
            let decider = FakeDecider {
                log: &log,
                prepare: good(),
                commit: AdminReply::Done,
            };
            let mut ledger = Recording {
                log: &log,
                drafts: Vec::new(),
            };
            protected_change(
                &decider,
                &mut ledger,
                &gate(),
                &Seeing(&seen),
                &who(Answer::Always),
                &Offer::Polkit(PolkitSubject {
                    pid: 5,
                    start_ticks: 6,
                    uid: 1000,
                }),
                action,
                || Ok(((), digest)),
                |()| Ok(()),
            )
            .expect("changes");
        };
        run(ProtectedAction::TpmEnrol, [1; 32]);
        run(ProtectedAction::TpmEnrol, [1; 32]);
        run(ProtectedAction::TpmEnrol, [2; 32]);
        run(ProtectedAction::TpmReseal, [1; 32]);
        let seen = seen.into_inner();
        assert_eq!(seen[0], seen[1], "the same change is the same action");
        assert_ne!(seen[0], seen[2], "another change is another action");
        assert_ne!(seen[0], seen[3], "another kind is another action");
    }

    #[test]
    fn a_tpm_change_checks_the_asker_prepares_shows_presence_logs_and_only_then_applies() {
        let (result, calls, drafts) =
            tpm_run(&Offer::Passphrase(&|| true), AdminReply::Done, false, false);
        assert_eq!(result, Ok(()));
        assert_eq!(calls, ["check", "prepare", "append", "apply"]);
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].kind, KIND_APPROVAL, "a protected entry");
        let record = AdminRecord::decode(&drafts[0].details).expect("reads");
        assert_eq!(record.action, ProtectedAction::TpmEnrol);
        assert_eq!(record.presence, Presence::Passphrase);
        assert_eq!(record.approver_uid, 1000);
        assert_eq!(
            record.policy,
            Some(tagged_hash(ProtectedAction::TpmEnrol.name(), &[9; 32])),
            "the entry names the change it approved (R-77)"
        );
    }

    #[test]
    fn a_tpm_change_without_presence_or_with_a_wrong_passphrase_applies_nothing() {
        let (result, calls, drafts) = tpm_run(&Offer::Nothing, AdminReply::Done, false, false);
        assert_eq!(result.expect_err("refused").code, ErrorCode::Usage);
        assert_eq!(calls, ["check", "prepare"]);
        assert_eq!(drafts.len(), 0);
        let (result, calls, drafts) = tpm_run(
            &Offer::Passphrase(&|| false),
            AdminReply::Done,
            false,
            false,
        );
        assert_eq!(result.expect_err("refused").code, ErrorCode::Refused);
        assert!(!calls.contains(&"apply".to_owned()), "{calls:?}");
        assert!(
            drafts.iter().all(|d| d.kind != KIND_APPROVAL),
            "no approval for a presence that failed"
        );
    }

    #[test]
    fn a_tpm_change_from_what_is_not_an_approver_runs_nothing() {
        let (result, calls, drafts) = tpm_run(
            &Offer::Passphrase(&|| true),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned()),
            false,
            false,
        );
        assert_eq!(result.expect_err("refused").code, ErrorCode::Refused);
        // The refused attempt is logged in the ordinary quota, as for a prompt; nothing else runs.
        assert_eq!(
            calls,
            ["check", "append"],
            "not even the vault's checks run"
        );
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].kind, KIND_GUARD_ALERT);
    }

    #[test]
    fn a_tpm_change_that_fails_its_checks_asks_for_no_presence() {
        let asked = std::cell::Cell::new(false);
        let (result, calls, drafts) = tpm_run(
            &Offer::Passphrase(&|| {
                asked.set(true);
                true
            }),
            AdminReply::Done,
            true,
            false,
        );
        assert!(result.is_err());
        assert!(!asked.get(), "the passphrase is not checked for a bad text");
        assert_eq!(calls, ["check", "prepare"]);
        assert_eq!(drafts.len(), 0);
    }

    #[test]
    fn a_tpm_change_that_fails_after_the_log_says_the_entry_is_there() {
        let (result, calls, drafts) =
            tpm_run(&Offer::Passphrase(&|| true), AdminReply::Done, false, true);
        let failure = result.expect_err("failed");
        assert_eq!(failure.code, ErrorCode::Failed);
        assert!(failure.message.contains("is logged"), "{}", failure.message);
        assert_eq!(calls, ["check", "prepare", "append", "apply"]);
        assert_eq!(drafts.len(), 1);
    }
}

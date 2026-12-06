//! The key holder's part of prompts and protected changes (A3, A14, M-7, M-31): its channel to
//! the decider, the log writes an answer makes, the hash of the policy the log names, and the
//! summaries of denials.

use std::fmt::Write;
use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, TryLockError};
use std::time::{Duration, Instant};

use crypthix_api::admin_channel::{AdminAsk, AdminReply, MAX_ADMIN, PromptRecord};
use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::frame::FrameError;
use crypthix_api::internal::HolderReply;
use crypthix_api::presence::{POLKIT_WAIT, PolkitAnswer, PolkitCheck, PolkitSubject};
use crypthix_api::request::{ErrorCode, Field};
use crypthix_fs::vault_backend::SharedVault;
use crypthix_hardening::bpf::watch::{Look, Watch};
use crypthix_log::{
    AdminRecord, DenySummary, Draft, KIND_APPROVAL, KIND_GUARD_ALERT, OP_GUARD_LOST,
    OP_RESPONSE_REVOKE, OP_RESPONSE_ROTATE, OP_RESPONSE_THROTTLE, Presence, ProtectedAction,
    TaintSet,
};
use crypthix_vault::held::HeldVault;

use crate::approve::{Decider, Ledger};
use crate::mode::GuardView;

/// How long the key holder waits for one answer of the decider.
const DECIDER_WAIT: Duration = Duration::from_secs(10);
/// The longest list of prompts one reply shows, in bytes of text (a field holds 4,096).
const MAX_LIST_TEXT: usize = 3_800;

/// The key holder's end of the channel to the decider, and how many late answers it still owes
/// a read: one slow answer is no reason to end prompts for the whole daemon, so a timeout
/// leaves the channel open and the next call first reads away the answer that came late.
pub struct AdminLink {
    link: Mutex<(Option<UnixStream>, u32)>,
    wait: Duration,
}

impl Default for AdminLink {
    fn default() -> Self {
        Self {
            link: Mutex::new((None, 0)),
            wait: DECIDER_WAIT,
        }
    }
}

/// The longest message `notify` sends: small enough for the socket to take whole or refuse.
const MAX_NOTIFY: usize = 128;
/// The most late answers waited for: past this the channel is closed for good.
const MAX_OWED: u32 = 8;

fn timed_out(error: &FrameError) -> bool {
    matches!(error, FrameError::Io(e) if matches!(e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
}

impl AdminLink {
    /// Takes the channel the front made; false if there is one already.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the link, which is a bug.
    pub fn attach(&self, stream: UnixStream) -> bool {
        let mut held = self.link.lock().expect("the admin link is not poisoned");
        if held.0.is_some() {
            return false;
        }
        *held = (Some(stream), 0);
        true
    }
}

impl AdminLink {
    /// Whether the front has handed over the channel to the decider.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the link, which is a bug.
    pub fn attached(&self) -> bool {
        self.link
            .lock()
            .expect("the admin link is not poisoned")
            .0
            .is_some()
    }

    /// Tells the decider something that needs no answer, without waiting for anything: dropped
    /// (`false`) when the channel is busy with a call, has none, or has no room for the message.
    /// The channel is made non-blocking for the one send under the same lock every call takes,
    /// and a message of this kind is a few dozen bytes sent in one piece, so it is written whole
    /// or not at all and never leaves half a frame for the next call to trip over.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the link, which is a bug.
    pub fn notify(&self, ask: &AdminAsk) -> bool {
        let mut held = match self.link.try_lock() {
            Ok(held) => held,
            Err(TryLockError::WouldBlock) => return false,
            Err(TryLockError::Poisoned(_)) => panic!("the admin link is not poisoned"),
        };
        let Some(stream) = held.0.as_ref() else {
            return false;
        };
        let Ok(bytes) = ask.encode() else {
            return false;
        };
        if bytes.len() > MAX_NOTIFY || stream.set_nonblocking(true).is_err() {
            return false;
        }
        let sent = send_frame(stream, &bytes, &[]);
        let back = stream.set_nonblocking(false);
        match (sent, back) {
            (Ok(()), Ok(())) => true,
            (Err(e), Ok(())) if e.kind() == std::io::ErrorKind::WouldBlock => false,
            _ => {
                held.0 = None;
                false
            }
        }
    }
}

impl Decider for AdminLink {
    fn call(&self, ask: &AdminAsk) -> Result<AdminReply, String> {
        let unanswered = || "the decider did not answer".to_owned();
        let mut held = self.link.lock().expect("the admin link is not poisoned");
        let (slot, owed) = &mut *held;
        let stream = slot.as_ref().ok_or_else(unanswered)?;
        stream
            .set_read_timeout(Some(self.wait))
            .map_err(|_| unanswered())?;
        // Answers that came after their question gave up are read away first, in order.
        while *owed > 0 {
            match recv_frame(stream, MAX_ADMIN, 0) {
                Ok(_) => *owed -= 1,
                Err(e) if timed_out(&e) => return Err(unanswered()),
                Err(_) => {
                    *slot = None;
                    return Err(unanswered());
                }
            }
        }
        let sent = ask
            .encode()
            .ok()
            .and_then(|bytes| send_frame(stream, &bytes, &[]).ok());
        if sent.is_none() {
            *slot = None;
            return Err(unanswered());
        }
        match recv_frame(stream, MAX_ADMIN, 0) {
            Ok((body, _)) => AdminReply::decode(&body).map_err(|_| {
                // Not an answer of the protocol: the two sides no longer agree.
                *slot = None;
                unanswered()
            }),
            Err(e) if timed_out(&e) && *owed < MAX_OWED => {
                *owed += 1;
                Err(unanswered())
            }
            Err(_) => {
                *slot = None;
                Err(unanswered())
            }
        }
    }
}

/// The log of a vault the owner thread holds, as an answer writes it.
pub struct VaultLedger<'a> {
    /// The vault, locked only for each append.
    pub vault: &'a SharedVault,
    /// The time of the entries, in Unix seconds.
    pub now: u64,
}

impl Ledger for VaultLedger<'_> {
    fn append(&mut self, drafts: Vec<Draft>) -> Result<(), String> {
        let mut guard = self
            .vault
            .lock()
            .map_err(|_| "the vault was given up".to_owned())?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "the vault was given up".to_owned())?;
        vault
            .append_log(drafts, self.now)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Tells the decider which policy hash the log names for `uid`, so a policy file is held to it
/// (M-7). A log that cannot be read says none: the file is then not used.
pub fn push_expected(link: &AdminLink, uid: u32, vault: &SharedVault) {
    let policy = vault
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(HeldVault::latest_policy))
        .and_then(Result::ok)
        .flatten();
    let _ = link.call(&AdminAsk::Expect { uid, policy });
    push_guard_settings(link, uid, vault);
}

/// Asks the decider to look at the machine's swap and to start the leak notices of this unlock
/// afresh (A9, M-27). Nothing comes back but "done": what it found is shown as a notice, and a
/// decider that cannot be reached is the case every other call here already handles.
pub fn push_leak_check(link: &AdminLink, uid: u32) {
    let _ = link.call(&AdminAsk::LeakCheck { uid });
}

/// Tells the decider which `guard.toml` hash the log names for `uid` (A8): the decider uses the
/// file only if its hash is this one. A log that cannot be read, or that never named one, says
/// none, so the safe defaults hold and nothing fails open.
pub fn push_guard_settings(link: &AdminLink, uid: u32, vault: &SharedVault) {
    let accepted = vault
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(HeldVault::latest_guard_settings))
        .and_then(Result::ok)
        .flatten()
        .flatten();
    let _ = link.call(&AdminAsk::GuardConfig { uid, accepted });
}

/// The key holder's polkit check: it starts no process (M-56) and asks the decider, which runs
/// `pkcheck` on a thread of its own and with a time limit ([`crate::polkit`]). The verdict counts
/// only if it is for the subject and the action hash asked about; anything else, a decider that
/// does not answer and a check that does not end in time are no presence (F-117).
pub struct DeciderPolkit<'a> {
    link: &'a AdminLink,
    every: Duration,
    give_up: Duration,
}

impl<'a> DeciderPolkit<'a> {
    /// A check over `link`, polling every 100 ms for as long as `pkcheck` may take and a little
    /// more.
    #[must_use]
    pub const fn new(link: &'a AdminLink) -> Self {
        Self {
            link,
            every: Duration::from_millis(100),
            give_up: Duration::from_secs(POLKIT_WAIT.as_secs() + 5),
        }
    }
}

impl PolkitCheck for DeciderPolkit<'_> {
    fn check(&self, subject: &PolkitSubject, action: &[u8; 32]) -> PolkitAnswer {
        let ours = |reply: &AdminReply| {
            matches!(reply, AdminReply::Polkit { subject: s, action: a, .. }
                if s == subject && a == action)
        };
        let started = self.link.call(&AdminAsk::PolkitStart {
            subject: *subject,
            action: *action,
        });
        if !matches!(&started, Ok(reply) if ours(reply)) {
            return PolkitAnswer::Unavailable;
        }
        let deadline = Instant::now() + self.give_up;
        while Instant::now() < deadline {
            std::thread::sleep(self.every);
            match self.link.call(&AdminAsk::PolkitPoll {
                subject: *subject,
                action: *action,
            }) {
                Ok(AdminReply::Polkit { answer: None, .. }) => {}
                Ok(reply @ AdminReply::Polkit { .. }) if ours(&reply) => {
                    if let AdminReply::Polkit {
                        answer: Some(answer),
                        ..
                    } = reply
                    {
                        return answer;
                    }
                }
                _ => return PolkitAnswer::Unavailable,
            }
        }
        PolkitAnswer::Unavailable
    }
}

/// The most summaries kept for a log that will not take them, and the most one append writes.
pub const MAX_BACKLOG: usize = 1024;
const APPEND_AT_ONCE: usize = 64;

/// The two clocks of a look at the guard: the watch spaces its alerts on the monotonic one (the
/// wall clock can be set back, M-28), and the entry names the wall time.
#[derive(Clone, Copy, Debug)]
pub struct Clocks {
    /// Seconds on a clock that never goes back.
    pub monotonic: u64,
    /// Unix seconds.
    pub wall: u64,
}

/// One look at the root helper's guard (O4, M-28): `view` is what the helper said at `clocks`. The
/// change from whole to not whole, and only that, adds one `GuardAlert` summary of
/// [`OP_GUARD_LOST`] to `backlog`, which is the path every other alert takes to the log and has
/// its bound; the watch holds a second loss inside [`MIN_GAP_SECS`](crypthix_hardening::bpf::watch::MIN_GAP_SECS)
/// back, so a guard that flaps does not fill the log. It never decides anything about service:
/// the mode reads Degraded because the evidence says so. Returns whether a loss was told.
pub fn guard_heartbeat(
    watch: &mut Watch,
    view: &GuardView,
    clocks: Clocks,
    backlog: &mut Vec<Vec<u8>>,
) -> bool {
    let GuardView::Down(_) = view else {
        watch.observe(Look::Whole, clocks.monotonic);
        return false;
    };
    if watch.observe(Look::NotWhole, clocks.monotonic).is_none() {
        return false;
    }
    let summary = DenySummary {
        program: [0; 32],
        path: [0; 32],
        operation: OP_GUARD_LOST,
        count: 1,
        since: clocks.wall,
        until: clocks.wall,
        tree: Vec::new(),
    };
    match summary.encode() {
        Ok(bytes) => {
            backlog.push(bytes);
            true
        }
        Err(_) => false,
    }
}

/// The denial summaries the decider has for `uid`, written to the log as entries of the ordinary
/// quota. A summary the log refuses stays in `backlog` for the next flush, up to
/// [`MAX_BACKLOG`]; the ones past that are the oldest kept, so the newest are never the lost.
/// Returns whether the vault changed.
pub fn flush_denials(
    link: &AdminLink,
    uid: u32,
    vault: &SharedVault,
    now: u64,
    backlog: &mut Vec<Vec<u8>>,
    told: &mut dyn FnMut(&DenySummary),
) -> bool {
    if let Ok(AdminReply::Summaries(list)) = link.call(&AdminAsk::Summaries { uid }) {
        // The decider is a process that may be confused or taken over (M-56): only bytes that
        // are a deny summary are written, and as the key holder encodes them, so nothing it
        // sends can take the form of an approval or any other record (M-31, F-116).
        let summaries: Vec<DenySummary> = list
            .iter()
            .filter_map(|bytes| DenySummary::decode(bytes).ok())
            .collect();
        // shortcut: a response is told when the decider counts it, before the key holder has
        // applied it (a rotation can still fail); upgrade when notices must follow the log only.
        summaries.iter().for_each(&mut *told);
        let (responses, plain): (Vec<_>, Vec<_>) = summaries
            .into_iter()
            .partition(|s| (OP_RESPONSE_THROTTLE..=OP_RESPONSE_REVOKE).contains(&s.operation));
        backlog.extend(plain.iter().filter_map(|s| s.encode().ok()));
        let (revokes, responses): (Vec<_>, Vec<_>) = responses
            .into_iter()
            .partition(|s| s.operation == OP_RESPONSE_REVOKE);
        apply_responses(vault, now, &responses, backlog);
        // After the rotation, the approvals of the program that caused it are withdrawn.
        for revoke in &revokes {
            withdraw(link, vault, now, uid, revoke);
        }
    }
    if backlog.len() > MAX_BACKLOG {
        backlog.drain(..backlog.len() - MAX_BACKLOG);
    }
    let mut changed = false;
    while !backlog.is_empty() {
        let take = backlog.len().min(APPEND_AT_ONCE);
        let drafts = backlog[..take]
            .iter()
            .map(|details| Draft {
                kind: KIND_GUARD_ALERT,
                details: details.clone(),
            })
            .collect();
        let written = vault
            .lock()
            .ok()
            .and_then(|mut guard| guard.as_mut().map(|v| v.append_log(drafts, now)))
            .is_some_and(|result| result.is_ok());
        if !written {
            break;
        }
        backlog.drain(..take);
        changed = true;
    }
    changed
}

/// Opens the incidents the log's guard entries call for (A15): a freeze, or enough anomalies of
/// one program, that no open incident covers. Only the signed log decides, so nothing the
/// decider or a caller says can open one, and opening one takes nothing from the response
/// budget. A vault that keeps no snapshots, or a failure, opens nothing and says nothing: the
/// next flush looks again. Returns the numbers of the incidents opened.
pub fn open_incidents_numbered(vault: &SharedVault, now: u64) -> Vec<u64> {
    vault
        .lock()
        .ok()
        .and_then(|mut guard| guard.as_mut().map(|v| v.incident_open_due(now)))
        .and_then(Result::ok)
        .unwrap_or_default()
}

/// [`open_incidents_numbered`], told as whether one was opened.
pub fn open_incidents(vault: &SharedVault, now: u64) -> bool {
    !open_incidents_numbered(vault, now).is_empty()
}

/// Withdraws the approvals of the program an emergency named, through the policy path: the log
/// gets the tightening and the revocation in one commit and only then does the decider change
/// the file. A failure is told on standard error without any program or path, and never kept as
/// an entry: no entry may say a revocation that did not happen.
fn withdraw(link: &AdminLink, vault: &SharedVault, now: u64, uid: u32, summary: &DenySummary) {
    let mut ledger = VaultLedger { vault, now };
    if let Err(failure) = crate::approve::withdraw_on_emergency(
        link,
        &mut ledger,
        uid,
        summary,
        crypthix_log::Presence::None,
    ) {
        let _ = writeln!(
            std::io::stderr(),
            "crypthixd: a revocation could not be applied for user {uid}: {}",
            failure.message
        );
    }
}

/// The playbook's responses the decider counted (A8): the key holder applies the part that is
/// its own, a pin with the log entry of a freeze in one commit and the rotation of an emergency,
/// and writes what it applied. A freeze it could not apply stays in the backlog as a plain
/// entry (the decider did freeze); a rotation that failed is not written, since no entry may say
/// a rotation that did not happen.
fn apply_responses(
    vault: &SharedVault,
    now: u64,
    responses: &[DenySummary],
    backlog: &mut Vec<Vec<u8>>,
) {
    if responses.is_empty() {
        return;
    }
    let list: Vec<crypthix_vault::snapshot::Response> = responses
        .iter()
        .map(|s| crypthix_vault::snapshot::Response {
            operation: s.operation,
            program: s.program,
            path: s.path,
            tree: s.tree.clone(),
        })
        .collect();
    let applied = vault
        .lock()
        .ok()
        .and_then(|mut guard| guard.as_mut().map(|v| v.apply_responses(now, &list)));
    if !matches!(applied, Some(Ok(_))) {
        let _ = writeln!(
            std::io::stderr(),
            "crypthixd: a response of the playbook could not be applied"
        );
        backlog.extend(
            responses
                .iter()
                .filter(|s| s.operation != OP_RESPONSE_ROTATE)
                .filter_map(|s| s.encode().ok()),
        );
    }
}

/// The record of a set of tainted projects, as the key holder writes it: the action, the user it
/// serves and nothing else of what a decider might have put in (M-31, M-56).
fn taint_record(
    uid: u32,
    action: ProtectedAction,
    set: TaintSet,
    presence: Presence,
) -> AdminRecord {
    AdminRecord {
        action,
        answer: None,
        presence,
        approver_uid: uid,
        approver_program: [0; 32],
        subject_program: None,
        subject_path: None,
        operation: None,
        policy: None,
        previous_policy: None,
        taint: Some(set),
        snapshot_seq: None,
        pending_id: None,
        windows: None,
    }
}

/// The record that says `set` is what is tainted now, or a review: for the log and for the
/// decider's restore.
///
/// # Errors
///
/// `Limit` for a set over its bounds.
pub fn taint_details(
    uid: u32,
    action: ProtectedAction,
    set: TaintSet,
    presence: Presence,
) -> Result<Vec<u8>, crypthix_types::format_error::FormatError> {
    taint_record(uid, action, set, presence).encode()
}

/// The set of tainted projects an agent's writes made, written to the log (M-24). A taint record
/// is a tightening, so it needs no presence; it is a protected entry all the same, since the log
/// must never lose it to the room the ordinary entries fill. The decider is a process that may be
/// confused (M-56): only a record of this one action is taken, and it is written for the user the
/// key holder serves, as the key holder encodes it. A set the log refuses stays for the next
/// flush, and only the newest is kept, since each record holds the whole set. Returns whether the
/// vault changed.
pub fn flush_taint(
    link: &AdminLink,
    uid: u32,
    vault: &SharedVault,
    now: u64,
    backlog: &mut Vec<Vec<u8>>,
) -> bool {
    if let Ok(AdminReply::Summaries(list)) = link.call(&AdminAsk::Taint { uid }) {
        for bytes in list {
            if let Ok(record) = AdminRecord::decode(&bytes)
                && record.action == ProtectedAction::AgentTaint
                && let Some(set) = record.taint
                && let Ok(details) =
                    taint_details(uid, ProtectedAction::AgentTaint, set, Presence::None)
            {
                backlog.clear();
                backlog.push(details);
            }
        }
    }
    let Some(details) = backlog.last().cloned() else {
        return false;
    };
    let written = vault
        .lock()
        .ok()
        .and_then(|mut guard| {
            guard.as_mut().map(|v| {
                v.append_log(
                    vec![Draft {
                        kind: KIND_APPROVAL,
                        details,
                    }],
                    now,
                )
            })
        })
        .is_some_and(|result| result.is_ok());
    if written {
        backlog.clear();
    }
    written
}

/// Tells the decider which tainted projects the log holds for `uid`, after a restart (M-24).
/// `None` (a log with neither a taint nor a review record) and an empty set tell it nothing.
pub fn push_taint(link: &AdminLink, uid: u32, set: Option<&TaintSet>) {
    let Some(set) = set.filter(|s| s.all || !s.projects.is_empty()) else {
        return;
    };
    if let Ok(set) = taint_details(
        uid,
        ProtectedAction::AgentTaint,
        set.clone(),
        Presence::None,
    ) {
        let _ = link.call(&AdminAsk::Restore { uid, set });
    }
}

/// Puts the canaries in the vault if it has none yet and its real files are enough to imitate,
/// then tells the decider's guard which paths they are, as hashes (A6). Returns whether the vault
/// holds a set now, so the caller asks again later when it does not (a vault with too few files,
/// or one whose placement failed, which is told on standard error without a path).
pub fn push_canaries(link: &AdminLink, uid: u32, vault: &SharedVault, now: u64) -> bool {
    use std::io::Write as _;

    let Ok(mut held) = vault.lock() else {
        return false;
    };
    let Some(held) = held.as_mut() else {
        return false;
    };
    let placed = match held.place_canaries(now) {
        Ok(placed) => placed,
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "crypthixd: the canaries were not placed for user {uid}: {error}"
            );
            return false;
        }
    };
    if placed.hashes.is_empty() {
        return false;
    }
    if link
        .call(&AdminAsk::GuardSet {
            uid,
            hashes: placed.hashes,
        })
        .is_err()
    {
        let _ = writeln!(
            std::io::stderr(),
            "crypthixd: the decider was not told the canaries of user {uid}"
        );
        return false;
    }
    true
}

/// Starts learning mode in the vault if it has no start yet, then tells the decider's guard the
/// start and the exceptions the log names (A16, W7). A vault that cannot be read tells the guard
/// nothing: it stays in learning mode, which only holds alerts back from escalating and changes
/// no verdict. A failed call is told on standard error without any program or path.
pub fn push_guard_state(link: &AdminLink, uid: u32, vault: &SharedVault, now: u64) -> bool {
    use std::io::Write as _;

    let state = {
        let Ok(mut held) = vault.lock() else {
            return false;
        };
        let Some(held) = held.as_mut() else {
            return false;
        };
        match held.begin_learning(now) {
            Ok(state) => state,
            Err(error) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "crypthixd: learning mode was not started for user {uid}: {error}"
                );
                return false;
            }
        }
    };
    if link
        .call(&AdminAsk::GuardState {
            uid,
            started: state.learning_started,
            exceptions: state.exceptions,
        })
        .is_err()
    {
        let _ = writeln!(
            std::io::stderr(),
            "crypthixd: the decider was not told the learning state of user {uid}"
        );
        return false;
    }
    true
}

/// The start time of process `pid` in clock ticks (field 22 of `/proc/PID/stat`), which with the
/// process ID names one process for polkit (CVE-2013-4288).
#[must_use]
pub fn start_ticks_of(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may hold anything: the fields start after the
    // last closing one.
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, b| {
        let _ = write!(text, "{b:02x}");
        text
    })
}

/// A byte string for a terminal: printable ASCII as it is, anything else as `?`.
fn plain(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| {
            if (0x20..0x7f).contains(b) {
                char::from(*b)
            } else {
                '?'
            }
        })
        .collect()
}

/// The name of an operation code of a prompt.
const fn operation_name(code: u8) -> &'static str {
    match code {
        1 => "lookup",
        2 => "list",
        3 => "attributes",
        4 => "extended attribute",
        5 => "read",
        6 => "write",
        _ => "an operation",
    }
}

/// The characters of a program's path that start a prompt line: its end, which is the file's
/// name.
const LEAD_PATH: usize = 40;

/// The end of `path` that fits [`LEAD_PATH`], with `…` before it when it was cut.
fn path_tail(path: &[u8]) -> String {
    let text = plain(path);
    if text.len() <= LEAD_PATH {
        return text;
    }
    format!("…{}", &text[text.len() - LEAD_PATH..])
}

/// One prompt as a line: what is asked for first (the operation, the path and the start of the
/// program's hash, with the end of its path), then the full path, hash and tree (A3). The
/// program's path is chosen by the program (ADV-6) and is up to 4,096 bytes, so a long one must
/// not push the operation and the hash out of sight of a user or of a view that cuts the line
/// (T-11, T-141).
#[must_use]
pub fn prompt_line(p: &PromptRecord) -> String {
    let tree: Vec<String> = p.tree.iter().map(|h| hex(&h[..4])).collect();
    let changed = if p.changed.is_empty() {
        String::new()
    } else {
        format!(", unreviewed agent changes: {}", plain(&p.changed))
    };
    format!(
        "{}: program {} ({}) wants to {} {} (program {} {}, pid {}, tree {}, {} s ago{changed})",
        p.id,
        hex(&p.program[..8]),
        path_tail(&p.exe_path),
        operation_name(p.operation),
        plain(&p.path),
        plain(&p.exe_path),
        hex(&p.program),
        p.pid,
        if tree.is_empty() {
            "none".to_owned()
        } else {
            tree.join(" < ")
        },
        p.age_ms / 1000
    )
}

/// The reply to a `prompts` request: how many prompts are open, the notice, and as many lines as
/// a field holds.
#[must_use]
pub fn prompts_reply(reply: &AdminReply) -> HolderReply {
    let AdminReply::Prompts { notice, list } = reply else {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is not a list");
    };
    let mut text = String::new();
    let mut shown = 0_u64;
    for p in list {
        let line = prompt_line(p);
        if text.len() + line.len() + 1 > MAX_LIST_TEXT {
            break;
        }
        text.push_str(&line);
        text.push('\n');
        shown += 1;
    }
    let count = list.len() as u64;
    HolderReply {
        ok: true,
        code: None,
        message: String::new(),
        fields: vec![
            ("count".to_owned(), Field::Int(count)),
            ("shown".to_owned(), Field::Int(shown)),
            ("notice".to_owned(), Field::Str(notice.clone())),
            ("lines".to_owned(), Field::Str(text)),
        ],
    }
}

/// The reply to a `rules` request: the hash of the policy the numbers are for as `policy` (hex)
/// and a line of text, `<number>: <path> for <programs>`, for each standing approval, with no
/// byte a terminal would act on.
#[must_use]
pub fn rules_reply(reply: &AdminReply) -> HolderReply {
    let AdminReply::Summaries(list) = reply else {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is not a list");
    };
    let Some((hash, rest)) = list.split_first() else {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is empty");
    };
    let Ok(hash) = <[u8; 32]>::try_from(hash.as_slice()) else {
        return HolderReply::failure(
            ErrorCode::Internal,
            "the decider's answer has no policy hash",
        );
    };
    let mut text = String::new();
    let mut shown = 0_u64;
    for item in rest {
        let (Some(number), Some(line)) = (
            item.get(..4).and_then(|b| <[u8; 4]>::try_from(b).ok()),
            item.get(4..),
        ) else {
            continue;
        };
        let line = format!("{}: {}", u32::from_be_bytes(number), plain(line));
        if text.len() + line.len() + 1 > MAX_LIST_TEXT {
            break;
        }
        text.push_str(&line);
        text.push('\n');
        shown += 1;
    }
    HolderReply {
        ok: true,
        code: None,
        message: String::new(),
        fields: vec![
            ("count".to_owned(), Field::Int(rest.len() as u64)),
            ("shown".to_owned(), Field::Int(shown)),
            (
                "policy".to_owned(),
                Field::Str(crypthix_api::request::hash_hex(&hash)),
            ),
            ("lines".to_owned(), Field::Str(text)),
        ],
    }
}

/// The reply to a `guard_learning` request: four numbers, from the decider's one 32-byte answer.
#[must_use]
pub fn learning_reply(reply: &AdminReply) -> HolderReply {
    let AdminReply::Summaries(list) = reply else {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is not a list");
    };
    let [line] = list.as_slice() else {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is not one line");
    };
    if line.len() != 32 {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is malformed");
    }
    let mut numbers = [0_u64; 4];
    for (slot, chunk) in numbers.iter_mut().zip(line.as_chunks::<8>().0) {
        *slot = u64::from_be_bytes(*chunk);
    }
    let [started, learning, ends, exceptions] = numbers;
    HolderReply {
        ok: true,
        code: None,
        message: String::new(),
        fields: vec![
            ("started".to_owned(), Field::Int(started)),
            ("learning".to_owned(), Field::Int(learning)),
            ("ends".to_owned(), Field::Int(ends)),
            ("exceptions".to_owned(), Field::Int(exceptions)),
        ],
    }
}

/// The reply to a `guard_status` request: four numbers, from the decider's one 32-byte answer.
/// Anything else is an internal error, so a confused decider cannot make the reply say more.
#[must_use]
pub fn guard_reply(reply: &AdminReply) -> HolderReply {
    let AdminReply::Summaries(list) = reply else {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is not a list");
    };
    let [line] = list.as_slice() else {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is not one line");
    };
    if line.len() != 32 {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is malformed");
    }
    let mut numbers = [0_u64; 4];
    for (slot, chunk) in numbers.iter_mut().zip(line.as_chunks::<8>().0) {
        *slot = u64::from_be_bytes(*chunk);
    }
    let [canaries, alerts, suppressed, programs] = numbers;
    HolderReply {
        ok: true,
        code: None,
        message: String::new(),
        fields: vec![
            ("canaries".to_owned(), Field::Int(canaries)),
            ("alerts".to_owned(), Field::Int(alerts)),
            ("suppressed".to_owned(), Field::Int(suppressed)),
            ("programs".to_owned(), Field::Int(programs)),
        ],
    }
}

/// The scopes the playbook holds, as one text of lines: `vault <level> <seconds>` or
/// `tree <hash> <level> <seconds>`, and never a path, with a last line that says how many more
/// there were when the list was cut. A decider that sends anything else gets nothing in the text
/// (A8).
#[must_use]
pub fn scopes_text(reply: &AdminReply) -> String {
    use crypthix_api::admin_channel::ScopeLine;
    use std::fmt::Write as _;
    let AdminReply::Summaries(list) = reply else {
        return String::new();
    };
    let mut text = String::new();
    let lines: Vec<ScopeLine> = list
        .iter()
        .filter_map(|bytes| ScopeLine::decode(bytes))
        .collect();
    for line in lines.iter().take(MAX_SCOPE_LINES) {
        let _ = match line.tree {
            None => writeln!(text, "vault {} {}", line.level_name(), line.seconds),
            Some(key) => writeln!(
                text,
                "tree {} {} {}",
                crypthix_api::request::hash_hex(&key),
                line.level_name(),
                line.seconds
            ),
        };
    }
    if lines.len() > MAX_SCOPE_LINES {
        let _ = writeln!(text, "and {} more not shown", lines.len() - MAX_SCOPE_LINES);
    }
    text
}

/// The most scopes a status shows.
const MAX_SCOPE_LINES: usize = 40;

/// [`guard_reply`] with the playbook's scopes in a `scopes` field (A8).
#[must_use]
pub fn guard_reply_with_scopes(reply: &AdminReply, scopes: Option<&AdminReply>) -> HolderReply {
    let mut out = guard_reply(reply);
    if out.ok {
        out.fields.push((
            "scopes".to_owned(),
            Field::Str(scopes.map_or_else(String::new, scopes_text)),
        ));
    }
    out
}

/// The reply to an `agent_feed` request: the names of the agents (`names`) or one line for each
/// access of one agent, as many as a field holds, newest last, with no byte a terminal would act
/// on.
#[must_use]
pub fn feed_reply(reply: &AdminReply, names: bool) -> HolderReply {
    let AdminReply::Summaries(list) = reply else {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is not a list");
    };
    // The newest lines that fit: what a user watching an agent wants is its latest accesses, so
    // it is the oldest that a full text drops.
    let mut lines: Vec<String> = Vec::new();
    let mut size = 0_usize;
    for item in list.iter().rev() {
        let line = if names {
            plain(item)
        } else {
            let (Some(at), Some(op), Some(allowed), Some(name_len)) = (
                item.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok()),
                item.get(8),
                item.get(9),
                item.get(10),
            ) else {
                continue;
            };
            let name_end = 11 + usize::from(*name_len);
            let (Some(program), Some(path)) = (item.get(11..name_end), item.get(name_end..)) else {
                continue;
            };
            // The program's name is one word of the line: no space, so a line is read back as
            // time, operation, verdict, program and then the path.
            let program = if program.is_empty() {
                "?".to_owned()
            } else {
                plain(program).replace(' ', "_")
            };
            format!(
                "{} {} {} {} {}",
                u64::from_be_bytes(at),
                operation_name(*op),
                if *allowed == 1 { "allowed" } else { "denied" },
                program,
                plain(path)
            )
        };
        if size + line.len() + 1 > MAX_LIST_TEXT {
            break;
        }
        size += line.len() + 1;
        lines.push(line);
    }
    let shown = lines.len() as u64;
    let mut text = String::new();
    for line in lines.iter().rev() {
        text.push_str(line);
        text.push('\n');
    }
    HolderReply {
        ok: true,
        code: None,
        message: String::new(),
        fields: vec![
            ("count".to_owned(), Field::Int(list.len() as u64)),
            ("shown".to_owned(), Field::Int(shown)),
            ("lines".to_owned(), Field::Str(text)),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: u64, path: &[u8]) -> PromptRecord {
        PromptRecord {
            id,
            age_ms: 4_000,
            pid: 77,
            start_ticks: 9,
            program: [0xab; 32],
            exe_path: b"/home/u/bin/tool".to_vec(),
            tree: vec![[1; 32], [2; 32]],
            path: path.to_vec(),
            operation: 5,
            changed: Vec::new(),
        }
    }

    #[test]
    fn a_prompt_line_names_program_tree_path_and_operation_and_never_a_control_byte() {
        let line = prompt_line(&record(3, b"src/a\x1b[31m.rs"));
        for part in [
            "3:",
            "/home/u/bin/tool",
            "read",
            "src/a?[31m.rs",
            &"ab".repeat(32),
            "pid 77",
            "01010101 < 02020202",
            "4 s ago",
        ] {
            assert!(line.contains(part), "{part} in {line}");
        }
        assert!(!line.contains('\x1b'));
    }

    #[test]
    fn a_long_program_path_does_not_push_the_operation_and_the_hash_out_of_the_start_of_the_line() {
        // T-11, T-141: the program chooses its path, up to 4,096 bytes.
        let mut p = record(9, b"secrets/.env");
        p.exe_path = vec![b'x'; 4000];
        let line = prompt_line(&p);
        let start: String = line.chars().take(120).collect();
        for part in ["9: program abababababababab", "wants to read secrets/.env"] {
            assert!(
                start.contains(part),
                "{part} in the first 120 characters of {line}"
            );
        }
        assert!(
            line.contains(&"x".repeat(4000)),
            "the full path stays in the line"
        );
    }

    #[test]
    fn a_guard_reply_is_four_numbers_from_exactly_one_line_of_32_bytes() {
        let mut line = Vec::new();
        for n in [3_u64, 5, 7, 11] {
            line.extend_from_slice(&n.to_be_bytes());
        }
        let good = guard_reply(&AdminReply::Summaries(vec![line.clone()]));
        assert!(good.ok);
        assert_eq!(
            good.fields,
            vec![
                ("canaries".to_owned(), Field::Int(3)),
                ("alerts".to_owned(), Field::Int(5)),
                ("suppressed".to_owned(), Field::Int(7)),
                ("programs".to_owned(), Field::Int(11)),
            ]
        );
        let mut long = line.clone();
        long.push(0);
        for bad in [
            AdminReply::Done,
            AdminReply::Summaries(Vec::new()),
            AdminReply::Summaries(vec![line[..31].to_vec()]),
            AdminReply::Summaries(vec![long]),
            AdminReply::Summaries(vec![line.clone(), line]),
        ] {
            assert!(!guard_reply(&bad).ok, "{bad:?}");
        }
    }

    #[test]
    fn a_rules_reply_numbers_each_standing_approval_and_carries_the_policy_hash() {
        let mut one = 3_u32.to_be_bytes().to_vec();
        one.extend_from_slice(b"src/a\x1b.rs for hash:0101");
        let reply = rules_reply(&AdminReply::Summaries(vec![
            vec![0xab; 32],
            one,
            vec![1, 2],
        ]));
        assert!(reply.ok);
        let field = |name: &str| {
            reply
                .fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(field("policy"), Some(Field::Str("ab".repeat(32))));
        assert_eq!(field("count"), Some(Field::Int(2)));
        assert_eq!(
            field("shown"),
            Some(Field::Int(1)),
            "a short entry is skipped"
        );
        assert_eq!(
            field("lines"),
            Some(Field::Str("3: src/a?.rs for hash:0101\n".to_owned()))
        );
        for bad in [
            AdminReply::Done,
            AdminReply::Summaries(Vec::new()),
            AdminReply::Summaries(vec![vec![1; 31]]),
        ] {
            assert!(!rules_reply(&bad).ok);
        }
        assert!(reply.encode().is_ok());
    }

    #[test]
    fn a_feed_reply_names_the_agents_or_lists_accesses_and_never_a_control_byte() {
        let names = feed_reply(
            &AdminReply::Summaries(vec![b"claude-code".to_vec(), b"x\x1by".to_vec()]),
            true,
        );
        assert!(names.ok);
        let lines = |reply: &HolderReply| match reply.fields.iter().find(|(k, _)| k == "lines") {
            Some((_, Field::Str(text))) => text.clone(),
            other => panic!("lines: {other:?}"),
        };
        assert_eq!(lines(&names), "claude-code\nx?y\n");
        let mut one = 1_800_000_000_u64.to_be_bytes().to_vec();
        one.extend_from_slice(&[6, 1, 3]);
        one.extend_from_slice(b"vim");
        one.extend_from_slice(b"app/\x1b.rs");
        let mut denied = 5_u64.to_be_bytes().to_vec();
        denied.extend_from_slice(&[5, 0, 6]);
        denied.extend_from_slice(b"my cat");
        denied.extend_from_slice(b"app/.env");
        let mut nameless = 6_u64.to_be_bytes().to_vec();
        nameless.extend_from_slice(&[5, 0, 0]);
        nameless.extend_from_slice(b"x");
        let mut cut = 7_u64.to_be_bytes().to_vec();
        cut.extend_from_slice(&[5, 0, 9, b'a']);
        let reply = feed_reply(
            &AdminReply::Summaries(vec![one, denied, nameless, cut, vec![1, 2]]),
            false,
        );
        assert!(reply.ok);
        assert_eq!(
            lines(&reply),
            "1800000000 write allowed vim app/?.rs\n5 read denied my_cat app/.env\n6 read denied ? x\n",
            "the program is a word of its own; a name longer than the entry is skipped"
        );
        assert!(!feed_reply(&AdminReply::Done, false).ok);
    }

    #[test]
    fn a_prompt_about_an_agents_changes_lists_them_without_a_control_byte() {
        let mut p = record(3, b"app/.env");
        assert!(!prompt_line(&p).contains("unreviewed"));
        p.changed = b"src/a.rs, src/\x1b[31mb.rs (+3 more)".to_vec();
        let line = prompt_line(&p);
        assert!(
            line.contains("unreviewed agent changes: src/a.rs, src/?[31mb.rs (+3 more)"),
            "{line}"
        );
        assert!(!line.contains('\x1b'));
    }

    #[test]
    fn a_list_that_does_not_fit_a_field_is_cut_and_says_how_many_there_are() {
        let list: Vec<PromptRecord> = (0..64).map(|n| record(n, &[b'p'; 200])).collect();
        let reply = prompts_reply(&AdminReply::Prompts {
            notice: "n".to_owned(),
            list,
        });
        assert!(reply.ok);
        let field = |name: &str| {
            reply
                .fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(field("count"), Some(Field::Int(64)));
        let Some(Field::Int(shown)) = field("shown") else {
            panic!("shown");
        };
        assert!(shown > 0 && shown < 64);
        let Some(Field::Str(lines)) = field("lines") else {
            panic!("lines");
        };
        assert!(lines.len() <= MAX_LIST_TEXT);
        assert_eq!(lines.lines().count() as u64, shown);
        assert!(reply.encode().is_ok(), "the reply fits a frame");
    }

    #[test]
    fn a_reply_that_is_not_a_list_is_a_failure() {
        assert!(!prompts_reply(&AdminReply::Done).ok);
    }

    #[test]
    fn the_start_time_of_a_process_is_read_past_a_command_name_with_parentheses() {
        assert!(start_ticks_of(std::process::id()).is_some_and(|ticks| ticks > 0));
        assert_eq!(start_ticks_of(u32::MAX), None);
    }

    fn quick_link(wait_ms: u64) -> AdminLink {
        AdminLink {
            link: Mutex::new((None, 0)),
            wait: Duration::from_millis(wait_ms),
        }
    }

    const WHO: PolkitSubject = PolkitSubject {
        pid: 4242,
        start_ticks: 99,
        uid: 1000,
    };

    /// A decider that answers each ask with `script(ask)`, for `asks` asks.
    fn scripted(
        link: &AdminLink,
        asks: usize,
        script: impl Fn(&AdminAsk) -> AdminReply + Send + 'static,
    ) -> std::thread::JoinHandle<Vec<AdminAsk>> {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..asks {
                let (body, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("ask");
                let ask = AdminAsk::decode(&body).expect("an ask");
                let reply = script(&ask);
                seen.push(ask);
                send_frame(&theirs, &reply.encode().expect("reply"), &[]).expect("sent");
            }
            seen
        })
    }

    fn polkit_over(link: &AdminLink) -> DeciderPolkit<'_> {
        DeciderPolkit {
            link,
            every: Duration::from_millis(5),
            give_up: Duration::from_millis(400),
        }
    }

    #[test]
    fn the_key_holder_asks_the_decider_to_run_polkit_and_polls_for_the_verdict_of_its_own_action() {
        // F-117: the verdict is the decider's, tied to the subject and the action hash.
        let link = quick_link(500);
        let polls = std::sync::atomic::AtomicU32::new(0);
        let decider = scripted(&link, 4, move |ask| match ask {
            AdminAsk::PolkitStart { subject, action } => AdminReply::Polkit {
                subject: *subject,
                action: *action,
                answer: None,
            },
            AdminAsk::PolkitPoll { subject, action } => AdminReply::Polkit {
                subject: *subject,
                action: *action,
                answer: (polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2)
                    .then_some(PolkitAnswer::Authorized),
            },
            _ => AdminReply::Done,
        });
        assert_eq!(
            polkit_over(&link).check(&WHO, &[7; 32]),
            PolkitAnswer::Authorized
        );
        let seen = decider.join().expect("decider");
        assert_eq!(
            seen[0],
            AdminAsk::PolkitStart {
                subject: WHO,
                action: [7; 32]
            }
        );
        assert!(
            seen[1..]
                .iter()
                .all(|a| matches!(a, AdminAsk::PolkitPoll { .. }))
        );
    }

    #[test]
    fn a_verdict_for_another_subject_or_action_or_a_refusal_or_silence_is_no_presence() {
        let wrong_action = |_: &AdminAsk| AdminReply::Polkit {
            subject: WHO,
            action: [0; 32],
            answer: Some(PolkitAnswer::Authorized),
        };
        let wrong_subject = |ask: &AdminAsk| match ask {
            AdminAsk::PolkitStart { subject, action } => AdminReply::Polkit {
                subject: PolkitSubject { pid: 1, ..*subject },
                action: *action,
                answer: Some(PolkitAnswer::Authorized),
            },
            _ => AdminReply::Done,
        };
        let refused = |_: &AdminAsk| AdminReply::Refused("too many".to_owned());
        for (name, script) in [
            (
                "action",
                &wrong_action as &(dyn Fn(&AdminAsk) -> AdminReply + Send + Sync),
            ),
            ("subject", &wrong_subject),
            ("refused", &refused),
        ] {
            let link = quick_link(500);
            let decider = scripted(&link, 1, {
                // `script` borrows nothing that outlives this loop turn.
                let answer = script(&AdminAsk::PolkitStart {
                    subject: WHO,
                    action: [7; 32],
                });
                move |_| answer.clone()
            });
            assert_eq!(
                polkit_over(&link).check(&WHO, &[7; 32]),
                PolkitAnswer::Unavailable,
                "{name}"
            );
            decider.join().expect("decider");
        }
        // A start that is taken, then a poll with a verdict that is a refusal: refused.
        let link = quick_link(500);
        let decider = scripted(&link, 2, |ask| match ask {
            AdminAsk::PolkitStart { subject, action }
            | AdminAsk::PolkitPoll { subject, action } => AdminReply::Polkit {
                subject: *subject,
                action: *action,
                answer: matches!(ask, AdminAsk::PolkitPoll { .. }).then_some(PolkitAnswer::Refused),
            },
            _ => AdminReply::Done,
        });
        assert_eq!(
            polkit_over(&link).check(&WHO, &[7; 32]),
            PolkitAnswer::Refused
        );
        decider.join().expect("decider");
        // No decider at all.
        assert_eq!(
            polkit_over(&quick_link(50)).check(&WHO, &[7; 32]),
            PolkitAnswer::Unavailable
        );
    }

    #[test]
    fn a_check_that_never_ends_gives_up_as_no_presence() {
        let link = quick_link(500);
        let decider = scripted(&link, 200, |ask| match ask {
            AdminAsk::PolkitStart { subject, action }
            | AdminAsk::PolkitPoll { subject, action } => AdminReply::Polkit {
                subject: *subject,
                action: *action,
                answer: None,
            },
            _ => AdminReply::Done,
        });
        let started = Instant::now();
        assert_eq!(
            polkit_over(&link).check(&WHO, &[7; 32]),
            PolkitAnswer::Unavailable
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        drop(link);
        let _ = decider;
    }

    #[test]
    fn the_key_holders_sources_start_no_process() {
        // M-56, F-117: the one process the daemon starts for polkit is the decider's.
        for (name, source) in [
            ("holder.rs", include_str!("holder.rs")),
            ("holder_admin.rs", include_str!("holder_admin.rs")),
            ("approve.rs", include_str!("approve.rs")),
        ] {
            let code = source.split("#[cfg(test)]").next().expect("code");
            for word in [
                "Command::new",
                "process::Command",
                "pkcheck_args",
                "Pkcheck",
            ] {
                assert!(!code.contains(word), "{name} mentions {word}");
            }
        }
    }

    #[test]
    fn one_slow_answer_does_not_end_the_channel_and_the_late_answer_is_read_away() {
        let link = quick_link(150);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        let decider = std::thread::spawn(move || {
            let (_, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("first ask");
            // Answers the first ask only after the caller gave up, then the second at once.
            std::thread::sleep(Duration::from_millis(400));
            let late = AdminReply::Refused("late".to_owned())
                .encode()
                .expect("late");
            send_frame(&theirs, &late, &[]).expect("late sent");
            let (_, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("second ask");
            let now = AdminReply::Done.encode().expect("done");
            send_frame(&theirs, &now, &[]).expect("done sent");
        });
        assert!(
            link.call(&AdminAsk::List { uid: 1 }).is_err(),
            "no answer in time"
        );
        // The channel is still there: once the late answer is in, the next call reads it away
        // and gets its own answer, not the late one.
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(link.call(&AdminAsk::List { uid: 1 }), Ok(AdminReply::Done));
        decider.join().expect("decider");
    }

    fn touch_ask() -> AdminAsk {
        AdminAsk::GuardApi {
            uid: 1,
            pid: 2,
            start_ticks: 3,
            path: [4; 32],
            touch: crypthix_api::admin_channel::ApiTouch::Get,
        }
    }

    #[test]
    fn a_touch_is_sent_without_waiting_and_a_decider_that_never_reads_costs_nothing() {
        let link = quick_link(10_000);
        assert!(!link.notify(&touch_ask()), "no channel: dropped");
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        let started = Instant::now();
        let mut sent = 0_usize;
        for _ in 0..200_000 {
            if link.notify(&touch_ask()) {
                sent += 1;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a decider that reads nothing never makes the sender wait"
        );
        assert!(
            sent > 0 && sent < 200_000,
            "the socket fills and the rest are dropped: {sent}"
        );
        // The channel is whole: the decider reads every frame that was sent, each one intact,
        // and the next call is answered as any call is.
        for _ in 0..sent {
            let (body, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("a frame");
            assert_eq!(AdminAsk::decode(&body), Ok(touch_ask()));
        }
        let answerer = std::thread::spawn(move || {
            let (_, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("the call");
            send_frame(&theirs, &AdminReply::Done.encode().expect("done"), &[]).expect("sent");
        });
        assert_eq!(link.call(&AdminAsk::List { uid: 1 }), Ok(AdminReply::Done));
        answerer.join().expect("answerer");
    }

    #[test]
    fn a_touch_while_a_call_waits_is_dropped_at_once_and_ends_nothing() {
        let link = std::sync::Arc::new(quick_link(2_000));
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        let calling = std::sync::Arc::clone(&link);
        let call = std::thread::spawn(move || calling.call(&AdminAsk::List { uid: 1 }));
        let (_, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("the call arrived");
        let started = Instant::now();
        assert!(!link.notify(&touch_ask()), "the link is busy");
        assert!(started.elapsed() < Duration::from_millis(500));
        send_frame(&theirs, &AdminReply::Done.encode().expect("done"), &[]).expect("sent");
        assert_eq!(call.join().expect("call"), Ok(AdminReply::Done));
        assert!(link.notify(&touch_ask()), "free again");
    }

    #[test]
    fn a_reply_that_is_not_the_protocol_closes_the_channel_for_good() {
        let link = quick_link(500);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        let decider = std::thread::spawn(move || {
            let (_, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("ask");
            send_frame(&theirs, &[0xee, 1, 2], &[]).expect("garbage sent");
            theirs
        });
        assert!(link.call(&AdminAsk::List { uid: 1 }).is_err());
        let _kept = decider.join().expect("decider");
        assert!(
            link.call(&AdminAsk::List { uid: 1 }).is_err(),
            "closed for good"
        );
    }

    fn summary(count: u8) -> Vec<u8> {
        DenySummary {
            program: [5; 32],
            path: [6; 32],
            operation: 3,
            count: u64::from(count) + 1,
            since: 1,
            until: 2,
            tree: Vec::new(),
        }
        .encode()
        .expect("encodes")
    }

    #[test]
    fn bytes_that_are_not_a_deny_summary_are_not_written_and_a_summary_is_written_as_the_holder_encodes_it()
     {
        // F-116: a decider that sends an approval-looking record gets nothing into the log.
        let approval = crypthix_log::AdminRecord {
            action: crypthix_log::ProtectedAction::PolicyLoosen,
            answer: Some(crypthix_log::Answer::Always),
            presence: crypthix_log::Presence::Passphrase,
            approver_uid: 1000,
            approver_program: [1; 32],
            subject_program: None,
            subject_path: None,
            operation: None,
            policy: None,
            previous_policy: None,
            taint: None,
            snapshot_seq: None,
            pending_id: None,
            windows: None,
        }
        .encode()
        .expect("encodes");
        let link = quick_link(500);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        let sent = vec![approval, vec![0xff, 0x00], summary(1)];
        let decider = std::thread::spawn(move || {
            let (_, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("ask");
            let reply = AdminReply::Summaries(sent);
            send_frame(&theirs, &reply.encode().expect("reply"), &[]).expect("sent");
        });
        let vault: SharedVault = std::sync::Arc::new(Mutex::new(None));
        let mut backlog = Vec::new();
        assert!(!flush_denials(
            &link,
            1,
            &vault,
            5,
            &mut backlog,
            &mut |_| {}
        ));
        decider.join().expect("decider");
        assert_eq!(backlog, vec![summary(1)], "only the summary, as encoded");
    }

    fn taint_record(uid: u32, tag: u8, action: crypthix_log::ProtectedAction) -> Vec<u8> {
        crypthix_log::AdminRecord {
            action,
            answer: None,
            presence: crypthix_log::Presence::None,
            approver_uid: uid,
            approver_program: [0; 32],
            subject_program: None,
            subject_path: None,
            operation: None,
            policy: None,
            previous_policy: None,
            taint: Some(crypthix_log::TaintSet {
                all: false,
                projects: vec![vec![[tag; 32]]],
            }),
            snapshot_seq: None,
            pending_id: None,
            windows: None,
        }
        .encode()
        .expect("encodes")
    }

    #[test]
    fn only_a_taint_record_the_decider_sends_is_written_and_as_the_holder_encodes_it() {
        use crypthix_log::ProtectedAction::{AgentReview, AgentTaint};
        let link = quick_link(500);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        // A review the decider claims, garbage, and a taint record that names another user.
        let sent = vec![
            taint_record(77, 2, AgentTaint),
            vec![0xff],
            taint_record(1, 1, AgentReview),
        ];
        let decider = std::thread::spawn(move || {
            let (_, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("ask");
            let reply = AdminReply::Summaries(sent);
            send_frame(&theirs, &reply.encode().expect("reply"), &[]).expect("sent");
        });
        let vault: SharedVault = std::sync::Arc::new(Mutex::new(None));
        let mut backlog = Vec::new();
        assert!(!flush_taint(&link, 1000, &vault, 5, &mut backlog));
        decider.join().expect("decider");
        assert_eq!(
            backlog,
            vec![taint_record(1000, 2, AgentTaint)],
            "no review without presence, and the user is the one the holder serves"
        );
    }

    #[test]
    fn a_taint_the_log_will_not_take_waits_and_only_the_newest_is_kept() {
        use crypthix_log::ProtectedAction::AgentTaint;
        let link = quick_link(500);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        let decider = std::thread::spawn(move || {
            for round in 1..=2_u8 {
                let (_, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("ask");
                let reply = AdminReply::Summaries(vec![taint_record(1, round, AgentTaint)]);
                send_frame(&theirs, &reply.encode().expect("reply"), &[]).expect("sent");
            }
        });
        let vault: SharedVault = std::sync::Arc::new(Mutex::new(None));
        let mut backlog = Vec::new();
        assert!(!flush_taint(&link, 1, &vault, 5, &mut backlog));
        assert!(!flush_taint(&link, 1, &vault, 6, &mut backlog));
        decider.join().expect("decider");
        assert_eq!(backlog, vec![taint_record(1, 2, AgentTaint)]);
    }

    #[test]
    fn a_restore_names_the_newest_record_of_the_log_to_the_decider() {
        use crypthix_log::ProtectedAction::AgentTaint;
        let link = quick_link(500);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        let set = crypthix_log::TaintSet {
            all: true,
            projects: Vec::new(),
        };
        let decider = std::thread::spawn(move || {
            let (bytes, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("ask");
            send_frame(&theirs, &AdminReply::Done.encode().expect("reply"), &[]).expect("sent");
            AdminAsk::decode(&bytes).expect("an ask")
        });
        push_taint(&link, 1000, Some(&set));
        let AdminAsk::Restore { uid, set: bytes } = decider.join().expect("decider") else {
            panic!("a restore");
        };
        assert_eq!(uid, 1000);
        let record = crypthix_log::AdminRecord::decode(&bytes).expect("a record");
        assert_eq!((record.action, record.taint), (AgentTaint, Some(set)));
    }

    #[test]
    fn denials_the_log_will_not_take_stay_for_the_next_flush_and_are_bounded() {
        let link = quick_link(500);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        let decider = std::thread::spawn(move || {
            for round in 0..3_u8 {
                let (_, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("ask");
                let list = if round < 2 {
                    vec![summary(round); 600]
                } else {
                    Vec::new()
                };
                let reply = AdminReply::Summaries(list.into_iter().take(100).collect());
                send_frame(&theirs, &reply.encode().expect("reply"), &[]).expect("sent");
            }
        });
        // A vault that was given up takes no entry.
        let vault: SharedVault = std::sync::Arc::new(Mutex::new(None));
        let mut backlog = Vec::new();
        assert!(!flush_denials(
            &link,
            1,
            &vault,
            5,
            &mut backlog,
            &mut |_| {}
        ));
        assert_eq!(backlog.len(), 100, "kept, not lost");
        assert!(!flush_denials(
            &link,
            1,
            &vault,
            6,
            &mut backlog,
            &mut |_| {}
        ));
        assert_eq!(backlog.len(), 200);
        assert!(!flush_denials(
            &link,
            1,
            &vault,
            7,
            &mut backlog,
            &mut |_| {}
        ));
        assert_eq!(backlog.len(), 200, "nothing new and nothing lost");
        decider.join().expect("decider");
        backlog.resize(MAX_BACKLOG + 50, summary(9));
        link.attach(UnixStream::pair().expect("pair").0);
        assert!(!flush_denials(
            &link,
            1,
            &vault,
            8,
            &mut backlog,
            &mut |_| {}
        ));
        assert_eq!(backlog.len(), MAX_BACKLOG, "bounded to the newest");
    }

    #[test]
    fn a_link_that_failed_once_is_closed_and_one_that_was_never_attached_refuses() {
        let link = AdminLink::default();
        assert!(link.call(&AdminAsk::List { uid: 1 }).is_err());
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        assert!(
            !link.attach(UnixStream::pair().expect("pair").0),
            "one only"
        );
        drop(theirs);
        assert!(link.call(&AdminAsk::List { uid: 1 }).is_err());
    }

    #[test]
    fn a_full_feed_text_drops_the_oldest_accesses_and_keeps_the_newest() {
        let line = |at: u64, allowed: u8, path: &str| {
            let mut item = at.to_be_bytes().to_vec();
            item.push(5);
            item.push(allowed);
            item.extend_from_slice(&[3, b'c', b'a', b't']);
            item.extend_from_slice(path.as_bytes());
            item
        };
        let long = "p/".repeat(100);
        let list: Vec<Vec<u8>> = (0..128_u64)
            .map(|n| line(n, 1, &format!("{long}{n}")))
            .chain(std::iter::once(line(999, 0, "app/.env")))
            .collect();
        let reply = feed_reply(&AdminReply::Summaries(list.clone()), false);
        let Some((_, Field::Str(text))) = reply.fields.iter().find(|(k, _)| k == "lines") else {
            panic!("no lines");
        };
        let Some((_, Field::Int(shown))) = reply.fields.iter().find(|(k, _)| k == "shown") else {
            panic!("no count");
        };
        assert!(*shown < list.len() as u64, "the text is full");
        assert!(text.len() <= MAX_LIST_TEXT);
        let newest = text.lines().last().expect("a line");
        assert!(newest.ends_with("denied cat app/.env"), "{newest}");
        assert!(
            !text.contains(&format!("{long}0\n")),
            "the oldest is the one dropped"
        );
        assert!(text.contains(&format!("{long}127")));
    }

    #[test]
    fn a_vault_that_cannot_be_read_tells_the_decider_no_guard_settings_hash() {
        let link = quick_link(500);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        let decider = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for _ in 0..2 {
                let (body, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("ask");
                asked.push(AdminAsk::decode(&body).expect("an ask"));
                send_frame(&theirs, &AdminReply::Done.encode().expect("reply"), &[]).expect("sent");
            }
            asked
        });
        let vault: SharedVault = std::sync::Arc::new(Mutex::new(None));
        push_expected(&link, 7, &vault);
        assert_eq!(
            decider.join().expect("decider"),
            vec![
                AdminAsk::Expect {
                    uid: 7,
                    policy: None
                },
                AdminAsk::GuardConfig {
                    uid: 7,
                    accepted: None
                }
            ]
        );
    }

    #[test]
    fn the_scopes_of_the_playbook_read_as_lines_of_level_and_seconds_and_nothing_else_gets_in() {
        let line = |code: u8, key: u8, level: u8, secs: u64| {
            let mut bytes = vec![code];
            bytes.extend_from_slice(&[key; 32]);
            bytes.push(level);
            bytes.extend_from_slice(&secs.to_be_bytes());
            bytes
        };
        let reply = AdminReply::Summaries(vec![
            line(0, 0, 3, 0),
            line(1, 0xab, 2, 90),
            line(1, 1, 9, 0),
            line(7, 1, 3, 0),
            vec![1, 2, 3],
            Vec::new(),
        ]);
        let text = scopes_text(&reply);
        assert_eq!(
            text,
            format!("vault freeze 0\ntree {} throttle 90\n", "ab".repeat(32))
        );
        assert_eq!(scopes_text(&AdminReply::Done), "");
        let many = AdminReply::Summaries(vec![line(1, 5, 3, 0); 63]);
        let cut = scopes_text(&many);
        assert_eq!(cut.lines().count(), MAX_SCOPE_LINES + 1);
        assert!(cut.ends_with("and 23 more not shown\n"), "{cut}");
        let exact = AdminReply::Summaries(vec![line(1, 5, 3, 0); MAX_SCOPE_LINES]);
        assert_eq!(
            scopes_text(&exact).lines().count(),
            MAX_SCOPE_LINES,
            "not cut"
        );
    }

    #[test]
    fn a_status_carries_the_scopes_only_when_the_counts_were_good() {
        let counts = AdminReply::Summaries(vec![vec![0; 32]]);
        let with = guard_reply_with_scopes(&counts, Some(&AdminReply::Summaries(Vec::new())));
        assert!(with.ok);
        assert!(with.fields.iter().any(|(k, _)| k == "scopes"));
        let bad = guard_reply_with_scopes(&AdminReply::Done, None);
        assert!(!bad.ok);
    }

    fn revoke_summary() -> Vec<u8> {
        DenySummary {
            program: [4; 32],
            path: [6; 32],
            operation: OP_RESPONSE_REVOKE,
            count: 1,
            since: 1,
            until: 2,
            tree: Vec::new(),
        }
        .encode()
        .expect("encodes")
    }

    /// A decider that answers the flush's questions in turn and says what it was asked.
    fn flush_with(
        revoke_answer: AdminReply,
        vault: &SharedVault,
    ) -> (Vec<AdminAsk>, Vec<Vec<u8>>, bool) {
        let link = quick_link(500);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        let decider = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for round in 0..4 {
                let Ok((body, _)) = recv_frame(&theirs, MAX_ADMIN, 0) else {
                    break;
                };
                asked.push(AdminAsk::decode(&body).expect("an ask"));
                let reply = match round {
                    0 => AdminReply::Summaries(vec![revoke_summary()]),
                    1 => revoke_answer.clone(),
                    _ => AdminReply::Done,
                };
                send_frame(&theirs, &reply.encode().expect("reply"), &[]).expect("sent");
            }
            asked
        });
        let mut backlog = Vec::new();
        let changed = flush_denials(&link, 1, vault, 5, &mut backlog, &mut |_| {});
        drop(link);
        (decider.join().expect("decider"), backlog, changed)
    }

    #[test]
    fn a_revocation_the_decider_has_nothing_to_withdraw_for_is_asked_once_and_never_logged() {
        let vault: SharedVault = std::sync::Arc::new(Mutex::new(None));
        let (asked, backlog, _) = flush_with(
            AdminReply::Refused("nothing to withdraw".to_owned()),
            &vault,
        );
        assert_eq!(
            asked,
            vec![
                AdminAsk::Summaries { uid: 1 },
                AdminAsk::PrepareWithdraw {
                    uid: 1,
                    program: [4; 32]
                }
            ]
        );
        assert_eq!(backlog.len(), 0, "no entry says what did not happen");
    }

    #[test]
    fn a_revocation_the_log_cannot_take_changes_no_file_and_is_not_kept_as_a_plain_entry() {
        let vault: SharedVault = std::sync::Arc::new(Mutex::new(None));
        let prepared = AdminReply::Prepared(crypthix_api::admin_channel::Prepared {
            approver_program: [0; 32],
            subject_program: [0; 32],
            subject_path: [0; 32],
            operation: 0,
            old_policy: [1; 32],
            new_policy: [2; 32],
        });
        let (asked, backlog, _) = flush_with(prepared, &vault);
        assert_eq!(asked.len(), 2, "no expect and no commit without the log");
        assert_eq!(backlog.len(), 0);
    }

    fn at(monotonic: u64, wall: u64) -> Clocks {
        Clocks { monotonic, wall }
    }

    #[test]
    fn the_loss_of_a_whole_guard_is_one_alert_entry_and_a_guard_never_whole_is_none() {
        let mut watch = Watch::new();
        let mut backlog = Vec::new();
        let down = GuardView::Down("a pin is gone".to_owned());
        // Never whole: no loss to tell.
        assert!(!guard_heartbeat(
            &mut watch,
            &down,
            at(10, 1000),
            &mut backlog
        ));
        assert!(!guard_heartbeat(
            &mut watch,
            &GuardView::Whole,
            at(11, 1001),
            &mut backlog
        ));
        assert_eq!(backlog.len(), 0);
        assert!(guard_heartbeat(
            &mut watch,
            &down,
            at(12, 1002),
            &mut backlog
        ));
        assert_eq!(backlog.len(), 1);
        let summary = DenySummary::decode(&backlog[0]).expect("a summary");
        assert_eq!(summary.operation, OP_GUARD_LOST);
        assert_eq!(
            (summary.count, summary.since, summary.until),
            (1, 1002, 1002),
            "the entry names the wall time"
        );
        assert_eq!((summary.program, summary.path), ([0; 32], [0; 32]));
        // Told once, not at each look.
        for t in 3..40 {
            assert!(!guard_heartbeat(
                &mut watch,
                &down,
                at(10 + t, 1000 + t),
                &mut backlog
            ));
        }
        assert_eq!(backlog.len(), 1);
    }

    /// A guard that goes whole and down every second for five minutes is told at its first loss
    /// and then once in each gap of 60 seconds: exactly five entries (1, 61, 121, 181, 241).
    #[test]
    fn a_guard_that_flaps_writes_one_entry_a_minute_at_most() {
        let mut watch = Watch::new();
        let mut backlog = Vec::new();
        let down = GuardView::Down("gone".to_owned());
        let mut told = Vec::new();
        for t in 0..300_u64 {
            let view = if t % 2 == 0 { &GuardView::Whole } else { &down };
            if guard_heartbeat(&mut watch, view, at(t, 5000 + t), &mut backlog) {
                told.push(t);
            }
        }
        assert_eq!(told, [1, 61, 121, 181, 241]);
        assert_eq!(backlog.len(), 5);
    }

    /// Setting the wall clock back changes nothing: the gap is on the monotonic clock.
    #[test]
    fn a_wall_clock_set_back_does_not_silence_the_next_loss() {
        let mut watch = Watch::new();
        let mut backlog = Vec::new();
        let down = GuardView::Down("gone".to_owned());
        guard_heartbeat(
            &mut watch,
            &GuardView::Whole,
            at(0, 9_000_000),
            &mut backlog,
        );
        assert!(guard_heartbeat(
            &mut watch,
            &down,
            at(1, 9_000_001),
            &mut backlog
        ));
        guard_heartbeat(&mut watch, &GuardView::Whole, at(2, 5), &mut backlog);
        // 70 monotonic seconds later, with the wall clock still far behind the first entry.
        assert!(guard_heartbeat(&mut watch, &down, at(71, 74), &mut backlog));
        assert_eq!(backlog.len(), 2);
    }

    #[test]
    fn a_vault_opened_while_the_guard_is_down_after_it_was_whole_tells_it_once() {
        let mut watch = Watch::resumed(true);
        let mut backlog = Vec::new();
        let down = GuardView::Down("gone".to_owned());
        assert!(guard_heartbeat(&mut watch, &down, at(5, 100), &mut backlog));
        assert!(!guard_heartbeat(
            &mut watch,
            &down,
            at(15, 110),
            &mut backlog
        ));
        assert_eq!(backlog.len(), 1);
    }
}

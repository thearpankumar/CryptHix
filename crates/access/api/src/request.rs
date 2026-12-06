//! The requests a caller may make and the answers it gets (M-29, T-19).
//!
//! A request is one JSON object: `{"id": <u64>, "method": "<name>", ...}`. Only the methods and
//! keys below exist; an unknown method or key is refused, never skipped (fail closed). A method
//! that takes a descriptor says so in [`Request::descriptors`] and the daemon refuses the
//! request when the count differs.

use crate::json::{self, JsonLimits, Value};

/// The longest path of a `put` or `get` in a message (the index's own limit applies on top).
/// It is the JSON string limit, which the parser checks before a path is ever read as one.
pub const MAX_PATH: usize = JsonLimits::API.string;

/// The most bytes of an answer: what the reader of an answer takes ([`JsonLimits::ANSWER`]).
pub const MAX_ANSWER: usize = JsonLimits::ANSWER.bytes;

/// The largest request id: the parser reads ids as signed numbers.
pub const MAX_ID: u64 = i64::MAX as u64;

/// The short code of a failure answer. The set is fixed by the protocol: the daemon, the key
/// holder and the command line all name codes through this type, so a misspelt code does not
/// compile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// The request was wrong, or does not fit the state.
    Usage,
    /// The work failed.
    Failed,
    /// A check found damage or a refused root.
    Damage,
    /// The vault is locked.
    Locked,
    /// The caller or the store folder is refused.
    Refused,
    /// A message is over a limit.
    Limit,
    /// Too many connections, or no room for another.
    Busy,
    /// A message between the daemon's own processes was refused.
    Internal,
    /// The daemon could not start.
    Startup,
    /// The request is understood and the daemon cannot do it in this build or state: nothing
    /// the caller can fix by asking differently.
    Unavailable,
    /// The vault has no TPM slot, or the daemon has no TPM: the passphrase is the way in, and
    /// nothing counts as a failed unlock (T-51).
    NoTpm,
    /// The TPM slot needs a PIN, or has none and was given one (the caller asks again).
    TpmPin,
}

impl ErrorCode {
    /// The text on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Usage => "usage",
            ErrorCode::Failed => "failed",
            ErrorCode::Damage => "damage",
            ErrorCode::Locked => "locked",
            ErrorCode::Refused => "refused",
            ErrorCode::Limit => "limit",
            ErrorCode::Busy => "busy",
            ErrorCode::Internal => "internal",
            ErrorCode::Startup => "startup",
            ErrorCode::Unavailable => "unavailable",
            ErrorCode::NoTpm => "no_tpm",
            ErrorCode::TpmPin => "tpm_pin",
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A code that is not one of the protocol's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownCode;

impl std::fmt::Display for UnknownCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not an error code of the protocol")
    }
}

impl std::error::Error for UnknownCode {}

impl std::str::FromStr for ErrorCode {
    type Err = UnknownCode;

    fn from_str(text: &str) -> Result<Self, UnknownCode> {
        [
            ErrorCode::Usage,
            ErrorCode::Failed,
            ErrorCode::Damage,
            ErrorCode::Locked,
            ErrorCode::Refused,
            ErrorCode::Limit,
            ErrorCode::Busy,
            ErrorCode::Internal,
            ErrorCode::Startup,
            ErrorCode::Unavailable,
            ErrorCode::NoTpm,
            ErrorCode::TpmPin,
        ]
        .into_iter()
        .find(|code| code.as_str() == text)
        .ok_or(UnknownCode)
    }
}

/// The answer to a first-use prompt (A3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision {
    /// Allow this one access: bound to the program, path, operation, process and start time.
    Once,
    /// Allow always: writes a rule into the policy, a protected action (A14).
    Always,
    /// Deny, and remember the denial for the session.
    Deny,
}

impl Decision {
    /// The word on the wire and on the command line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Decision::Once => "once",
            Decision::Always => "always",
            Decision::Deny => "deny",
        }
    }

    /// The byte of the decision in the front's message to the key holder: 1, 2 or 3.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Decision::Once => 1,
            Decision::Always => 2,
            Decision::Deny => 3,
        }
    }

    /// The decision a byte names.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        [Decision::Once, Decision::Always, Decision::Deny]
            .into_iter()
            .find(|decision| decision.code() == code)
    }

    /// The decision a word names.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        [Decision::Once, Decision::Always, Decision::Deny]
            .into_iter()
            .find(|decision| decision.as_str() == word)
    }
}

/// Which snapshot a restore reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotAt {
    /// The snapshot with this number.
    Seq(u64),
    /// The newest snapshot made at or before this time, in Unix seconds.
    Time(u64),
}

/// How far a rollback reaches (U3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RollbackScope {
    /// Only the files the offender is known to have changed.
    Affected,
    /// Every file that differs from the clean snapshot, clean edits kept.
    Vault,
}

/// What a rollback does with the answer (U3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RollbackMode {
    /// Only list what would change: no presence is shown and nothing is written.
    DryRun,
    /// Roll back, with presence from the passphrase on a descriptor.
    Passphrase,
    /// Roll back, with presence from polkit.
    Polkit,
}

/// How much of the guard's record of who changed what a rollback could use, as the daemon says
/// it in the answer (R-113).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Coverage {
    /// Every change the guard saw is known.
    Complete,
    /// The ledger dropped something at a bound: it may be short.
    Partial,
    /// The guard knows nothing of the offender's changes (a restart of the decider loses them).
    None,
}

impl Coverage {
    /// The word the answer carries.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::None => "none",
        }
    }

    /// The coverage a word names, or none for any other text.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        [Self::Complete, Self::Partial, Self::None]
            .into_iter()
            .find(|coverage| coverage.word() == word)
    }
}

/// One request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Request {
    /// The daemon's state: mode, secure memory, vault.
    Status,
    /// Unlock the caller's vault. One descriptor: the read end of a pipe that holds the
    /// passphrase (or the recovery text when `recovery`).
    Unlock {
        /// Whether the credential is the recovery text.
        recovery: bool,
    },
    /// Drop the caller's keys.
    Lock,
    /// Store a file. One descriptor: the source, a regular file open for reading.
    Put {
        /// The path inside the vault.
        path: String,
        /// Whether the object is of the secret class.
        secret: bool,
    },
    /// Read a file. One descriptor: a regular file open for writing that receives the plaintext.
    Get {
        /// The path inside the vault.
        path: String,
    },
    /// The complete verified walk of the vault.
    Verify,
    /// The genome log: its whole chain is checked (every signature, link and count, the link to
    /// the root and the device state) and the newest entries are listed. Read only (format spec
    /// 15, M-64).
    Log,
    /// A KEK rotation (E7).
    Rotate,
    /// The vault's snapshots, each record verified. Read only (E11).
    SnapshotList,
    /// Takes a snapshot of the vault's current root (E11), made by hand: it goes in a bucket of
    /// its own (the newest 20) and never takes the place of one the timer made, and the key
    /// holder refuses more than one a minute. Never a pinned one: pinning is the playbook's
    /// freeze (A8) and has no request, and nothing here prunes or deletes.
    SnapshotCreate,
    /// Puts a file or a folder back as a snapshot had it, in a new commit (E11). It only adds
    /// and replaces: what the snapshot lacks stays, since the API has no delete (M-84), and the
    /// answer says how many entries were left. The key holder refuses more than one a minute.
    SnapshotRestore {
        /// The file or folder, a path inside the vault.
        path: String,
        /// The snapshot.
        at: SnapshotAt,
    },
    /// Puts the whole vault back as a snapshot had it, in a new commit that also removes what
    /// the snapshot lacks and keeps the tree as it was as a pinned snapshot (E11, A14). It
    /// changes every file, so it is a protected action: it comes with presence, either one
    /// descriptor (the read end of a pipe that holds the vault passphrase) or `polkit` for the
    /// operating system's authentication.
    SnapshotRestoreAll {
        /// The snapshot.
        at: SnapshotAt,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Rolls the vault back after an attack (U3): the files the offender changed since the last
    /// clean snapshot are put back, what other programs changed is kept and a file both changed
    /// is reported and left. A dry run lists what would change and needs no presence; the real
    /// one is a protected action and comes with presence like [`Request::SnapshotRestoreAll`].
    Rollback {
        /// The program or agent tree, by hash; none for the newest anomaly of the log.
        offender: Option<[u8; 32]>,
        /// How far the rollback reaches.
        scope: RollbackScope,
        /// A dry run, or the real one and how presence is shown.
        mode: RollbackMode,
        /// The snapshot the dry run showed: a real rollback that finds the log pointing at
        /// another one is refused and writes nothing.
        snapshot: Option<u64>,
    },
    /// Asks for the deletion of a snapshot (E17). It is a protected action: it comes with
    /// presence (one descriptor, or `polkit`), is logged, and waits seven days on the vault's
    /// two counters before it happens. A pin is not deleted this way, and a held one never.
    SnapshotDelete {
        /// The snapshot.
        seq: u64,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Asks for the removal of a pin (E17), with presence and the same delay.
    SnapshotUnpin {
        /// The snapshot.
        seq: u64,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Changes the retention windows (E17). One that keeps at least as much everywhere takes
    /// effect at once with no presence; one that keeps less comes with presence and waits.
    RetentionSet {
        /// The hours of the hourly bucket.
        hourly: u64,
        /// The days of the daily bucket.
        daily: u64,
        /// The weeks of the weekly bucket.
        weekly: u64,
        /// The presence that comes with it, if any: the daemon asks for it only when the change
        /// keeps less, and refuses a shortening that has none.
        presence: Offer,
    },
    /// The pending changes and the retention in force. Read only (E17).
    SnapshotPending,
    /// Cancels a pending change at once, with no presence; the cancel is logged (E17).
    SnapshotCancel {
        /// The number of the pending change.
        id: u64,
    },
    /// Mount the caller's vault at `path`, a directory of the caller's own (A1). The daemon
    /// asks the root helper to mount, and serves the mount.
    Mount {
        /// The mount point: absolute, as the helper's protocol takes it.
        path: String,
    },
    /// Take down the mount of the caller's vault at `path`.
    Unmount {
        /// The mount point.
        path: String,
    },
    /// Whether the caller's vault is mounted, and where.
    MountStatus,
    /// The pending first-use prompts of the caller's user (A3).
    Prompts,
    /// Answers the pending prompt `id` (A3). An `Always` answer is a protected action (A14): it
    /// comes with presence, either one descriptor (the read end of a pipe that holds the vault
    /// passphrase) or `polkit` for the operating system's authentication.
    Approve {
        /// The prompt's id, from [`Request::Prompts`].
        id: u64,
        /// The answer.
        decision: Decision,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// The accesses of an AI coding agent's process tree, newest last, or with no name the names
    /// of the agents that have any (U1).
    AgentFeed {
        /// The agent's profile name, or empty.
        agent: String,
    },
    /// Says the user reviewed what an agent changed, which clears the taint of its writes
    /// (M-24). A protected action: it comes with presence, either one descriptor (the read end
    /// of a pipe that holds the vault passphrase) or `polkit`.
    Review {
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Proposes `[[agent]]` tables for the user's policy (U1, A14). A protected action: it
    /// comes with presence, either one descriptor (the read end of a pipe that holds the vault
    /// passphrase) or `polkit`.
    AgentAdd {
        /// The text of the tables.
        section: String,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Registers the control group that `crypthix agent run` made for an agent, by its path and
    /// the inode of its directory, so that the daemon lets the profile's code access grant to
    /// the tree in it. Only the installed command line on a terminal, outside every
    /// agent tree, may send it.
    AgentScope {
        /// The cgroup path of the scope, as `/proc/<pid>/cgroup` shows it.
        cgroup: String,
        /// The inode of the scope's directory, at most [`MAX_ID`].
        id: u64,
    },
    /// The standing approvals of the user's policy: the rules that only grant, which
    /// [`Request::Revoke`] takes back (A5, A14).
    Rules,
    /// What the guard counts for the user: canaries watched, alerts raised, alerts held back and
    /// programs scored, as numbers only, never a path (A6).
    GuardStatus,
    /// The learning state of the user's guard: when it began, whether it runs, when it ends and
    /// how many exceptions are held, as numbers only (A16, W7).
    GuardLearning,
    /// Proposes an exception for the program with hash `program`: its behaviour signals weigh
    /// less, a canary touch is never excused. A protected action: it comes with presence,
    /// either one descriptor (the read end of a pipe that holds the vault passphrase) or
    /// `polkit` (A16, M-30).
    GuardExcept {
        /// The hash of the program's executable.
        program: [u8; 32],
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Lifts a freeze the response playbook set (A8, W29): of the tree with the hash `scope`, or
    /// of the vault and every tree when `scope` is none. A protected action: it comes with
    /// presence, either one descriptor (the read end of a pipe that holds the vault passphrase)
    /// or `polkit`, and with a sender that is the installed command line on a terminal, outside
    /// every agent's tree and not frozen itself.
    GuardUnfreeze {
        /// The tree's hash, or none for the vault.
        scope: Option<[u8; 32]>,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Proposes a new `guard.toml`, the levels and budgets of the response playbook (A8). A
    /// protected action like [`Request::GuardUnfreeze`]; the file takes effect only once the
    /// log names its hash.
    GuardConfig {
        /// The text of the file.
        text: String,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Takes back one standing approval, named by its number in [`Request::Rules`] and the hash
    /// of the policy that list was made from, so that a policy that changed meanwhile is not
    /// cut at the wrong place. A tightening: it needs no presence, only a sender that is the
    /// installed command line on a terminal (M-26), and it is a signed entry of the log (A14).
    Revoke {
        /// The rule's number.
        rule: u32,
        /// The hash of the policy text the number is for.
        policy: [u8; 32],
    },
    /// Lists the incidents of the log, open and recently closed (A15). A read of the signed log,
    /// with no presence and no new privileged path.
    IncidentList,
    /// One incident with its timeline, process tree and the actions the log shows (A15). The
    /// number is the sequence number of the log entry that opened it; one that opened nothing
    /// is refused.
    IncidentShow {
        /// The incident's number.
        incident: u64,
    },
    /// Closes an incident and writes its report to the log (A15). A protected action like
    /// [`Request::GuardUnfreeze`]: it comes with presence, one descriptor (the read end of a pipe
    /// that holds the vault passphrase) or `polkit`. An incident the log does not show open is
    /// refused before presence is asked.
    IncidentClose {
        /// The incident's number.
        incident: u64,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Rotates the vault key as a response to an incident (A15): the program is the one the
    /// log's incident names, never one the caller names, and the rotation is written to the log
    /// as the incident's own. Presence as for [`Request::IncidentClose`]. It costs nothing of the
    /// playbook's budget and is refused for an incident the log does not show open.
    IncidentRotate {
        /// The incident's number.
        incident: u64,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Takes back the standing approvals of the program an incident names (A15), with presence,
    /// through the policy path of [`Request::Revoke`], and logs it as the incident's own.
    IncidentRevoke {
        /// The incident's number.
        incident: u64,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// The vault's TPM slot: whether there is one, the boot states it is sealed to and whether it
    /// has a PIN (O3, M-19). No presence: it reads the slot file, which holds no secret.
    TpmStatus,
    /// Seals the vault's root share to this machine's TPM (O3, M-16, M-19), a protected action.
    /// Descriptors: the presence passphrase unless `polkit`, then one more, the read end of a
    /// pipe with the recovery text typed back on its first line and the PIN on a second line
    /// when `pin`. Without a PIN the user must say `consent`: the TPM alone then opens the vault
    /// (FS-97).
    TpmEnrol {
        /// The PCRs to seal to, ascending; none means the default (4 and 7).
        pcrs: Vec<u8>,
        /// Whether the slot has a PIN.
        pin: bool,
        /// The user agreed that the TPM alone may open the vault (needed without a PIN).
        consent: bool,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Removes the vault's TPM slot: a protected action, with presence. The passphrase and the
    /// recovery text still open the vault.
    TpmRemove {
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Signs the boot states in `states` for the TPM slot, so that a kernel or firmware update
    /// that changes the PCRs does not lock the TPM out (T-29): a protected action. Descriptors:
    /// the presence passphrase unless `polkit`, then one more with the PIN when `pin`.
    TpmReseal {
        /// The states to sign, each the values of the slot's PCRs, at most [`MAX_TPM_STATES`].
        states: Vec<Vec<[u8; 32]>>,
        /// Whether the slot has a PIN, which the pipe holds.
        pin: bool,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Unlocks the caller's vault through its TPM slot, falling back to nothing: the caller asks
    /// for the passphrase when this fails. One descriptor with the PIN when `pin`, else none.
    UnlockTpm {
        /// Whether the slot has a PIN, which the pipe holds.
        pin: bool,
    },
    /// Lists the caller's notice destinations (M4): each one's ID, format and host, never the
    /// rest of its URL, where a secret sits. No presence: it reads what the log approved.
    NotifyList,
    /// Adds a destination for notices (M4, M-163), a protected action: presence (one descriptor
    /// with the passphrase unless `polkit`) and a signed entry that names the new list by its
    /// hash. The daemon makes the destination's ID. The last descriptor is the write end of a
    /// pipe that the caller reads: the daemon writes the destination's signing key to it as text
    /// once the change has landed (K-1), so the key never travels in an answer.
    NotifyAdd {
        /// `generic`, `slack` or `siem`.
        format: String,
        /// The `https` URL; the daemon refuses any other and any address it would never dial.
        url: String,
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Removes a destination, a protected action like [`Request::NotifyAdd`]: a removal would
    /// silence the alerts.
    NotifyRemove {
        /// The destination's ID, as `notify list` shows it.
        id: [u8; 16],
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
    /// Sends one signed test notice to a destination, or to every destination of the caller when
    /// none is named. No presence: the notice holds no data of the vault. It is bounded and
    /// waits for the real notices: one in a few seconds for each user, a few waiting for each user,
    /// sent only when no real notice waits and refused by an outbox with few places left.
    NotifyTest {
        /// The destination's ID, or none for all.
        id: Option<[u8; 16]>,
    },
    /// Shows a destination's signing key once more (K-1), a protected action like
    /// [`Request::NotifyAdd`]: presence (one descriptor with the passphrase unless `polkit`), a
    /// signed entry that names the destination and holds no key, and then the key as text on the
    /// last descriptor, the write end of a pipe that the caller reads. It goes only to the user
    /// whose vault the destination is in, so another user's request names no destination.
    NotifyKey {
        /// The destination's ID, as `notify list` shows it.
        id: [u8; 16],
        /// Whether presence is shown through polkit instead of the passphrase.
        polkit: bool,
    },
}

/// What the daemon says when it has no TPM or the vault has no TPM slot: no fault of the user, and
/// the caller goes on to ask for the passphrase.
pub const TPM_NOT_AVAILABLE: &str = "no TPM slot is available for this vault";
/// What the daemon says when the TPM slot has a PIN and none came with the request, or the reverse.
pub const TPM_NEEDS_PIN: &str = "the PIN given does not match the slot: it has one or has none";

/// The most boot states one re-sign names.
pub const MAX_TPM_STATES: usize = 4;
/// The most PCRs of one state (the slot's own limit).
pub const MAX_TPM_PCRS: usize = 8;

/// The PCR numbers as text: `4,7`, or nothing for the default.
#[must_use]
pub fn pcrs_text(pcrs: &[u8]) -> String {
    let parts: Vec<String> = pcrs.iter().map(u8::to_string).collect();
    parts.join(",")
}

/// The PCR numbers from [`pcrs_text`]: at most [`MAX_TPM_PCRS`], each 0 to 23; whether they ascend
/// is the key crate's check. `None` for anything else.
#[must_use]
pub fn pcrs_from_text(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    let pcrs: Option<Vec<u8>> = text
        .split(',')
        .map(|part| {
            let well_formed = !part.is_empty()
                && part.len() <= 2
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part == "0" || !part.starts_with('0'));
            part.parse::<u8>().ok().filter(|n| well_formed && *n <= 23)
        })
        .collect();
    pcrs.filter(|list| list.len() <= MAX_TPM_PCRS)
}

/// The boot states as text: the states divided by `;`, each the hex of its PCR values divided by
/// `,`.
#[must_use]
pub fn states_text(states: &[Vec<[u8; 32]>]) -> String {
    let each: Vec<String> = states
        .iter()
        .map(|state| {
            let hashes: Vec<String> = state.iter().map(hash_hex).collect();
            hashes.join(",")
        })
        .collect();
    each.join(";")
}

/// The boot states from [`states_text`]: at most [`MAX_TPM_STATES`] of 1 to [`MAX_TPM_PCRS`]
/// values. `None` for anything else; no text is no states.
#[must_use]
pub fn states_from_text(text: &str) -> Option<Vec<Vec<[u8; 32]>>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    let states: Option<Vec<Vec<[u8; 32]>>> = text
        .split(';')
        .map(|state| {
            let hashes: Option<Vec<[u8; 32]>> = state.split(',').map(hash_from_hex).collect();
            hashes.filter(|list| (1..=MAX_TPM_PCRS).contains(&list.len()))
        })
        .collect();
    states.filter(|list| list.len() <= MAX_TPM_STATES)
}

/// A hash as 64 lowercase hex digits.
#[must_use]
pub fn hash_hex(hash: &[u8; 32]) -> String {
    use std::fmt::Write;
    hash.iter().fold(String::with_capacity(64), |mut text, b| {
        let _ = write!(text, "{b:02x}");
        text
    })
}

/// The hash of 64 hex digits, `None` for anything else.
#[must_use]
pub fn hash_from_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0_u8; 32];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// A destination's ID as 32 lower-case hex digits.
#[must_use]
pub fn id16_hex(id: &[u8; 16]) -> String {
    use std::fmt::Write;
    id.iter().fold(String::with_capacity(32), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// A destination's ID from [`id16_hex`]'s text; `None` for anything else, an ID of zeros
/// included (the daemon never makes one).
#[must_use]
pub fn id16_from_hex(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0_u8; 16];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    (out != [0; 16]).then_some(out)
}

/// The scope of an unfreeze as text: `vault`, or the tree's hash as hex.
#[must_use]
pub fn scope_text(scope: Option<&[u8; 32]>) -> String {
    scope.map_or_else(|| "vault".to_owned(), hash_hex)
}

/// The scope of an unfreeze from [`scope_text`]: `Some(None)` for the vault, `Some(Some(hash))`
/// for a tree, `None` for anything else.
#[must_use]
pub fn scope_from_text(text: &str) -> Option<Option<[u8; 32]>> {
    if text == "vault" {
        Some(None)
    } else {
        hash_from_hex(text).map(Some)
    }
}

impl Request {
    /// How many descriptors the request must come with.
    #[must_use]
    pub const fn descriptors(&self) -> usize {
        match self {
            Request::Unlock { .. }
            | Request::Put { .. }
            | Request::Get { .. }
            | Request::SnapshotRestoreAll { polkit: false, .. }
            | Request::Rollback {
                mode: RollbackMode::Passphrase,
                ..
            }
            | Request::SnapshotDelete { polkit: false, .. }
            | Request::SnapshotUnpin { polkit: false, .. }
            | Request::RetentionSet {
                presence: Offer::Passphrase,
                ..
            }
            | Request::Approve {
                decision: Decision::Always,
                polkit: false,
                ..
            }
            | Request::Review { polkit: false }
            | Request::GuardExcept { polkit: false, .. }
            | Request::GuardUnfreeze { polkit: false, .. }
            | Request::GuardConfig { polkit: false, .. }
            | Request::IncidentClose { polkit: false, .. }
            | Request::IncidentRotate { polkit: false, .. }
            | Request::IncidentRevoke { polkit: false, .. }
            | Request::AgentAdd { polkit: false, .. } => 1,
            // The presence pipe unless polkit, and one more: a TPM request's secrets, or the pipe
            // a destination's key is written to (K-1).
            Request::TpmEnrol { polkit, .. }
            | Request::NotifyAdd { polkit, .. }
            | Request::NotifyKey { polkit, .. } => {
                if *polkit {
                    1
                } else {
                    2
                }
            }
            Request::TpmRemove { polkit } | Request::NotifyRemove { polkit, .. } => {
                if *polkit {
                    0
                } else {
                    1
                }
            }
            Request::TpmReseal { pin, polkit, .. } => {
                (if *polkit { 0 } else { 1 }) + (if *pin { 1 } else { 0 })
            }
            Request::UnlockTpm { pin } => {
                if *pin {
                    1
                } else {
                    0
                }
            }
            Request::Status
            | Request::TpmStatus
            | Request::Lock
            | Request::Verify
            | Request::Log
            | Request::Rotate
            | Request::SnapshotList
            | Request::SnapshotCreate
            | Request::SnapshotRestore { .. }
            | Request::SnapshotRestoreAll { polkit: true, .. }
            | Request::Rollback {
                mode: RollbackMode::DryRun | RollbackMode::Polkit,
                ..
            }
            | Request::SnapshotDelete { polkit: true, .. }
            | Request::SnapshotUnpin { polkit: true, .. }
            | Request::RetentionSet { .. }
            | Request::SnapshotPending
            | Request::SnapshotCancel { .. }
            | Request::Mount { .. }
            | Request::Unmount { .. }
            | Request::MountStatus
            | Request::Prompts
            | Request::Rules
            | Request::GuardStatus
            | Request::GuardLearning
            | Request::GuardExcept { polkit: true, .. }
            | Request::GuardUnfreeze { polkit: true, .. }
            | Request::GuardConfig { polkit: true, .. }
            | Request::Revoke { .. }
            | Request::IncidentList
            | Request::IncidentShow { .. }
            | Request::IncidentClose { polkit: true, .. }
            | Request::IncidentRotate { polkit: true, .. }
            | Request::IncidentRevoke { polkit: true, .. }
            | Request::AgentFeed { .. }
            | Request::AgentScope { .. }
            | Request::Review { polkit: true }
            | Request::AgentAdd { polkit: true, .. }
            | Request::NotifyList
            | Request::NotifyTest { .. }
            | Request::Approve { .. } => 0,
        }
    }
}

/// The presence a request that may or may not need it comes with (E17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    /// None.
    None,
    /// The passphrase, as one descriptor.
    Passphrase,
    /// Polkit, for the calling process.
    Polkit,
}

impl Offer {
    /// The name in a request and the code in the internal message.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Offer::None => "none",
            Offer::Passphrase => "passphrase",
            Offer::Polkit => "polkit",
        }
    }

    /// The offer a name stands for.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Offer::None, Offer::Passphrase, Offer::Polkit]
            .into_iter()
            .find(|o| o.name() == name)
    }
}

/// Why a request was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// The message is not JSON within the limits.
    Json(json::JsonError),
    /// A missing, extra or mistyped key, or an unknown method.
    Schema,
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestError::Json(error) => write!(f, "not a message within the limits: {error}"),
            RequestError::Schema => f.write_str("not a request or an answer of the protocol"),
        }
    }
}

impl std::error::Error for RequestError {}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, RequestError> {
    match value {
        Value::Object(m) => match m.get(key) {
            Some(Value::Str(s)) => Ok(s),
            _ => Err(RequestError::Schema),
        },
        _ => Err(RequestError::Schema),
    }
}

/// A string key that may be absent; any other kind of value is a schema error.
fn optional_text<'a>(value: &'a Value, key: &str) -> Result<Option<&'a str>, RequestError> {
    match value {
        Value::Object(m) => match m.get(key) {
            None => Ok(None),
            Some(Value::Str(s)) => Ok(Some(s)),
            Some(_) => Err(RequestError::Schema),
        },
        _ => Err(RequestError::Schema),
    }
}

/// The keys a method takes besides `id` and `method`; `None` for a method there is not.
fn allowed_keys(method: &str) -> Option<&'static [&'static str]> {
    Some(match method {
        "status" | "lock" | "verify" | "log" | "rotate" | "mount_status" | "prompts" | "rules"
        | "snapshot_list" | "snapshot_create" | "snapshot_pending" | "guard_status"
        | "guard_learning" | "incident_list" | "tpm_status" | "notify_list" => &[],
        "guard_except" => &["program", "polkit"],
        "guard_unfreeze" => &["scope", "polkit"],
        "guard_config" => &["text", "polkit"],
        "revoke" => &["rule", "policy"],
        "snapshot_delete" | "snapshot_unpin" => &["seq", "polkit"],
        "retention_set" => &["hourly", "daily", "weekly", "presence"],
        "snapshot_cancel" => &["pending"],
        "approve" => &["prompt", "answer", "polkit"],
        "agent_feed" => &["agent"],
        "agent_scope" => &["cgroup", "scope_id"],
        "review" | "tpm_remove" => &["polkit"],
        "agent_add" => &["section", "polkit"],
        "unlock" => &["recovery"],
        "tpm_enrol" => &["pcrs", "pin", "consent", "polkit"],
        "tpm_reseal" => &["states", "pin", "polkit"],
        "unlock_tpm" => &["pin"],
        "notify_add" => &["format", "url", "polkit"],
        "notify_remove" | "notify_key" => &["destination", "polkit"],
        "notify_test" => &["destination"],
        "put" => &["path", "secret"],
        "get" | "mount" | "unmount" => &["path"],
        "snapshot_restore" => &["path", "seq", "time"],
        "snapshot_restore_all" => &["seq", "time", "polkit"],
        "rollback" => &["program", "whole", "dry_run", "polkit", "snapshot"],
        "incident_show" => &["incident"],
        "incident_close" | "incident_rotate" | "incident_revoke" => &["incident", "polkit"],
        _ => return None,
    })
}

/// A revocation: the rule's number and the policy's hash in hex.
fn revoke_request(value: &Value) -> Result<Request, RequestError> {
    let Value::Object(members) = value else {
        return Err(RequestError::Schema);
    };
    let rule = match members.get("rule") {
        Some(Value::Int(n)) => u32::try_from(*n).map_err(|_| RequestError::Schema)?,
        _ => return Err(RequestError::Schema),
    };
    let policy = hash_from_hex(text(value, "policy")?).ok_or(RequestError::Schema)?;
    Ok(Request::Revoke { rule, policy })
}

/// A request of the guard that asks for presence: an exception, an unfreeze or a new
/// `guard.toml` (A8, A16): its operand and whether presence is polkit.
fn guard_request(method: &str, value: &Value) -> Result<Request, RequestError> {
    let Value::Object(members) = value else {
        return Err(RequestError::Schema);
    };
    let polkit = match members.get("polkit") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(RequestError::Schema),
    };
    Ok(match method {
        "guard_except" => Request::GuardExcept {
            program: hash_from_hex(text(value, "program")?).ok_or(RequestError::Schema)?,
            polkit,
        },
        "guard_unfreeze" => Request::GuardUnfreeze {
            scope: scope_from_text(text(value, "scope")?).ok_or(RequestError::Schema)?,
            polkit,
        },
        "guard_config" => Request::GuardConfig {
            text: text(value, "text")?.to_owned(),
            polkit,
        },
        // A method added to the caller's list without a branch here is no protected request.
        _ => return Err(RequestError::Schema),
    })
}

/// The feed of one agent, or of none (the names of the agents that have accesses).
fn agent_feed_request(value: &Value) -> Result<Request, RequestError> {
    let Value::Object(members) = value else {
        return Err(RequestError::Schema);
    };
    let agent = match members.get("agent") {
        None => String::new(),
        Some(Value::Str(name)) => name.clone(),
        Some(_) => return Err(RequestError::Schema),
    };
    Ok(Request::AgentFeed { agent })
}

/// The requests of the snapshot lock (E17), whose keys `parse_request` has checked.
fn lock_request(method: &str, value: &Value) -> Result<Request, RequestError> {
    let Value::Object(members) = value else {
        return Err(RequestError::Schema);
    };
    // A number of 0 or more for `key`, 0 when it is missing (the JSON reader stops it at `MAX_ID`).
    let counted_or_zero = |key: &str| match members.get(key) {
        None => Ok(0),
        Some(Value::Int(n)) => u64::try_from(*n).map_err(|_| RequestError::Schema),
        Some(_) => Err(RequestError::Schema),
    };
    // A number of 1 or more for `key` (the JSON reader stops it at `MAX_ID`).
    let counted = |key: &str| match members.get(key) {
        Some(Value::Int(n)) => match u64::try_from(*n) {
            Ok(n) if n >= 1 => Ok(n),
            _ => Err(RequestError::Schema),
        },
        _ => Err(RequestError::Schema),
    };
    let polkit = match members.get("polkit") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(RequestError::Schema),
    };
    Ok(match method {
        "snapshot_pending" => Request::SnapshotPending,
        "snapshot_cancel" => Request::SnapshotCancel {
            id: counted("pending")?,
        },
        "snapshot_delete" => Request::SnapshotDelete {
            seq: counted("seq")?,
            polkit,
        },
        "snapshot_unpin" => Request::SnapshotUnpin {
            seq: counted("seq")?,
            polkit,
        },
        _ => {
            let (hourly, daily, weekly) = (
                counted_or_zero("hourly")?,
                counted_or_zero("daily")?,
                counted_or_zero("weekly")?,
            );
            if hourly == 0 && daily == 0 && weekly == 0 {
                return Err(RequestError::Schema);
            }
            let presence = match members.get("presence") {
                None => Offer::None,
                Some(_) => {
                    Offer::from_name(text(value, "presence")?).ok_or(RequestError::Schema)?
                }
            };
            Request::RetentionSet {
                hourly,
                daily,
                weekly,
                presence,
            }
        }
    })
}

/// Reads one request and its id.
///
/// # Errors
///
/// [`RequestError`].
#[expect(clippy::too_many_lines, reason = "a flat match over every method")]
pub fn parse_request(bytes: &[u8]) -> Result<(u64, Request), RequestError> {
    let value = json::parse(bytes, &JsonLimits::API).map_err(RequestError::Json)?;
    let Value::Object(members) = &value else {
        return Err(RequestError::Schema);
    };
    let id = match members.get("id") {
        Some(Value::Int(n)) => u64::try_from(*n).map_err(|_| RequestError::Schema)?,
        _ => return Err(RequestError::Schema),
    };
    let method = text(&value, "method")?;
    // Each method names the keys it takes besides `id` and `method`; any other key is refused.
    let allowed = allowed_keys(method).ok_or(RequestError::Schema)?;
    if members
        .keys()
        .any(|k| !["id", "method"].contains(&k.as_str()) && !allowed.contains(&k.as_str()))
    {
        return Err(RequestError::Schema);
    }
    let flag = |key: &str| match members.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(RequestError::Schema),
    };
    // A string is at most `MAX_PATH` bytes: the JSON limit has refused anything longer.
    let path = || text(&value, "path").map(str::to_owned);
    // A number of 1 to `MAX_ID`; exactly one of `seq` and `time`.
    let snapshot_at = || {
        let number = |key: &str| match members.get(key) {
            None => Ok(None),
            Some(Value::Int(n)) => u64::try_from(*n)
                .map(Some)
                .map_err(|_| RequestError::Schema),
            Some(_) => Err(RequestError::Schema),
        };
        match (number("seq")?, number("time")?) {
            (Some(seq), None) if seq >= 1 => Ok(SnapshotAt::Seq(seq)),
            (None, Some(time)) => Ok(SnapshotAt::Time(time)),
            _ => Err(RequestError::Schema),
        }
    };
    let request = match method {
        "status" => Request::Status,
        "lock" => Request::Lock,
        "verify" => Request::Verify,
        "log" => Request::Log,
        "rotate" => Request::Rotate,
        "mount_status" => Request::MountStatus,
        "prompts" => Request::Prompts,
        "rules" => Request::Rules,
        "guard_status" => Request::GuardStatus,
        "guard_learning" => Request::GuardLearning,
        "guard_except" | "guard_unfreeze" | "guard_config" => guard_request(method, &value)?,
        "revoke" => revoke_request(&value)?,
        "approve" => {
            let prompt = match members.get("prompt") {
                Some(Value::Int(n)) => u64::try_from(*n).map_err(|_| RequestError::Schema)?,
                _ => return Err(RequestError::Schema),
            };
            let decision = Decision::parse(text(&value, "answer")?).ok_or(RequestError::Schema)?;
            Request::Approve {
                id: prompt,
                decision,
                polkit: flag("polkit")?,
            }
        }
        "agent_feed" => agent_feed_request(&value)?,
        "review" => Request::Review {
            polkit: flag("polkit")?,
        },
        "agent_scope" => Request::AgentScope {
            cgroup: text(&value, "cgroup")?.to_owned(),
            id: match members.get("scope_id") {
                Some(Value::Int(n)) => u64::try_from(*n).map_err(|_| RequestError::Schema)?,
                _ => return Err(RequestError::Schema),
            },
        },
        "agent_add" => Request::AgentAdd {
            section: text(&value, "section")?.to_owned(),
            polkit: flag("polkit")?,
        },
        "incident_list" => Request::IncidentList,
        "incident_show" | "incident_close" | "incident_rotate" | "incident_revoke" => {
            // A number of 1 or more: the log's first entry is no incident.
            let incident = match members.get("incident") {
                Some(Value::Int(n)) => match u64::try_from(*n) {
                    Ok(n) if n >= 1 => n,
                    _ => return Err(RequestError::Schema),
                },
                _ => return Err(RequestError::Schema),
            };
            match method {
                "incident_show" => Request::IncidentShow { incident },
                "incident_close" => Request::IncidentClose {
                    incident,
                    polkit: flag("polkit")?,
                },
                "incident_rotate" => Request::IncidentRotate {
                    incident,
                    polkit: flag("polkit")?,
                },
                _ => Request::IncidentRevoke {
                    incident,
                    polkit: flag("polkit")?,
                },
            }
        }
        "snapshot_list" => Request::SnapshotList,
        "snapshot_create" => Request::SnapshotCreate,
        "snapshot_pending" | "snapshot_cancel" | "snapshot_delete" | "snapshot_unpin"
        | "retention_set" => lock_request(method, &value)?,
        "snapshot_restore_all" => Request::SnapshotRestoreAll {
            at: snapshot_at()?,
            polkit: flag("polkit")?,
        },
        "rollback" => {
            let offender = match members.get("program") {
                None => None,
                Some(_) => {
                    Some(hash_from_hex(text(&value, "program")?).ok_or(RequestError::Schema)?)
                }
            };
            let mode = match (flag("dry_run")?, flag("polkit")?) {
                (false, false) => RollbackMode::Passphrase,
                (false, true) => RollbackMode::Polkit,
                (true, false) => RollbackMode::DryRun,
                // A dry run changes nothing and shows no presence: one that offers it is a
                // mistake.
                (true, true) => return Err(RequestError::Schema),
            };
            // A number of 1 or more, as the snapshot of a restore is.
            let snapshot = match members.get("snapshot") {
                None => None,
                Some(Value::Int(n)) => match u64::try_from(*n) {
                    Ok(n) if n >= 1 => Some(n),
                    _ => return Err(RequestError::Schema),
                },
                Some(_) => return Err(RequestError::Schema),
            };
            Request::Rollback {
                offender,
                scope: if flag("whole")? {
                    RollbackScope::Vault
                } else {
                    RollbackScope::Affected
                },
                mode,
                snapshot,
            }
        }
        "snapshot_restore" => {
            let at = snapshot_at()?;
            // The root has no entry: a restore of it is the whole vault, which is its own
            // request with presence.
            let path = path()?;
            if path.is_empty() {
                return Err(RequestError::Schema);
            }
            Request::SnapshotRestore { path, at }
        }
        "mount" => Request::Mount { path: path()? },
        "unmount" => Request::Unmount { path: path()? },
        "unlock" => Request::Unlock {
            recovery: flag("recovery")?,
        },
        "tpm_status" => Request::TpmStatus,
        "tpm_enrol" => Request::TpmEnrol {
            pcrs: optional_text(&value, "pcrs")?
                .map_or(Some(Vec::new()), pcrs_from_text)
                .ok_or(RequestError::Schema)?,
            pin: flag("pin")?,
            consent: flag("consent")?,
            polkit: flag("polkit")?,
        },
        "tpm_remove" => Request::TpmRemove {
            polkit: flag("polkit")?,
        },
        "tpm_reseal" => Request::TpmReseal {
            states: optional_text(&value, "states")?
                .map_or(Some(Vec::new()), states_from_text)
                .ok_or(RequestError::Schema)?,
            pin: flag("pin")?,
            polkit: flag("polkit")?,
        },
        "unlock_tpm" => Request::UnlockTpm { pin: flag("pin")? },
        "notify_list" => Request::NotifyList,
        "notify_add" => Request::NotifyAdd {
            format: text(&value, "format")?.to_owned(),
            url: text(&value, "url")?.to_owned(),
            polkit: flag("polkit")?,
        },
        "notify_remove" => Request::NotifyRemove {
            id: id16_from_hex(text(&value, "destination")?).ok_or(RequestError::Schema)?,
            polkit: flag("polkit")?,
        },
        "notify_key" => Request::NotifyKey {
            id: id16_from_hex(text(&value, "destination")?).ok_or(RequestError::Schema)?,
            polkit: flag("polkit")?,
        },
        "notify_test" => Request::NotifyTest {
            id: match optional_text(&value, "destination")? {
                None => None,
                Some(text) => Some(id16_from_hex(text).ok_or(RequestError::Schema)?),
            },
        },
        "put" => Request::Put {
            path: path()?,
            secret: flag("secret")?,
        },
        _ => Request::Get { path: path()? },
    };
    Ok((id, request))
}

/// The method and the keys of a TPM request (O3); `render_request` sends the rest.
fn tpm_method(request: &Request) -> (&'static str, Vec<(&'static str, Field)>) {
    match request {
        Request::TpmEnrol {
            pcrs,
            pin,
            consent,
            polkit,
        } => (
            "tpm_enrol",
            vec![
                ("pcrs", Field::Str(pcrs_text(pcrs))),
                ("pin", Field::Bool(*pin)),
                ("consent", Field::Bool(*consent)),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::TpmRemove { polkit } => ("tpm_remove", vec![("polkit", Field::Bool(*polkit))]),
        Request::TpmReseal {
            states,
            pin,
            polkit,
        } => (
            "tpm_reseal",
            vec![
                ("states", Field::Str(states_text(states))),
                ("pin", Field::Bool(*pin)),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::UnlockTpm { pin } => ("unlock_tpm", vec![("pin", Field::Bool(*pin))]),
        Request::TpmStatus => ("tpm_status", vec![]),
        _ => unreachable!("render_request sends only TPM requests here"),
    }
}

/// The method and the keys of a snapshot request (E11, E17); `render_request` sends the rest.
fn snapshot_method(request: &Request) -> (&'static str, Vec<(&'static str, Field)>) {
    match request {
        Request::SnapshotList => ("snapshot_list", vec![]),
        Request::SnapshotCreate => ("snapshot_create", vec![]),
        Request::SnapshotPending => ("snapshot_pending", vec![]),
        Request::SnapshotCancel { id } => (
            "snapshot_cancel",
            vec![("pending", Field::Int((*id).min(MAX_ID)))],
        ),
        Request::SnapshotDelete { seq, polkit } | Request::SnapshotUnpin { seq, polkit } => (
            if matches!(request, Request::SnapshotDelete { .. }) {
                "snapshot_delete"
            } else {
                "snapshot_unpin"
            },
            vec![
                ("seq", Field::Int((*seq).min(MAX_ID))),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::RetentionSet {
            hourly,
            daily,
            weekly,
            presence,
        } => (
            "retention_set",
            vec![
                ("hourly", Field::Int((*hourly).min(MAX_ID))),
                ("daily", Field::Int((*daily).min(MAX_ID))),
                ("weekly", Field::Int((*weekly).min(MAX_ID))),
                ("presence", Field::Str(presence.name().to_owned())),
            ],
        ),
        Request::SnapshotRestore { path, at } => (
            "snapshot_restore",
            vec![
                ("path", Field::Str(path.clone())),
                match at {
                    SnapshotAt::Seq(n) => ("seq", Field::Int((*n).min(MAX_ID))),
                    SnapshotAt::Time(n) => ("time", Field::Int((*n).min(MAX_ID))),
                },
            ],
        ),
        Request::SnapshotRestoreAll { at, polkit } => (
            "snapshot_restore_all",
            vec![
                match at {
                    SnapshotAt::Seq(n) => ("seq", Field::Int((*n).min(MAX_ID))),
                    SnapshotAt::Time(n) => ("time", Field::Int((*n).min(MAX_ID))),
                },
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::Rollback {
            offender,
            scope,
            mode,
            snapshot,
        } => {
            let mut fields = vec![
                ("whole", Field::Bool(*scope == RollbackScope::Vault)),
                ("dry_run", Field::Bool(*mode == RollbackMode::DryRun)),
                ("polkit", Field::Bool(*mode == RollbackMode::Polkit)),
            ];
            if let Some(hash) = offender {
                fields.push(("program", Field::Str(hash_hex(hash))));
            }
            if let Some(seq) = snapshot {
                fields.push(("snapshot", Field::Int((*seq).min(MAX_ID))));
            }
            ("rollback", fields)
        }
        _ => unreachable!("render_request sends only snapshot requests here"),
    }
}

/// The method and the keys of an incident request (A15); `render_request` sends the rest.
fn incident_method(request: &Request) -> (&'static str, Vec<(&'static str, Field)>) {
    match request {
        Request::IncidentShow { incident } => (
            "incident_show",
            vec![("incident", Field::Int((*incident).min(MAX_ID)))],
        ),
        Request::IncidentClose { incident, polkit } => (
            "incident_close",
            vec![
                ("incident", Field::Int((*incident).min(MAX_ID))),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::IncidentRotate { incident, polkit } => (
            "incident_rotate",
            vec![
                ("incident", Field::Int((*incident).min(MAX_ID))),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::IncidentRevoke { incident, polkit } => (
            "incident_revoke",
            vec![
                ("incident", Field::Int((*incident).min(MAX_ID))),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        _ => ("incident_list", vec![]),
    }
}

/// Renders a request as a caller sends it. An `id` above [`MAX_ID`] is sent as [`MAX_ID`], the
/// largest the parser reads.
#[must_use]
#[expect(clippy::too_many_lines, reason = "a flat match over every method")]
pub fn render_request(id: u64, request: &Request) -> Vec<u8> {
    let id = id.min(MAX_ID);
    let mut out = format!("{{\"id\":{id},\"method\":");
    let (method, extra): (&str, Vec<(&str, Field)>) = match request {
        Request::Status => ("status", vec![]),
        Request::Lock => ("lock", vec![]),
        Request::Verify => ("verify", vec![]),
        Request::Log => ("log", vec![]),
        Request::Rotate => ("rotate", vec![]),
        Request::SnapshotList
        | Request::SnapshotCreate
        | Request::SnapshotPending
        | Request::SnapshotCancel { .. }
        | Request::SnapshotDelete { .. }
        | Request::SnapshotUnpin { .. }
        | Request::RetentionSet { .. }
        | Request::SnapshotRestore { .. }
        | Request::SnapshotRestoreAll { .. }
        | Request::Rollback { .. } => snapshot_method(request),
        Request::Unlock { recovery } => ("unlock", vec![("recovery", Field::Bool(*recovery))]),
        Request::TpmStatus
        | Request::TpmEnrol { .. }
        | Request::TpmRemove { .. }
        | Request::TpmReseal { .. }
        | Request::UnlockTpm { .. } => tpm_method(request),
        Request::Put { path, secret } => (
            "put",
            vec![
                ("path", Field::Str(path.clone())),
                ("secret", Field::Bool(*secret)),
            ],
        ),
        Request::Get { path } => ("get", vec![("path", Field::Str(path.clone()))]),
        Request::Mount { path } => ("mount", vec![("path", Field::Str(path.clone()))]),
        Request::Unmount { path } => ("unmount", vec![("path", Field::Str(path.clone()))]),
        Request::MountStatus => ("mount_status", vec![]),
        Request::Prompts => ("prompts", vec![]),
        Request::Rules => ("rules", vec![]),
        Request::GuardStatus => ("guard_status", vec![]),
        Request::GuardLearning => ("guard_learning", vec![]),
        Request::GuardExcept { program, polkit } => (
            "guard_except",
            vec![
                ("program", Field::Str(hash_hex(program))),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::GuardUnfreeze { scope, polkit } => (
            "guard_unfreeze",
            vec![
                ("scope", Field::Str(scope_text(scope.as_ref()))),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::GuardConfig { text, polkit } => (
            "guard_config",
            vec![
                ("text", Field::Str(text.clone())),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::IncidentList
        | Request::IncidentShow { .. }
        | Request::IncidentClose { .. }
        | Request::IncidentRotate { .. }
        | Request::IncidentRevoke { .. } => incident_method(request),
        Request::NotifyList => ("notify_list", vec![]),
        Request::NotifyAdd {
            format,
            url,
            polkit,
        } => (
            "notify_add",
            vec![
                ("format", Field::Str(format.clone())),
                ("url", Field::Str(url.clone())),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::NotifyRemove { id, polkit } => (
            "notify_remove",
            vec![
                ("destination", Field::Str(id16_hex(id))),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::NotifyKey { id, polkit } => (
            "notify_key",
            vec![
                ("destination", Field::Str(id16_hex(id))),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::NotifyTest { id } => (
            "notify_test",
            id.iter()
                .map(|id| ("destination", Field::Str(id16_hex(id))))
                .collect(),
        ),
        Request::Revoke { rule, policy } => (
            "revoke",
            vec![
                ("rule", Field::Int(u64::from(*rule))),
                ("policy", Field::Str(hash_hex(policy))),
            ],
        ),
        Request::AgentFeed { agent } => ("agent_feed", vec![("agent", Field::Str(agent.clone()))]),
        Request::Review { polkit } => ("review", vec![("polkit", Field::Bool(*polkit))]),
        Request::AgentScope { cgroup, id } => (
            "agent_scope",
            vec![
                ("cgroup", Field::Str(cgroup.clone())),
                ("scope_id", Field::Int((*id).min(MAX_ID))),
            ],
        ),
        Request::AgentAdd { section, polkit } => (
            "agent_add",
            vec![
                ("section", Field::Str(section.clone())),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
        Request::Approve {
            id,
            decision,
            polkit,
        } => (
            "approve",
            vec![
                ("prompt", Field::Int((*id).min(MAX_ID))),
                ("answer", Field::Str(decision.as_str().to_owned())),
                ("polkit", Field::Bool(*polkit)),
            ],
        ),
    };
    quote(&mut out, method);
    for (key, field) in extra {
        out.push(',');
        quote(&mut out, key);
        out.push(':');
        push_field(&mut out, &field);
    }
    out.push('}');
    out.into_bytes()
}

/// A parsed answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The request's id.
    pub id: u64,
    /// Whether it succeeded.
    pub ok: bool,
    /// The failure's code (empty on success).
    pub code: String,
    /// The failure's text (empty on success).
    pub message: String,
    /// The fields of a success.
    pub fields: std::collections::BTreeMap<String, Value>,
}

/// Reads an answer.
///
/// # Errors
///
/// [`RequestError`] for anything that is not exactly an answer the daemon renders.
pub fn parse_answer(bytes: &[u8]) -> Result<Answer, RequestError> {
    let value = json::parse(bytes, &JsonLimits::ANSWER).map_err(RequestError::Json)?;
    let Value::Object(members) = &value else {
        return Err(RequestError::Schema);
    };
    let id = match members.get("id") {
        Some(Value::Int(n)) => u64::try_from(*n).map_err(|_| RequestError::Schema)?,
        _ => return Err(RequestError::Schema),
    };
    match members.get("ok") {
        Some(Value::Bool(true)) => {
            let Some(Value::Object(fields)) = members.get("result") else {
                return Err(RequestError::Schema);
            };
            Ok(Answer {
                id,
                ok: true,
                code: String::new(),
                message: String::new(),
                fields: fields.clone(),
            })
        }
        Some(Value::Bool(false)) => Ok(Answer {
            id,
            ok: false,
            code: text(members.get("error").ok_or(RequestError::Schema)?, "code")?.to_owned(),
            message: text(members.get("error").ok_or(RequestError::Schema)?, "message")?.to_owned(),
            fields: std::collections::BTreeMap::new(),
        }),
        _ => Err(RequestError::Schema),
    }
}

/// One field of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    /// A string.
    Str(String),
    /// A number.
    Int(u64),
    /// A boolean.
    Bool(bool),
}

fn push_field(out: &mut String, field: &Field) {
    match field {
        Field::Str(s) => quote(out, s),
        Field::Int(i) => out.push_str(&i.to_string()),
        Field::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
    }
}

fn quote(out: &mut String, text: &str) {
    use std::fmt::Write;
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Renders a success answer.
#[must_use]
pub fn ok_response(id: u64, fields: &[(&str, Field)]) -> Vec<u8> {
    let mut out = format!("{{\"id\":{id},\"ok\":true,\"result\":{{");
    for (n, (key, field)) in fields.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        quote(&mut out, key);
        out.push(':');
        push_field(&mut out, field);
    }
    out.push_str("}}");
    out.into_bytes()
}

/// Renders a failure answer: a short code and a text without secrets.
#[must_use]
pub fn error_response(id: u64, code: ErrorCode, message: &str) -> Vec<u8> {
    let mut out = format!("{{\"id\":{id},\"ok\":false,\"error\":{{\"code\":");
    quote(&mut out, code.as_str());
    out.push_str(",\"message\":");
    quote(&mut out, message);
    out.push_str("}}");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(t: &str) -> Result<(u64, Request), RequestError> {
        parse_request(t.as_bytes())
    }

    #[test]
    fn every_method_parses() {
        assert_eq!(
            parse(r#"{"id":7,"method":"status"}"#),
            Ok((7, Request::Status))
        );
        assert_eq!(parse(r#"{"id":1,"method":"lock"}"#), Ok((1, Request::Lock)));
        assert_eq!(
            parse(r#"{"id":1,"method":"verify"}"#),
            Ok((1, Request::Verify))
        );
        assert_eq!(parse(r#"{"id":1,"method":"log"}"#), Ok((1, Request::Log)));
        assert_eq!(
            parse(r#"{"id":1,"method":"log","all":true}"#),
            Err(RequestError::Schema),
            "the request takes no key"
        );
        assert_eq!(
            parse(r#"{"id":1,"method":"rotate"}"#),
            Ok((1, Request::Rotate))
        );
        assert_eq!(
            parse(r#"{"id":2,"method":"unlock","recovery":true}"#),
            Ok((2, Request::Unlock { recovery: true }))
        );
        assert_eq!(
            parse(r#"{"id":2,"method":"unlock"}"#),
            Ok((2, Request::Unlock { recovery: false }))
        );
        assert_eq!(
            parse(r#"{"id":3,"method":"put","path":"a/b","secret":true}"#),
            Ok((
                3,
                Request::Put {
                    path: "a/b".into(),
                    secret: true
                }
            ))
        );
        assert_eq!(
            parse(r#"{"id":3,"method":"put","path":"a/b"}"#),
            Ok((
                3,
                Request::Put {
                    path: "a/b".into(),
                    secret: false
                }
            ))
        );
        assert_eq!(
            parse(r#"{"id":4,"method":"get","path":"a"}"#),
            Ok((4, Request::Get { path: "a".into() }))
        );
    }

    #[test]
    fn the_prompt_methods_parse_with_their_keys_and_no_others() {
        assert_eq!(
            parse(r#"{"id":1,"method":"prompts"}"#),
            Ok((1, Request::Prompts))
        );
        assert_eq!(
            parse(r#"{"id":1,"method":"prompts","uid":0}"#),
            Err(RequestError::Schema),
            "a caller never names its user"
        );
        assert_eq!(
            parse(r#"{"id":2,"method":"approve","prompt":9,"answer":"once"}"#),
            Ok((
                2,
                Request::Approve {
                    id: 9,
                    decision: Decision::Once,
                    polkit: false
                }
            ))
        );
        for bad in [
            r#"{"id":2,"method":"approve","answer":"once"}"#,
            r#"{"id":2,"method":"approve","prompt":9}"#,
            r#"{"id":2,"method":"approve","prompt":9,"answer":"maybe"}"#,
            r#"{"id":2,"method":"approve","prompt":-1,"answer":"once"}"#,
            r#"{"id":2,"method":"approve","prompt":9,"answer":"once","polkit":1}"#,
            r#"{"id":2,"method":"approve","prompt":9,"answer":"once","from":"extension"}"#,
        ] {
            assert_eq!(parse(bad), Err(RequestError::Schema), "{bad}");
        }
    }

    #[test]
    fn only_an_always_answer_without_polkit_brings_a_passphrase_descriptor() {
        let approve = |decision, polkit| Request::Approve {
            id: 1,
            decision,
            polkit,
        };
        assert_eq!(approve(Decision::Always, false).descriptors(), 1);
        assert_eq!(approve(Decision::Always, true).descriptors(), 0);
        assert_eq!(approve(Decision::Once, false).descriptors(), 0);
        assert_eq!(approve(Decision::Deny, false).descriptors(), 0);
        assert_eq!(Request::Prompts.descriptors(), 0);
    }

    #[test]
    fn the_agent_methods_take_their_own_keys_and_a_review_brings_a_passphrase_unless_polkit() {
        assert_eq!(
            parse(r#"{"id":1,"method":"agent_feed"}"#),
            Ok((
                1,
                Request::AgentFeed {
                    agent: String::new()
                }
            ))
        );
        assert_eq!(
            parse(r#"{"id":1,"method":"review"}"#),
            Ok((1, Request::Review { polkit: false }))
        );
        for bad in [
            r#"{"id":1,"method":"agent_feed","agent":3}"#,
            r#"{"id":1,"method":"agent_feed","path":"x"}"#,
            r#"{"id":1,"method":"review","polkit":1}"#,
            r#"{"id":1,"method":"review","agent":"x"}"#,
        ] {
            assert_eq!(parse(bad), Err(RequestError::Schema), "{bad}");
        }
        assert_eq!(Request::Review { polkit: false }.descriptors(), 1);
        assert_eq!(Request::Review { polkit: true }.descriptors(), 0);
        assert_eq!(Request::AgentFeed { agent: "x".into() }.descriptors(), 0);
    }

    #[test]
    fn agent_add_takes_a_section_and_brings_a_passphrase_unless_polkit() {
        let section = "[[agent]]\\nname = \\\"mine\\\"\\n";
        let ok = format!(r#"{{"id":4,"method":"agent_add","section":"{section}"}}"#);
        assert_eq!(
            parse(&ok),
            Ok((
                4,
                Request::AgentAdd {
                    section: "[[agent]]\nname = \"mine\"\n".into(),
                    polkit: false
                }
            ))
        );
        let polkit = r#"{"id":4,"method":"agent_add","section":"x","polkit":true}"#;
        assert!(matches!(
            parse(polkit),
            Ok((4, Request::AgentAdd { polkit: true, .. }))
        ));
        for bad in [
            r#"{"id":4,"method":"agent_add"}"#,
            r#"{"id":4,"method":"agent_add","section":3}"#,
            r#"{"id":4,"method":"agent_add","section":"x","polkit":1}"#,
            r#"{"id":4,"method":"agent_add","section":"x","uid":0}"#,
            r#"{"id":4,"method":"agent_add","section":"x","approver":"extension"}"#,
        ] {
            assert_eq!(parse(bad), Err(RequestError::Schema), "{bad}");
        }
        let add = |polkit| Request::AgentAdd {
            section: "x".into(),
            polkit,
        };
        assert_eq!(add(false).descriptors(), 1);
        assert_eq!(add(true).descriptors(), 0);
        for polkit in [false, true] {
            let request = add(polkit);
            let wire = render_request(9, &request);
            assert_eq!(parse_request(&wire), Ok((9, request)));
        }
    }

    #[test]
    fn the_section_of_an_agent_add_is_taken_at_one_message_and_refused_one_byte_above() {
        // The limit of a string of the API, at its value and one above.
        let message = |n: usize| {
            format!(
                r#"{{"id":4,"method":"agent_add","section":"{}"}}"#,
                "a".repeat(n)
            )
        };
        assert!(matches!(
            parse(&message(MAX_PATH)),
            Ok((4, Request::AgentAdd { section, .. })) if section.len() == MAX_PATH
        ));
        assert!(matches!(
            parse(&message(MAX_PATH + 1)),
            Err(RequestError::Json(_))
        ));
    }

    #[test]
    fn guard_learning_and_guard_except_take_their_keys_and_no_others() {
        let hash = "ab".repeat(32);
        assert_eq!(
            parse(r#"{"id":2,"method":"guard_learning"}"#),
            Ok((2, Request::GuardLearning))
        );
        assert_eq!(
            parse(&format!(
                r#"{{"id":2,"method":"guard_except","program":"{hash}"}}"#
            )),
            Ok((
                2,
                Request::GuardExcept {
                    program: [0xab; 32],
                    polkit: false
                }
            ))
        );
        assert_eq!(
            parse(&format!(
                r#"{{"id":2,"method":"guard_except","program":"{hash}","polkit":true}}"#
            )),
            Ok((
                2,
                Request::GuardExcept {
                    program: [0xab; 32],
                    polkit: true
                }
            ))
        );
        for bad in [
            r#"{"id":2,"method":"guard_except"}"#.to_owned(),
            r#"{"id":2,"method":"guard_except","program":"abcd"}"#.to_owned(),
            r#"{"id":2,"method":"guard_except","program":5}"#.to_owned(),
            format!(r#"{{"id":2,"method":"guard_except","program":"{hash}","x":1}}"#),
            r#"{"id":2,"method":"guard_learning","uid":0}"#.to_owned(),
        ] {
            assert_eq!(parse(&bad), Err(RequestError::Schema), "{bad}");
        }
    }

    #[test]
    fn rules_and_revoke_take_their_keys_and_no_others() {
        let hash = "ab".repeat(32);
        assert_eq!(
            parse(r#"{"id":2,"method":"rules"}"#),
            Ok((2, Request::Rules))
        );
        assert_eq!(
            parse(r#"{"id":2,"method":"guard_status"}"#),
            Ok((2, Request::GuardStatus))
        );
        assert_eq!(
            parse(r#"{"id":2,"method":"guard_status","uid":0}"#),
            Err(RequestError::Schema)
        );
        let ok = format!(r#"{{"id":3,"method":"revoke","rule":4,"policy":"{hash}"}}"#);
        assert_eq!(
            parse(&ok),
            Ok((
                3,
                Request::Revoke {
                    rule: 4,
                    policy: [0xab; 32]
                }
            ))
        );
        for bad in [
            r#"{"id":2,"method":"rules","rule":1}"#.to_owned(),
            r#"{"id":3,"method":"revoke"}"#.to_owned(),
            r#"{"id":3,"method":"revoke","rule":4}"#.to_owned(),
            format!(r#"{{"id":3,"method":"revoke","policy":"{hash}"}}"#),
            format!(r#"{{"id":3,"method":"revoke","rule":-1,"policy":"{hash}"}}"#),
            format!(r#"{{"id":3,"method":"revoke","rule":4294967296,"policy":"{hash}"}}"#),
            format!(r#"{{"id":3,"method":"revoke","rule":"4","policy":"{hash}"}}"#),
            format!(
                r#"{{"id":3,"method":"revoke","rule":4,"policy":"{}"}}"#,
                "ab".repeat(31)
            ),
            format!(
                r#"{{"id":3,"method":"revoke","rule":4,"policy":"{}"}}"#,
                "zz".repeat(32)
            ),
            format!(r#"{{"id":3,"method":"revoke","rule":4,"policy":"{hash}","uid":0}}"#),
            format!(r#"{{"id":3,"method":"revoke","rule":4,"policy":"{hash}","approver":"x"}}"#),
        ] {
            assert_eq!(parse(&bad), Err(RequestError::Schema), "{bad}");
        }
        let max = format!(r#"{{"id":3,"method":"revoke","rule":4294967295,"policy":"{hash}"}}"#);
        assert!(parse(&max).is_ok(), "the largest number a rule has");
        for request in [
            Request::Rules,
            Request::GuardStatus,
            Request::Revoke {
                rule: u32::MAX,
                policy: [7; 32],
            },
        ] {
            assert_eq!(
                request.descriptors(),
                0,
                "a tightening brings no passphrase"
            );
            let wire = render_request(9, &request);
            assert_eq!(parse_request(&wire), Ok((9, request)));
        }
        assert_eq!(hash_from_hex(&hash_hex(&[9; 32])), Some([9; 32]));
        assert_eq!(
            hash_from_hex(&"AB".repeat(32)),
            Some([0xab; 32]),
            "either case"
        );
    }

    #[test]
    fn the_mount_methods_parse_with_their_keys_and_no_others() {
        assert_eq!(
            parse(r#"{"id":5,"method":"mount","path":"/home/u/vault"}"#),
            Ok((
                5,
                Request::Mount {
                    path: "/home/u/vault".into()
                }
            ))
        );
        assert_eq!(
            parse(r#"{"id":6,"method":"unmount","path":"/home/u/vault"}"#),
            Ok((
                6,
                Request::Unmount {
                    path: "/home/u/vault".into()
                }
            ))
        );
        assert_eq!(
            parse(r#"{"id":7,"method":"mount_status"}"#),
            Ok((7, Request::MountStatus))
        );
        for bad in [
            r#"{"id":5,"method":"mount"}"#,
            r#"{"id":5,"method":"mount","path":3}"#,
            r#"{"id":5,"method":"mount","path":"/a","options":"allow_other"}"#,
            r#"{"id":5,"method":"mount","path":"/a","user":0}"#,
            r#"{"id":5,"method":"unmount"}"#,
            r#"{"id":5,"method":"mount_status","path":"/a"}"#,
            r#"{"id":5,"method":"mounts"}"#,
        ] {
            assert_eq!(parse(bad), Err(RequestError::Schema), "{bad}");
        }
    }

    #[test]
    fn the_unavailable_code_is_one_of_the_protocols() {
        assert_eq!(
            "unavailable".parse::<ErrorCode>(),
            Ok(ErrorCode::Unavailable)
        );
        assert_eq!(ErrorCode::Unavailable.as_str(), "unavailable");
    }

    #[test]
    fn descriptors_are_counted_per_method() {
        assert_eq!(Request::Status.descriptors(), 0);
        assert_eq!(Request::Rotate.descriptors(), 0);
        assert_eq!(
            Request::Mount {
                path: String::new()
            }
            .descriptors(),
            0
        );
        assert_eq!(Request::MountStatus.descriptors(), 0);
        assert_eq!(Request::Unlock { recovery: false }.descriptors(), 1);
        assert_eq!(
            Request::Put {
                path: String::new(),
                secret: false
            }
            .descriptors(),
            1
        );
        assert_eq!(
            Request::Get {
                path: String::new()
            }
            .descriptors(),
            1
        );
    }

    #[test]
    fn what_is_not_exactly_a_request_is_refused() {
        for t in [
            r#"{"method":"status"}"#,
            r#"{"id":1}"#,
            r#"{"id":"1","method":"status"}"#,
            r#"{"id":-1,"method":"status"}"#,
            r#"{"id":1,"method":"mount"}"#,
            r#"{"id":1,"method":"policy"}"#,
            r#"{"id":1,"method":"status","extra":1}"#,
            r#"{"id":1,"method":"put","path":"a","secret":1}"#,
            r#"{"id":1,"method":"put"}"#,
            r#"{"id":1,"method":"put","path":5}"#,
            r#"{"id":1,"method":"get","path":"a","secret":true}"#,
            r#"{"id":1,"method":"status","path":"a"}"#,
            r#"{"id":1,"method":"unlock","recovery":"yes"}"#,
        ] {
            assert_eq!(parse(t), Err(RequestError::Schema), "{t}");
        }
    }

    #[test]
    fn json_errors_pass_through() {
        assert_eq!(
            parse("[]"),
            Err(RequestError::Json(json::JsonError::NotObject))
        );
        assert_eq!(parse("{"), Err(RequestError::Json(json::JsonError::Syntax)));
    }

    #[test]
    fn a_path_is_at_most_max_path_bytes() {
        let t = |n: usize| format!(r#"{{"id":1,"method":"get","path":"{}"}}"#, "a".repeat(n));
        assert!(parse(&t(MAX_PATH)).is_ok());
        assert_eq!(
            parse(&t(MAX_PATH + 1)),
            Err(RequestError::Json(json::JsonError::StringTooLong))
        );
    }

    #[test]
    fn a_rendered_id_is_never_above_what_the_parser_reads() {
        for id in [1, MAX_ID, MAX_ID + 1, u64::MAX] {
            let bytes = render_request(id, &Request::Status);
            assert_eq!(parse_request(&bytes), Ok((id.min(MAX_ID), Request::Status)));
        }
    }

    #[test]
    fn the_tpm_requests_take_their_keys_and_their_descriptors() {
        let ok = |text: &str| parse_request(text.as_bytes()).expect("parses").1;
        assert_eq!(ok(r#"{"id":1,"method":"tpm_status"}"#), Request::TpmStatus);
        let enrol = ok(
            r#"{"id":1,"method":"tpm_enrol","pcrs":"4,7","pin":true,"consent":false,"polkit":true}"#,
        );
        assert_eq!(
            enrol,
            Request::TpmEnrol {
                pcrs: vec![4, 7],
                pin: true,
                consent: false,
                polkit: true
            }
        );
        assert_eq!(enrol.descriptors(), 1, "polkit: only the secrets pipe");
        let by_pass = ok(r#"{"id":1,"method":"tpm_enrol","consent":true}"#);
        assert_eq!(by_pass.descriptors(), 2, "the passphrase and the secrets");
        assert_eq!(ok(r#"{"id":1,"method":"tpm_remove"}"#).descriptors(), 1);
        assert_eq!(
            ok(r#"{"id":1,"method":"tpm_remove","polkit":true}"#).descriptors(),
            0
        );
        let hash = "ab".repeat(32);
        let reseal = ok(&format!(
            r#"{{"id":1,"method":"tpm_reseal","states":"{hash},{hash};{hash}","pin":true}}"#
        ));
        assert_eq!(reseal.descriptors(), 2);
        assert_eq!(
            ok(r#"{"id":1,"method":"unlock_tpm","pin":true}"#).descriptors(),
            1
        );
        assert_eq!(ok(r#"{"id":1,"method":"unlock_tpm"}"#).descriptors(), 0);
        // Each limit at its value, which is taken (one past it is in the list below): eight
        // PCRs and number 23, four states of eight values.
        assert_eq!(
            ok(r#"{"id":1,"method":"tpm_enrol","pcrs":"16,17,18,19,20,21,22,23"}"#),
            Request::TpmEnrol {
                pcrs: (16..=23).collect(),
                pin: false,
                consent: false,
                polkit: false
            }
        );
        let eight = [hash.as_str(); 8].join(",");
        let four = [eight.as_str(); 4].join(";");
        let Request::TpmReseal { states, .. } = ok(&format!(
            r#"{{"id":1,"method":"tpm_reseal","states":"{four}"}}"#
        )) else {
            panic!("a reseal");
        };
        assert_eq!(states.len(), 4);
        assert!(states.iter().all(|state| state.len() == 8));
        for bad in [
            r#"{"id":1,"method":"tpm_enrol","pcrs":"4,,7"}"#.to_owned(),
            r#"{"id":1,"method":"tpm_enrol","pcrs":"24"}"#.to_owned(),
            r#"{"id":1,"method":"tpm_enrol","pcrs":"04"}"#.to_owned(),
            r#"{"id":1,"method":"tpm_enrol","pcrs":"1,2,3,4,5,6,7,8,9"}"#.to_owned(),
            r#"{"id":1,"method":"tpm_enrol","pcrs":4}"#.to_owned(),
            r#"{"id":1,"method":"tpm_enrol","pin":"yes"}"#.to_owned(),
            r#"{"id":1,"method":"tpm_enrol","recovery":"words"}"#.to_owned(),
            r#"{"id":1,"method":"tpm_status","polkit":true}"#.to_owned(),
            r#"{"id":1,"method":"tpm_reseal","states":"zz"}"#.to_owned(),
            format!(
                r#"{{"id":1,"method":"tpm_reseal","states":"{hash};{hash};{hash};{hash};{hash}"}}"#
            ),
            format!(
                r#"{{"id":1,"method":"tpm_reseal","states":"{},"}}"#,
                "ab".repeat(32)
            ),
        ] {
            assert_eq!(
                parse_request(bad.as_bytes()).err(),
                Some(RequestError::Schema),
                "{bad}"
            );
        }
        let nine = vec![[1_u8; 32]; 9];
        assert_eq!(states_from_text(&states_text(&[nine])), None);
    }

    #[test]
    fn every_error_code_round_trips_and_others_are_refused() {
        for code in [
            ErrorCode::Usage,
            ErrorCode::Failed,
            ErrorCode::Damage,
            ErrorCode::Locked,
            ErrorCode::Refused,
            ErrorCode::Limit,
            ErrorCode::Busy,
            ErrorCode::Internal,
            ErrorCode::Startup,
            ErrorCode::Unavailable,
            ErrorCode::NoTpm,
            ErrorCode::TpmPin,
        ] {
            assert_eq!(code.as_str().parse::<ErrorCode>(), Ok(code));
            assert_eq!(code.to_string(), code.as_str());
        }
        assert_eq!("Usage".parse::<ErrorCode>(), Err(UnknownCode));
        assert_eq!("".parse::<ErrorCode>(), Err(UnknownCode));
    }

    #[test]
    fn the_id_is_a_u64_that_fits_the_json_integer() {
        assert_eq!(
            parse(r#"{"id":9223372036854775807,"method":"status"}"#),
            Ok((i64::MAX as u64, Request::Status))
        );
    }

    #[test]
    fn an_answer_is_json_that_the_reader_takes_back() {
        let ok = ok_response(
            9,
            &[
                ("mode", Field::Str("degraded".into())),
                ("n", Field::Int(3)),
                ("up", Field::Bool(true)),
            ],
        );
        let Ok(Value::Object(m)) = json::parse(&ok, &JsonLimits::API) else {
            panic!("not json: {}", String::from_utf8_lossy(&ok));
        };
        assert_eq!(m["id"], Value::Int(9));
        assert_eq!(m["ok"], Value::Bool(true));
        let Value::Object(r) = &m["result"] else {
            panic!("result")
        };
        assert_eq!(r["mode"], Value::Str("degraded".into()));
        assert_eq!(r["n"], Value::Int(3));
        assert_eq!(r["up"], Value::Bool(true));
    }

    #[test]
    fn the_lock_methods_parse_and_refuse_every_other_shape() {
        let ok = |text: &str, request: Request| assert_eq!(parse(text), Ok((1, request)));
        ok(
            r#"{"id":1,"method":"snapshot_delete","seq":4}"#,
            Request::SnapshotDelete {
                seq: 4,
                polkit: false,
            },
        );
        ok(
            r#"{"id":1,"method":"snapshot_unpin","seq":4,"polkit":true}"#,
            Request::SnapshotUnpin {
                seq: 4,
                polkit: true,
            },
        );
        ok(
            r#"{"id":1,"method":"retention_set","hourly":24,"weekly":4}"#,
            Request::RetentionSet {
                hourly: 24,
                daily: 0,
                weekly: 4,
                presence: Offer::None,
            },
        );
        ok(
            r#"{"id":1,"method":"snapshot_pending"}"#,
            Request::SnapshotPending,
        );
        ok(
            r#"{"id":1,"method":"snapshot_cancel","pending":3}"#,
            Request::SnapshotCancel { id: 3 },
        );
        for bad in [
            r#"{"id":1,"method":"snapshot_delete"}"#,
            r#"{"id":1,"method":"snapshot_delete","seq":0}"#,
            r#"{"id":1,"method":"snapshot_delete","seq":-1}"#,
            r#"{"id":1,"method":"snapshot_delete","seq":"1"}"#,
            r#"{"id":1,"method":"snapshot_delete","seq":1,"polkit":1}"#,
            r#"{"id":1,"method":"snapshot_delete","seq":1,"time":2}"#,
            r#"{"id":1,"method":"snapshot_unpin","seq":1,"pending":2}"#,
            r#"{"id":1,"method":"retention_set"}"#,
            r#"{"id":1,"method":"retention_set","hourly":0,"daily":0,"weekly":0}"#,
            r#"{"id":1,"method":"retention_set","hourly":-1}"#,
            r#"{"id":1,"method":"retention_set","hourly":"1"}"#,
            r#"{"id":1,"method":"retention_set","hourly":1,"months":2}"#,
            r#"{"id":1,"method":"retention_set","hourly":1,"presence":"fingerprint"}"#,
            r#"{"id":1,"method":"retention_set","hourly":1,"presence":true}"#,
            r#"{"id":1,"method":"retention_set","hourly":1,"polkit":true}"#,
            r#"{"id":1,"method":"snapshot_pending","seq":1}"#,
            r#"{"id":1,"method":"snapshot_cancel"}"#,
            r#"{"id":1,"method":"snapshot_cancel","pending":0}"#,
            r#"{"id":1,"method":"snapshot_cancel","polkit":true}"#,
        ] {
            assert_eq!(parse(bad), Err(RequestError::Schema), "{bad}");
        }
    }

    #[test]
    fn a_rollback_parses_with_its_offender_scope_and_presence_and_refuses_the_rest() {
        use RollbackMode::{DryRun, Passphrase, Polkit};
        use RollbackScope::{Affected, Vault};
        let parse = |text: &str| parse_request(text.as_bytes());
        // A rollback: the offender by hash or the newest anomaly, the whole vault or the affected
        // files, a dry run (no presence) or the real one (passphrase descriptor or polkit).
        let roll = |offender, scope, mode| Request::Rollback {
            offender,
            scope,
            mode,
            snapshot: None,
        };
        let hex = "ab".repeat(32);
        assert_eq!(
            parse(&format!(
                r#"{{"id":3,"method":"rollback","program":"{hex}","whole":true}}"#
            )),
            Ok((3, roll(Some([0xab; 32]), Vault, Passphrase)))
        );
        assert_eq!(
            parse(r#"{"id":3,"method":"rollback","dry_run":true}"#),
            Ok((3, roll(None, Affected, DryRun)))
        );
        assert_eq!(
            parse(r#"{"id":3,"method":"rollback","polkit":true}"#),
            Ok((3, roll(None, Affected, Polkit)))
        );
        assert_eq!(roll(None, Affected, Passphrase).descriptors(), 1);
        assert_eq!(roll(None, Affected, Polkit).descriptors(), 0);
        assert_eq!(
            roll(None, Vault, DryRun).descriptors(),
            0,
            "a dry run needs none"
        );
        assert_eq!(
            parse(r#"{"id":3,"method":"rollback","snapshot":7}"#),
            Ok((
                3,
                Request::Rollback {
                    offender: None,
                    scope: Affected,
                    mode: Passphrase,
                    snapshot: Some(7),
                }
            ))
        );
        for bad in [
            r#"{"id":1,"method":"rollback","snapshot":0}"#,
            r#"{"id":1,"method":"rollback","snapshot":"7"}"#,
            r#"{"id":1,"method":"rollback","program":"zz"}"#,
            r#"{"id":1,"method":"rollback","dry_run":true,"polkit":true}"#,
            r#"{"id":1,"method":"rollback","whole":1}"#,
            r#"{"id":1,"method":"rollback","seq":1}"#,
        ] {
            assert_eq!(parse(bad), Err(RequestError::Schema), "{bad}");
        }
    }

    #[test]
    fn the_incident_methods_parse_and_refuse_every_other_shape() {
        let parse = |text: &str| parse_request(text.as_bytes());
        assert_eq!(
            parse(r#"{"id":1,"method":"incident_list"}"#),
            Ok((1, Request::IncidentList))
        );
        assert_eq!(
            parse(r#"{"id":2,"method":"incident_show","incident":40}"#),
            Ok((2, Request::IncidentShow { incident: 40 }))
        );
        let close = |polkit| Request::IncidentClose {
            incident: 40,
            polkit,
        };
        assert_eq!(
            parse(r#"{"id":3,"method":"incident_close","incident":40}"#),
            Ok((3, close(false)))
        );
        assert_eq!(
            parse(r#"{"id":3,"method":"incident_close","incident":40,"polkit":true}"#),
            Ok((3, close(true)))
        );
        assert_eq!(
            close(false).descriptors(),
            1,
            "the passphrase comes on a descriptor"
        );
        assert_eq!(close(true).descriptors(), 0);
        assert_eq!(Request::IncidentList.descriptors(), 0);
        for (method, make) in [
            (
                "incident_rotate",
                (|polkit| Request::IncidentRotate {
                    incident: 40,
                    polkit,
                }) as fn(bool) -> Request,
            ),
            ("incident_revoke", |polkit| Request::IncidentRevoke {
                incident: 40,
                polkit,
            }),
        ] {
            assert_eq!(
                parse(&format!(r#"{{"id":3,"method":"{method}","incident":40}}"#)),
                Ok((3, make(false)))
            );
            assert_eq!(
                parse(&format!(
                    r#"{{"id":3,"method":"{method}","incident":40,"polkit":true}}"#
                )),
                Ok((3, make(true)))
            );
            assert_eq!(
                (make(false).descriptors(), make(true).descriptors()),
                (1, 0)
            );
            for bad in [
                format!(r#"{{"id":1,"method":"{method}","incident":0}}"#),
                format!(r#"{{"id":1,"method":"{method}"}}"#),
                format!(r#"{{"id":1,"method":"{method}","incident":4,"program":"x"}}"#),
            ] {
                assert_eq!(parse(&bad), Err(RequestError::Schema), "{bad}");
            }
            let request = make(true);
            assert_eq!(
                parse(std::str::from_utf8(&render_request(5, &request)).unwrap()),
                Ok((5, request))
            );
        }
        for bad in [
            r#"{"id":1,"method":"incident_list","incident":1}"#,
            r#"{"id":1,"method":"incident_show"}"#,
            r#"{"id":1,"method":"incident_show","incident":0}"#,
            r#"{"id":1,"method":"incident_show","incident":"4"}"#,
            r#"{"id":1,"method":"incident_show","incident":-4}"#,
            r#"{"id":1,"method":"incident_close","incident":0}"#,
            r#"{"id":1,"method":"incident_close","incident":4,"polkit":1}"#,
            r#"{"id":1,"method":"incident_close","incident":4,"seq":1}"#,
        ] {
            assert_eq!(parse(bad), Err(RequestError::Schema), "{bad}");
        }
        for request in [
            Request::IncidentList,
            Request::IncidentShow { incident: 7 },
            close(true),
        ] {
            assert_eq!(
                parse(std::str::from_utf8(&render_request(5, &request)).unwrap()),
                Ok((5, request.clone())),
                "{request:?}"
            );
        }
    }

    #[test]
    fn the_snapshot_methods_parse_and_refuse_every_other_shape() {
        assert_eq!(
            parse(r#"{"id":1,"method":"snapshot_list"}"#),
            Ok((1, Request::SnapshotList))
        );
        assert_eq!(
            parse(r#"{"id":1,"method":"snapshot_create"}"#),
            Ok((1, Request::SnapshotCreate))
        );
        assert_eq!(
            parse(r#"{"id":2,"method":"snapshot_restore","path":"a/b","seq":7}"#),
            Ok((
                2,
                Request::SnapshotRestore {
                    path: "a/b".into(),
                    at: SnapshotAt::Seq(7)
                }
            ))
        );
        assert_eq!(
            parse(r#"{"id":2,"method":"snapshot_restore","path":"a","time":1700000000}"#),
            Ok((
                2,
                Request::SnapshotRestore {
                    path: "a".into(),
                    at: SnapshotAt::Time(1_700_000_000)
                }
            ))
        );
        // The whole vault is its own request, with presence: one descriptor for the passphrase,
        // none for polkit, and a key the request does not take is refused.
        let all = |at, polkit| Request::SnapshotRestoreAll { at, polkit };
        assert_eq!(
            parse(r#"{"id":3,"method":"snapshot_restore_all","seq":4}"#),
            Ok((3, all(SnapshotAt::Seq(4), false)))
        );
        assert_eq!(
            parse(r#"{"id":3,"method":"snapshot_restore_all","time":9,"polkit":true}"#),
            Ok((3, all(SnapshotAt::Time(9), true)))
        );
        assert_eq!(all(SnapshotAt::Seq(1), false).descriptors(), 1);
        assert_eq!(all(SnapshotAt::Seq(1), true).descriptors(), 0);
        for bad in [
            r#"{"id":1,"method":"snapshot_restore_all"}"#,
            r#"{"id":1,"method":"snapshot_restore_all","seq":0}"#,
            r#"{"id":1,"method":"snapshot_restore_all","seq":1,"time":2}"#,
            r#"{"id":1,"method":"snapshot_restore_all","seq":1,"path":"a"}"#,
            r#"{"id":1,"method":"snapshot_restore_all","seq":1,"polkit":1}"#,
        ] {
            assert_eq!(parse(bad), Err(RequestError::Schema), "{bad}");
        }
        // No pin, no prune: a key the method does not take, both of
        // `seq` and `time`, neither, a zero number, a negative one, a number past MAX_ID and a
        // missing path are all refused.
        for bad in [
            r#"{"id":1,"method":"snapshot_list","pinned":true}"#,
            r#"{"id":1,"method":"snapshot_create","pinned":true}"#,
            r#"{"id":1,"method":"snapshot_create","path":"a"}"#,
            r#"{"id":1,"method":"snapshot_restore","path":"a"}"#,
            r#"{"id":1,"method":"snapshot_restore","path":"a","seq":1,"time":2}"#,
            r#"{"id":1,"method":"snapshot_restore","path":"a","seq":0}"#,
            r#"{"id":1,"method":"snapshot_restore","path":"a","seq":-1}"#,
            r#"{"id":1,"method":"snapshot_restore","seq":1}"#,
            r#"{"id":1,"method":"snapshot_restore","path":"","seq":1}"#,
            r#"{"id":1,"method":"snapshot_restore","path":"a","seq":"1"}"#,
            r#"{"id":1,"method":"snapshot_restore","path":"a","all":true,"seq":1}"#,
            r#"{"id":1,"method":"snapshot_prune"}"#,
            r#"{"id":1,"method":"snapshot_pin"}"#,
        ] {
            assert_eq!(parse(bad), Err(RequestError::Schema), "{bad}");
        }
        let too_big = format!(
            r#"{{"id":1,"method":"snapshot_restore","path":"a","seq":{}}}"#,
            MAX_ID + 1
        );
        assert!(
            parse(&too_big).is_err(),
            "past MAX_ID the JSON reader refuses it"
        );
        assert_eq!(
            Request::SnapshotRestore {
                path: "a".into(),
                at: SnapshotAt::Seq(1)
            }
            .descriptors(),
            0
        );
    }

    #[test]
    fn an_unfreeze_and_a_guard_config_take_their_keys_and_a_scope_that_is_a_hash_or_the_vault() {
        let hash = "ab".repeat(32);
        assert_eq!(
            parse(r#"{"id":1,"method":"guard_unfreeze","scope":"vault"}"#),
            Ok((
                1,
                Request::GuardUnfreeze {
                    scope: None,
                    polkit: false
                }
            ))
        );
        assert_eq!(
            parse(&format!(
                r#"{{"id":1,"method":"guard_unfreeze","scope":"{hash}","polkit":true}}"#
            )),
            Ok((
                1,
                Request::GuardUnfreeze {
                    scope: Some([0xab; 32]),
                    polkit: true
                }
            ))
        );
        assert_eq!(
            parse(r#"{"id":1,"method":"guard_config","text":"[playbook]\n"}"#),
            Ok((
                1,
                Request::GuardConfig {
                    text: "[playbook]\n".to_owned(),
                    polkit: false
                }
            ))
        );
        for bad in [
            r#"{"id":1,"method":"guard_unfreeze"}"#.to_owned(),
            r#"{"id":1,"method":"guard_unfreeze","scope":"all"}"#.to_owned(),
            r#"{"id":1,"method":"guard_unfreeze","scope":"abcd"}"#.to_owned(),
            r#"{"id":1,"method":"guard_unfreeze","scope":"vault","x":1}"#.to_owned(),
            r#"{"id":1,"method":"guard_config"}"#.to_owned(),
            r#"{"id":1,"method":"guard_config","text":5}"#.to_owned(),
            r#"{"id":1,"method":"guard_config","text":"a","polkit":1}"#.to_owned(),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        for (request, descriptors) in [
            (
                Request::GuardUnfreeze {
                    scope: None,
                    polkit: false,
                },
                1,
            ),
            (
                Request::GuardUnfreeze {
                    scope: None,
                    polkit: true,
                },
                0,
            ),
            (
                Request::GuardConfig {
                    text: String::new(),
                    polkit: false,
                },
                1,
            ),
            (
                Request::GuardConfig {
                    text: String::new(),
                    polkit: true,
                },
                0,
            ),
        ] {
            assert_eq!(request.descriptors(), descriptors);
        }
    }

    #[test]
    fn the_notify_requests_take_their_keys_and_an_id_of_32_lower_case_hex_digits() {
        let id = "0102030405060708090a0b0c0d0e0f10";
        let bytes: [u8; 16] = std::array::from_fn(|n| u8::try_from(n + 1).expect("small"));
        assert_eq!(
            parse(r#"{"id":1,"method":"notify_list"}"#),
            Ok((1, Request::NotifyList))
        );
        assert_eq!(
            parse(r#"{"id":1,"method":"notify_add","format":"slack","url":"https://a.org/x"}"#),
            Ok((
                1,
                Request::NotifyAdd {
                    format: "slack".to_owned(),
                    url: "https://a.org/x".to_owned(),
                    polkit: false
                }
            ))
        );
        assert_eq!(
            parse(&format!(
                r#"{{"id":1,"method":"notify_remove","destination":"{id}","polkit":true}}"#
            )),
            Ok((
                1,
                Request::NotifyRemove {
                    id: bytes,
                    polkit: true
                }
            ))
        );
        assert_eq!(
            parse(&format!(
                r#"{{"id":1,"method":"notify_test","destination":"{id}"}}"#
            )),
            Ok((1, Request::NotifyTest { id: Some(bytes) }))
        );
        assert_eq!(
            parse(r#"{"id":1,"method":"notify_test"}"#),
            Ok((1, Request::NotifyTest { id: None }))
        );
    }

    #[test]
    fn a_rendered_notify_request_parses_back_to_itself_and_a_bad_one_is_refused() {
        let id: [u8; 16] = std::array::from_fn(|n| u8::try_from(n + 1).expect("small"));
        for request in [
            Request::NotifyList,
            Request::NotifyAdd {
                format: "generic".to_owned(),
                url: "https://hooks.example.org/a/b".to_owned(),
                polkit: true,
            },
            Request::NotifyRemove { id, polkit: false },
            Request::NotifyRemove { id, polkit: true },
            Request::NotifyKey { id, polkit: false },
            Request::NotifyKey { id, polkit: true },
            Request::NotifyTest { id: None },
            Request::NotifyTest { id: Some(id) },
        ] {
            let bytes = render_request(9, &request);
            assert_eq!(parse_request(&bytes), Ok((9, request)));
        }
        assert_eq!(id16_from_hex(&id16_hex(&id)), Some(id));
        for bad in [
            "",
            "0102",
            "0102030405060708090A0B0C0D0E0F10", // upper case: one spelling
            "0102030405060708090a0b0c0d0e0f1g",
            "00000000000000000000000000000000",
            "0102030405060708090a0b0c0d0e0f1011",
        ] {
            assert_eq!(id16_from_hex(bad), None, "{bad:?}");
        }
        for bad in [
            r#"{"id":1,"method":"notify_add","url":"https://a.org/"}"#,
            r#"{"id":1,"method":"notify_add","format":"slack"}"#,
            r#"{"id":1,"method":"notify_add","format":5,"url":"https://a.org/"}"#,
            r#"{"id":1,"method":"notify_add","format":"slack","url":"https://a.org/","polkit":1}"#,
            r#"{"id":1,"method":"notify_remove"}"#,
            r#"{"id":1,"method":"notify_remove","destination":"abcd"}"#,
            r#"{"id":1,"method":"notify_key"}"#,
            r#"{"id":1,"method":"notify_key","destination":"abcd"}"#,
            r#"{"id":1,"method":"notify_key","destination":"00000000000000000000000000000000"}"#,
            r#"{"id":1,"method":"notify_test","destination":"zz"}"#,
            r#"{"id":1,"method":"notify_test","destination":5}"#,
            r#"{"id":1,"method":"notify_list","polkit":true}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let descriptors = |request: Request| request.descriptors();
        assert_eq!(
            descriptors(Request::NotifyAdd {
                format: String::new(),
                url: String::new(),
                polkit: false
            }),
            2
        );
        // K-1: the pipe the key is written to comes after the presence pipe, if there is one.
        assert_eq!(descriptors(Request::NotifyKey { id, polkit: false }), 2);
        assert_eq!(descriptors(Request::NotifyKey { id, polkit: true }), 1);
        assert_eq!(descriptors(Request::NotifyRemove { id, polkit: true }), 0);
        assert_eq!(descriptors(Request::NotifyTest { id: None }), 0);
        assert_eq!(descriptors(Request::NotifyList), 0);
    }

    #[test]
    fn a_rendered_guard_request_parses_back_to_itself() {
        for request in [
            Request::GuardUnfreeze {
                scope: None,
                polkit: true,
            },
            Request::GuardUnfreeze {
                scope: Some([7; 32]),
                polkit: false,
            },
            Request::GuardConfig {
                text: "[playbook]\nfreeze_score = 250\n".to_owned(),
                polkit: false,
            },
            Request::GuardLearning,
            Request::GuardExcept {
                program: [7; 32],
                polkit: true,
            },
            Request::GuardExcept {
                program: [0; 32],
                polkit: false,
            },
        ] {
            let bytes = render_request(9, &request);
            assert_eq!(parse_request(&bytes), Ok((9, request)));
        }
    }

    #[test]
    fn every_coverage_word_names_itself_and_no_other_word_is_one() {
        for coverage in [Coverage::Complete, Coverage::Partial, Coverage::None] {
            assert_eq!(Coverage::from_word(coverage.word()), Some(coverage));
        }
        for bad in ["", "Complete", "partly", "none "] {
            assert_eq!(Coverage::from_word(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_rendered_rollback_parses_back_to_itself() {
        for request in [
            Request::Rollback {
                offender: Some([0x5a; 32]),
                scope: RollbackScope::Vault,
                mode: RollbackMode::Polkit,
                snapshot: Some(12),
            },
            Request::Rollback {
                offender: None,
                scope: RollbackScope::Affected,
                mode: RollbackMode::DryRun,
                snapshot: None,
            },
        ] {
            let bytes = render_request(9, &request);
            assert_eq!(parse_request(&bytes), Ok((9, request)));
        }
    }

    #[test]
    fn a_rendered_request_parses_back_to_itself() {
        for request in [
            Request::SnapshotList,
            Request::SnapshotCreate,
            Request::SnapshotPending,
            Request::SnapshotCancel { id: 5 },
            Request::SnapshotCancel { id: MAX_ID },
            Request::SnapshotDelete {
                seq: 3,
                polkit: false,
            },
            Request::SnapshotDelete {
                seq: MAX_ID,
                polkit: true,
            },
            Request::SnapshotUnpin {
                seq: 4,
                polkit: true,
            },
            Request::RetentionSet {
                hourly: 24,
                daily: 7,
                weekly: 2,
                presence: Offer::Passphrase,
            },
            Request::RetentionSet {
                hourly: 0,
                daily: 0,
                weekly: 1,
                presence: Offer::Polkit,
            },
            Request::RetentionSet {
                hourly: 48,
                daily: 30,
                weekly: 12,
                presence: Offer::None,
            },
            Request::SnapshotRestore {
                path: "a \"q\" é".into(),
                at: SnapshotAt::Seq(MAX_ID),
            },
            Request::SnapshotRestore {
                path: "x".into(),
                at: SnapshotAt::Time(MAX_ID),
            },
            Request::SnapshotRestoreAll {
                at: SnapshotAt::Seq(5),
                polkit: true,
            },
            Request::SnapshotRestoreAll {
                at: SnapshotAt::Time(0),
                polkit: false,
            },
            Request::Status,
            Request::Lock,
            Request::Verify,
            Request::Log,
            Request::Rotate,
            Request::Unlock { recovery: true },
            Request::Unlock { recovery: false },
            Request::Put {
                path: "a \"q\" \\ é".into(),
                secret: true,
            },
            Request::Get { path: "x/y".into() },
            Request::Mount {
                path: "/home/u/my vault".into(),
            },
            Request::Unmount {
                path: "/home/u/vault".into(),
            },
            Request::MountStatus,
            Request::Prompts,
            Request::Approve {
                id: 12,
                decision: Decision::Always,
                polkit: true,
            },
            Request::Approve {
                id: MAX_ID,
                decision: Decision::Deny,
                polkit: false,
            },
            Request::AgentFeed {
                agent: "claude-code".into(),
            },
            Request::AgentFeed {
                agent: String::new(),
            },
            Request::Review { polkit: true },
            Request::Review { polkit: false },
        ] {
            let bytes = render_request(77, &request);
            assert_eq!(parse_request(&bytes), Ok((77, request)));
        }
    }

    #[test]
    fn a_scope_registration_takes_its_two_keys_and_no_descriptor() {
        for id in [9, MAX_ID] {
            let request = Request::AgentScope {
                cgroup: "/a/crypthix-agent-codex-1.scope".into(),
                id,
            };
            let bytes = render_request(77, &request);
            assert_eq!(parse_request(&bytes), Ok((77, request)));
        }
        let good = r#"{"id":1,"method":"agent_scope","cgroup":"/a/crypthix-agent-codex-1.scope","scope_id":5}"#;
        assert_eq!(
            parse_request(good.as_bytes()),
            Ok((
                1,
                Request::AgentScope {
                    cgroup: "/a/crypthix-agent-codex-1.scope".into(),
                    id: 5
                }
            ))
        );
        // The inode at the largest number a message may carry is taken, one above is not.
        let at = format!(r#"{{"id":1,"method":"agent_scope","cgroup":"/a","scope_id":{MAX_ID}}}"#);
        assert_eq!(
            parse_request(at.as_bytes()),
            Ok((
                1,
                Request::AgentScope {
                    cgroup: "/a".into(),
                    id: MAX_ID
                }
            ))
        );
        let over = format!(
            r#"{{"id":1,"method":"agent_scope","cgroup":"/a","scope_id":{}}}"#,
            MAX_ID + 1
        );
        assert!(parse_request(over.as_bytes()).is_err());
        for bad in [
            r#"{"id":1,"method":"agent_scope","cgroup":"/a"}"#,
            r#"{"id":1,"method":"agent_scope","scope_id":5}"#,
            r#"{"id":1,"method":"agent_scope","cgroup":"/a","scope_id":-1}"#,
            r#"{"id":1,"method":"agent_scope","cgroup":"/a","scope_id":"5"}"#,
            r#"{"id":1,"method":"agent_scope","cgroup":1,"scope_id":5}"#,
            r#"{"id":1,"method":"agent_scope","cgroup":"/a","scope_id":5,"x":1}"#,
        ] {
            assert_eq!(
                parse_request(bad.as_bytes()),
                Err(RequestError::Schema),
                "{bad}"
            );
        }
        assert_eq!(
            Request::AgentScope {
                cgroup: "/a".into(),
                id: 1
            }
            .descriptors(),
            0
        );
    }

    #[test]
    fn an_answer_is_read_back_whole() {
        let ok = ok_response(
            5,
            &[
                ("s", Field::Str("v".into())),
                ("n", Field::Int(2)),
                ("b", Field::Bool(false)),
            ],
        );
        let a = parse_answer(&ok).expect("answer");
        assert_eq!((a.id, a.ok), (5, true));
        assert_eq!(a.fields["s"], Value::Str("v".into()));
        assert_eq!(a.fields["n"], Value::Int(2));
        let e = parse_answer(&error_response(6, ErrorCode::Failed, "why \"x\"")).expect("answer");
        assert_eq!(
            (e.id, e.ok, e.code.as_str(), e.message.as_str()),
            (6, false, "failed", "why \"x\"")
        );
        assert_eq!(parse_answer(b"{}"), Err(RequestError::Schema));
        assert!(parse_answer(b"[").is_err());
    }

    #[test]
    fn an_answer_may_have_up_to_the_holder_s_field_limit() {
        let fields = |n: usize| -> Vec<(String, Field)> {
            (0..n).map(|i| (format!("k{i}"), Field::Int(1))).collect()
        };
        let render = |n: usize| {
            let owned = fields(n);
            let borrowed: Vec<(&str, Field)> =
                owned.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
            ok_response(1, &borrowed)
        };
        assert!(parse_answer(&render(crate::internal::MAX_FIELDS)).is_ok());
        assert!(parse_answer(&render(crate::internal::MAX_FIELDS + 1)).is_err());
    }

    #[test]
    fn an_error_answer_escapes_its_text() {
        let e = error_response(1, ErrorCode::Failed, "quote \" back \\ nl \n ctl \u{1} é");
        let Ok(Value::Object(m)) = json::parse(&e, &JsonLimits::API) else {
            panic!("not json: {}", String::from_utf8_lossy(&e));
        };
        assert_eq!(m["ok"], Value::Bool(false));
        let Value::Object(err) = &m["error"] else {
            panic!("error")
        };
        assert_eq!(err["code"], Value::Str("failed".into()));
        assert_eq!(
            err["message"],
            Value::Str("quote \" back \\ nl \n ctl \u{1} é".into())
        );
    }
}

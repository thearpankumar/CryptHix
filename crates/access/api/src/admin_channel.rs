//! The messages between the key holder and the decider for first-use prompts and protected
//! policy changes (A3, A14, M-7, M-26).
//!
//! The key holder alone checks presence and writes the log, and the decider alone knows the
//! pending prompts and reads a caller's identity from `/proc`, so an answer to a prompt takes
//! two questions from the holder: [`AdminAsk::Prepare`], which has the decider check who asks
//! and work out what an "always" answer would write, and, once the holder has logged that,
//! [`AdminAsk::Commit`], which has the decider write it. Every message is fixed binary within
//! limits, with one reading: what decodes encodes back to the same bytes.

use crate::internal::InternalError;
use crate::presence::{PolkitAnswer, PolkitSubject};
use crate::vault_channel::{Reader, finish, put_bytes};

/// The most bytes of one message of this channel.
pub const MAX_ADMIN: usize = 1 << 20;
/// The most prompts one list carries.
pub const MAX_LIST: usize = 64;
/// The most ancestors of one prompt.
pub const MAX_ANCESTORS: usize = 16;
/// The longest path or executable path.
pub const MAX_NAME: usize = 4096;
/// The most bytes of the changed-files line of a prompt.
pub const MAX_CHANGED: usize = 1024;
/// The longest agent name in a request for a feed.
pub const MAX_AGENT_NAME: usize = 64;
/// The longest text of a refusal.
pub const MAX_WHY: usize = 1024;
/// The most denial summaries one answer carries.
pub const MAX_SUMMARIES: usize = 128;
/// The most bytes of one denial summary's details.
pub const MAX_SUMMARY: usize = 1024;
/// The most path hashes a guard set carries.
pub const MAX_GUARD_HASHES: usize = 32;
/// The most path hashes in one entry of a [`AdminAsk::Touched`] answer.
pub const TOUCHED_PER_ENTRY: usize = 31;
/// The most entries after the header in one page of a [`AdminAsk::Touched`] answer.
pub const TOUCHED_ENTRIES: usize = 120;
/// The most pages of an [`AdminAsk::Touched`] answer a rollback reads.
pub const TOUCHED_PAGES: u32 = 16;

/// What the user answered: the one type of the request, the key holder and the decider.
pub use crate::request::Decision as Answer;

/// What a request of the API did to a path, for [`AdminAsk::GuardApi`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiTouch {
    /// A read (`get`).
    Get,
    /// A create or overwrite (`put`).
    Put,
    /// A restore of a path.
    Restore,
}

impl ApiTouch {
    /// The code on the wire.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Get => 1,
            Self::Put => 2,
            Self::Restore => 3,
        }
    }

    /// The touch a code names, `None` for any other.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Get),
            2 => Some(Self::Put),
            3 => Some(Self::Restore),
            _ => None,
        }
    }
}

/// What the decider found of one process of the daemon when it compared it with the helper's
/// exec-time record (M-20, R-133): only `Verified` is a process the kernel saw start as the
/// daemon's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessCheck {
    /// The record names the file the process runs, was made for this process and is the
    /// daemon's own (its kind and its user).
    Verified,
    /// No record: the process started before the guard was loaded, or the guard forgot it.
    Missing,
    /// The record is older than the process: left over from another process.
    Stale,
    /// The record is for another file than the one the process runs.
    Mismatch,
    /// The helper could not be asked or did not answer.
    Unavailable,
    /// A record that is not a daemon's: another kind of program or another user.
    Foreign,
    /// The process could not be read (it ended, or is another user's).
    Unreadable,
}

impl ProcessCheck {
    /// The code on the wire.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Verified => 0,
            Self::Missing => 1,
            Self::Stale => 2,
            Self::Mismatch => 3,
            Self::Unavailable => 4,
            Self::Foreign => 5,
            Self::Unreadable => 6,
        }
    }

    /// The check a code names, `None` for any other.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Verified),
            1 => Some(Self::Missing),
            2 => Some(Self::Stale),
            3 => Some(Self::Mismatch),
            4 => Some(Self::Unavailable),
            5 => Some(Self::Foreign),
            6 => Some(Self::Unreadable),
            _ => None,
        }
    }

    /// What it means, in words for `status`.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Verified => "has its exec-time record",
            Self::Missing => "has no exec-time record",
            Self::Stale => "has only a record older than the process",
            Self::Mismatch => "has a record of another file",
            Self::Unavailable => "could not be checked: the root helper did not answer",
            Self::Foreign => "has a record that is not the daemon's",
            Self::Unreadable => "could not be read",
        }
    }
}

/// The processes of the daemon that [`AdminAsk::DaemonRecords`] names, in this order.
pub const DAEMON_PROCESSES: [&str; 4] = [
    "the front",
    "the decider",
    "the mount process",
    "the key holder",
];

/// What the key holder asks the decider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminAsk {
    /// The open prompts of `uid`.
    List {
        /// The user.
        uid: u32,
    },
    /// Check who asks and work out what `answer` to prompt `id` of `uid` would change.
    Prepare {
        /// The user.
        uid: u32,
        /// The prompt.
        id: u64,
        /// The answer.
        answer: Answer,
        /// The process that sent the answer, from the kernel's record, never from the request.
        approver_pid: u32,
    },
    /// Do what [`AdminAsk::Prepare`] worked out and close the prompt.
    Commit {
        /// The user.
        uid: u32,
        /// The prompt.
        id: u64,
        /// The answer.
        answer: Answer,
    },
    /// The hash of the policy text the log says is the current one (none if it says nothing),
    /// which the decider holds a policy file to when it loads it (M-7).
    Expect {
        /// The user.
        uid: u32,
        /// The hash, if the log holds one.
        policy: Option<[u8; 32]>,
    },
    /// The denial summaries of `uid` whose windows are over.
    Summaries {
        /// The user.
        uid: u32,
    },
    /// The tainted projects of `uid` that the log does not hold yet, as the details of a taint
    /// record; the answer is a list of at most one entry (M-24).
    Taint {
        /// The user.
        uid: u32,
    },
    /// The tainted projects the log holds for `uid`, as the details of a taint or review
    /// record, put back after a restart (M-24).
    Restore {
        /// The user.
        uid: u32,
        /// The details.
        set: Vec<u8>,
    },
    /// The review of the agent's changes (M-24). The decider checks that the process
    /// `approver_pid` may answer for the user, as it does for a prompt, and that it is not in an
    /// agent's tree, and answers with the count of the agent's writes so far (one entry of
    /// eight bytes); with `commit` it also forgets every taint, after the key holder saw
    /// presence and logged the review, and only if the tree has not written since the count
    /// `writes`.
    Review {
        /// The user.
        uid: u32,
        /// The process that asked, from the kernel's record.
        approver_pid: u32,
        /// Whether to forget the taint, not only to check.
        commit: bool,
        /// The count of the agent's writes the check answered, for a commit.
        writes: u64,
    },
    /// The last accesses of the agent `agent` as lines of text, oldest first, or the names of the
    /// agents with accesses if `agent` is empty.
    Feed {
        /// The user.
        uid: u32,
        /// The agent's name, at most [`MAX_AGENT_NAME`] bytes.
        agent: String,
    },
    /// Check who asks and work out what adding the `[[agent]]` tables in `section` to the policy
    /// in force would write (U1, A14); the answer is [`AdminReply::Prepared`] with the hash of
    /// the new policy text in `new_policy`, and nothing is written until
    /// [`AdminAsk::CommitPolicy`].
    PreparePolicy {
        /// The user.
        uid: u32,
        /// The process that asked, from the kernel's record, never from the request.
        approver_pid: u32,
        /// The text of the tables, at most [`MAX_NAME`] bytes.
        section: Vec<u8>,
    },
    /// Write what [`AdminAsk::PreparePolicy`] worked out and put it in force.
    CommitPolicy {
        /// The user.
        uid: u32,
    },
    /// The standing approvals of the user's policy (A5, A14): the answer is
    /// [`AdminReply::Summaries`], the hash of the policy text first (32 bytes), then one entry
    /// for each rule that only grants: its number (4 bytes) and a line of text.
    Rules {
        /// The user.
        uid: u32,
    },
    /// Check who asks and work out what taking back the rule `rule` of the policy `policy`
    /// would write (A5, A14): a tightening, so the answer is [`AdminReply::Prepared`] and the
    /// change is written by [`AdminAsk::CommitPolicy`] once the key holder has logged it.
    PrepareRevoke {
        /// The user.
        uid: u32,
        /// The process that asked, from the kernel's record, never from the request.
        approver_pid: u32,
        /// The rule's number, from [`AdminAsk::Rules`].
        rule: u32,
        /// The hash of the policy the number is for; another policy in force is refused.
        policy: [u8; 32],
    },
    /// Check who asks and register the launcher scope at `cgroup` whose directory has the inode
    /// `id`: only the installed command line on a terminal of the user, outside every
    /// agent tree, may, and the decider checks the path and the inode against the control group
    /// file system itself. The answer is [`AdminReply::Done`] or a refusal.
    RegisterScope {
        /// The user.
        uid: u32,
        /// The process that asked, from the kernel's record, never from the request.
        approver_pid: u32,
        /// The scope's cgroup path.
        cgroup: Vec<u8>,
        /// The inode of the scope's directory.
        id: u64,
    },
    /// Put the canaries of `uid`'s vault, as the hashes of their paths, in the decider's guard,
    /// replacing the set it holds (A6, A-14). Memory only: nothing is stored there.
    GuardSet {
        /// The user.
        uid: u32,
        /// The path hashes, at most [`MAX_GUARD_HASHES`].
        hashes: Vec<[u8; 32]>,
    },
    /// What the guard of `uid` holds: the answer is one [`AdminReply::Summaries`] entry of
    /// 32 bytes, four big-endian u64 numbers: the canaries watched, the alerts raised, the alerts
    /// held back by the rate bound and the programs the guard scores (A6).
    GuardStatus {
        /// The user.
        uid: u32,
    },
    /// Tell the guard of `uid` when learning mode began and which programs have an exception
    /// (W7, A16): from the log, at each unlock and after each change. Memory only.
    GuardState {
        /// The user.
        uid: u32,
        /// Unix seconds of the first unlock.
        started: u64,
        /// The programs with an exception, at most [`MAX_GUARD_HASHES`].
        exceptions: Vec<[u8; 32]>,
    },
    /// The learning state of `uid`'s guard: one [`AdminReply::Summaries`] entry of 32 bytes,
    /// four big-endian u64 numbers: when learning began (0 if never told), whether it runs now
    /// (0 or 1), the second it ends and the exceptions held.
    GuardLearning {
        /// The user.
        uid: u32,
    },
    /// A get, a put or a restore that process `pid` asked the key holder for, as the guard sees
    /// it (A6, A7): the decider works out the program from `pid` and counts one touch of the
    /// path, named by its hash; a process it cannot read, or whose start time is not
    /// `start_ticks`, is counted as an unknown program and the touch is not lost. The API
    /// reaches the vault without the mount, so this is how a program that reads canaries through
    /// it is seen. Numbers and hashes only. **It has no answer**: the key holder sends it and
    /// goes on, and a decider that is slow costs a request nothing.
    GuardApi {
        /// The user.
        uid: u32,
        /// The process that made the request, from the kernel's record, never from the request.
        pid: u32,
        /// Its start time in clock ticks as the front read it while the pidfd showed it alive,
        /// zero where it was not read.
        start_ticks: u64,
        /// The hash of the vault path, as the guard hashes mount paths.
        path: [u8; 32],
        /// What it did.
        touch: ApiTouch,
    },
    /// The check and the commit of an unfreeze (A8, W29): the decider checks that the process
    /// `approver_pid` may answer for the user, is not in an agent's tree and is not itself
    /// frozen, and that something is frozen under `scope`; with `commit` it lifts the freeze,
    /// after the key holder saw presence and logged the unfreeze. The check answers with one
    /// [`AdminReply::Summaries`] entry holding the hash of the approver's program.
    Unfreeze {
        /// The user.
        uid: u32,
        /// The process that asked, from the kernel's record, never from the request.
        approver_pid: u32,
        /// The tree's hash, or none for the whole vault.
        scope: Option<[u8; 32]>,
        /// Whether to lift the freeze, not only to check.
        commit: bool,
    },
    /// Check who proposes a new `guard.toml` (an approver outside every agent's tree) and that
    /// `text` is one the guard accepts, and keep it for [`AdminAsk::GuardConfig`]; the answer is
    /// [`AdminReply::Prepared`] with the hash of the text in `new_policy` and the hash of the
    /// accepted one (zero for the defaults) in `old_policy` (A8).
    PrepareGuard {
        /// The user.
        uid: u32,
        /// The process that asked, from the kernel's record, never from the request.
        approver_pid: u32,
        /// The text, at most [`MAX_NAME`] bytes.
        text: Vec<u8>,
    },
    /// The hash of the `guard.toml` the log names as accepted (none: the safe defaults), pushed
    /// at each unlock and after each change. The decider writes the text kept by
    /// [`AdminAsk::PrepareGuard`] when its hash is `accepted`, and then loads the file held to
    /// that hash; a file that is missing, does not match or does not read gives the defaults
    /// and never fails open (A8).
    GuardConfig {
        /// The user.
        uid: u32,
        /// The accepted hash, if the log holds one.
        accepted: Option<[u8; 32]>,
    },
    /// Work out the policy without the standing approvals of `program` (an emergency, A8): the
    /// answer is [`AdminReply::Prepared`], or a refusal when the program is the user's own
    /// command line or the key holder, or has nothing to withdraw. Written by
    /// [`AdminAsk::CommitPolicy`] once the key holder has logged it.
    PrepareWithdraw {
        /// The user.
        uid: u32,
        /// The program, by hash.
        program: [u8; 32],
    },
    /// What the playbook holds of `uid`'s scopes: one [`AdminReply::Summaries`] entry for each,
    /// the vault first: a code (0 vault, 1 tree), the tree's hash (zero for the vault), the level
    /// code and the seconds left (a big-endian u64). Hashes and numbers only, never a path.
    PlaybookStatus {
        /// The user.
        uid: u32,
    },
    /// A vault of `uid` was unlocked: the decider looks at the machine's swap and starts the
    /// leak notices of this unlock afresh (A9, M-27). The answer is [`AdminReply::Done`]; what
    /// it found is told to the user as a notice, never carried back.
    LeakCheck {
        /// The user.
        uid: u32,
    },
    /// The path hashes the guard of `uid` saw `offender` change (a program or an agent tree) and
    /// the ones every other identity changed, `page` by page (U3): the answer is
    /// [`AdminReply::Summaries`], a header first (a flag byte for more pages to follow, one for
    /// paths the ledger dropped at its bound, and the latest change of an identity it forgot, a
    /// big-endian u64, 0 for none), then entries of a tag byte (0 the offender's, 1 the others')
    /// and up to [`TOUCHED_PER_ENTRY`] hashes. The ledger is split at page 0 and the other pages
    /// are cut from that copy. Hashes only, never a path; memory only in the decider.
    Touched {
        /// The user.
        uid: u32,
        /// The program or tree, by hash.
        offender: [u8; 32],
        /// Only the changes made at or after this time, Unix seconds: the clean snapshot's.
        since: u64,
        /// The page, from 0.
        page: u32,
    },
    /// Start `pkcheck` for `subject`, in the decider, on a thread of its own: the key holder
    /// starts no process (M-56) and learns only the verdict for this one change (A14).
    PolkitStart {
        /// The process polkit is asked about.
        subject: PolkitSubject,
        /// The hash of the change the check is for; the verdict names it again.
        action: [u8; 32],
    },
    /// Compare the processes of the daemon with the root helper's exec-time record of each
    /// (M-20, R-133): the answer is [`AdminReply::Summaries`] with one entry of one byte for each
    /// process, a [`ProcessCheck`] code, in the order of [`DAEMON_PROCESSES`]. The key holder
    /// names the processes (the front told it at start); the decider reads each one itself.
    DaemonRecords {
        /// The process IDs of the front, the decider, the mount process and the key holder.
        pids: [u32; 4],
    },
    /// Ask whether the check [`AdminAsk::PolkitStart`] began for the same subject and action has
    /// ended, and take its verdict.
    PolkitPoll {
        /// The process polkit was asked about.
        subject: PolkitSubject,
        /// The hash of the change.
        action: [u8; 32],
    },
}

/// What the playbook holds against one scope, as one line of [`AdminAsk::PlaybookStatus`]'s
/// answer: the one place the layout is written and read, so the decider and the key holder
/// cannot drift apart (A8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeLine {
    /// The tree's hash, or `None` for the whole vault.
    pub tree: Option<[u8; 32]>,
    /// The level's code: [`ScopeLine::ALERT`] to [`ScopeLine::EMERGENCY`].
    pub level: u8,
    /// The seconds left of the cooldown.
    pub seconds: u64,
}

impl ScopeLine {
    /// The length of an encoded line: a scope code, the tree's hash, a level code and the seconds.
    pub const LEN: usize = 1 + 32 + 1 + 8;
    /// The scope code of the vault.
    pub const VAULT: u8 = 0;
    /// The scope code of a tree.
    pub const TREE: u8 = 1;
    /// The level code of an alert.
    pub const ALERT: u8 = 1;
    /// The level code of a throttle.
    pub const THROTTLE: u8 = 2;
    /// The level code of a freeze.
    pub const FREEZE: u8 = 3;
    /// The level code of an emergency.
    pub const EMERGENCY: u8 = 4;

    /// The line's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.push(self.tree.map_or(Self::VAULT, |_| Self::TREE));
        out.extend_from_slice(&self.tree.unwrap_or([0; 32]));
        out.push(self.level);
        out.extend_from_slice(&self.seconds.to_be_bytes());
        out
    }

    /// The line `bytes` hold, or `None` for anything that is not exactly one: a wrong length, a
    /// scope or level code that is not named, or a hash on the vault's line.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let [scope, rest @ ..] = bytes else {
            return None;
        };
        let (key, tail) = rest.split_first_chunk::<32>()?;
        let [level, seconds @ ..] = tail else {
            return None;
        };
        let seconds = u64::from_be_bytes(<[u8; 8]>::try_from(seconds).ok()?);
        if !(Self::ALERT..=Self::EMERGENCY).contains(level) {
            return None;
        }
        let tree = match *scope {
            Self::VAULT if *key == [0; 32] => None,
            Self::TREE => Some(*key),
            _ => return None,
        };
        Some(Self {
            tree,
            level: *level,
            seconds,
        })
    }

    /// The level's word.
    #[must_use]
    pub const fn level_name(&self) -> &'static str {
        match self.level {
            Self::ALERT => "alert",
            Self::THROTTLE => "throttle",
            Self::FREEZE => "freeze",
            _ => "emergency",
        }
    }
}

/// One open prompt, as the list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptRecord {
    /// The prompt's ID.
    pub id: u64,
    /// How long it has been open.
    pub age_ms: u64,
    /// The asking process.
    pub pid: u32,
    /// Its start time in clock ticks.
    pub start_ticks: u64,
    /// Hash of its executable.
    pub program: [u8; 32],
    /// Its executable's path as the kernel names it.
    pub exe_path: Vec<u8>,
    /// The hashes of its ancestors' executables, nearest first.
    pub tree: Vec<[u8; 32]>,
    /// The path in the vault.
    pub path: Vec<u8>,
    /// The operation's code.
    pub operation: u8,
    /// The agent's changed files the prompt is about (M-24), as one line, or empty.
    pub changed: Vec<u8>,
}

/// What the decider worked out for an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    /// Hash of the program that sent the answer.
    pub approver_program: [u8; 32],
    /// The prompt's program, path and operation, as hashes.
    pub subject_program: [u8; 32],
    /// Hash of the prompt's path.
    pub subject_path: [u8; 32],
    /// The prompt's operation.
    pub operation: u8,
    /// Hash of the policy text now in force (all zero for the built-in defaults).
    pub old_policy: [u8; 32],
    /// Hash of the policy text an "always" answer writes (all zero for another answer).
    pub new_policy: [u8; 32],
}

/// The decider's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminReply {
    /// The open prompts, and a notice to show with them (empty when there is none): the
    /// reason the policy file was refused, for one.
    Prompts {
        /// The notice.
        notice: String,
        /// The open prompts.
        list: Vec<PromptRecord>,
    },
    /// What the answer changes.
    Prepared(Prepared),
    /// Done.
    Done,
    /// Refused, and why.
    Refused(String),
    /// The details of each denial summary, as the log holds them.
    Summaries(Vec<Vec<u8>>),
    /// The state of a polkit check, with the subject and action it is for: `None` while it
    /// runs. The key holder takes a verdict only for the subject and action it asked about.
    Polkit {
        /// The process polkit was asked about.
        subject: PolkitSubject,
        /// The hash of the change.
        action: [u8; 32],
        /// The verdict, once there is one.
        answer: Option<PolkitAnswer>,
    },
}

fn put_subject(out: &mut Vec<u8>, subject: &PolkitSubject, action: &[u8; 32]) {
    out.extend_from_slice(&subject.pid.to_be_bytes());
    out.extend_from_slice(&subject.start_ticks.to_be_bytes());
    out.extend_from_slice(&subject.uid.to_be_bytes());
    out.extend_from_slice(action);
}

fn subject(r: &mut Reader<'_>) -> Result<(PolkitSubject, [u8; 32]), InternalError> {
    let subject = PolkitSubject {
        pid: r.u32()?,
        start_ticks: r.u64()?,
        uid: r.u32()?,
    };
    Ok((subject, array(r)?))
}

fn put_name(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), InternalError> {
    put_bytes(out, bytes, MAX_NAME)
}

/// The bytes of a `PrepareRevoke`: its code, the user, the process and the rule, and the hash.
fn put_revoke(out: &mut Vec<u8>, numbers: [u32; 3], policy: &[u8; 32]) {
    out.push(15);
    for number in numbers {
        out.extend_from_slice(&number.to_be_bytes());
    }
    out.extend_from_slice(policy);
}

fn array(r: &mut Reader<'_>) -> Result<[u8; 32], InternalError> {
    r.take(32)?.try_into().map_err(|_| InternalError)
}

fn put_flag_hash(out: &mut Vec<u8>, hash: Option<&[u8; 32]>) {
    out.push(u8::from(hash.is_some()));
    if let Some(hash) = hash {
        out.extend_from_slice(hash);
    }
}

fn read_flag_hash(r: &mut Reader<'_>) -> Result<Option<[u8; 32]>, InternalError> {
    if r.flag()? {
        Ok(Some(array(r)?))
    } else {
        Ok(None)
    }
}

/// The bytes of a message that holds only a user: its code and the user.
fn put_uid(out: &mut Vec<u8>, code: u8, uid: u32) {
    out.push(code);
    out.extend_from_slice(&uid.to_be_bytes());
}

fn put_guard_state(
    out: &mut Vec<u8>,
    uid: u32,
    started: u64,
    exceptions: &[[u8; 32]],
) -> Result<(), InternalError> {
    if exceptions.len() > MAX_GUARD_HASHES {
        return Err(InternalError);
    }
    out.push(18);
    out.extend_from_slice(&uid.to_be_bytes());
    out.extend_from_slice(&started.to_be_bytes());
    out.extend_from_slice(
        &u32::try_from(exceptions.len())
            .map_err(|_| InternalError)?
            .to_be_bytes(),
    );
    for hash in exceptions {
        out.extend_from_slice(hash);
    }
    Ok(())
}

fn put_guard_api(
    out: &mut Vec<u8>,
    ids: [u32; 2],
    start_ticks: u64,
    path: &[u8; 32],
    touch: ApiTouch,
) {
    out.push(20);
    for id in ids {
        out.extend_from_slice(&id.to_be_bytes());
    }
    out.extend_from_slice(&start_ticks.to_be_bytes());
    out.extend_from_slice(path);
    out.push(touch.code());
}

/// The asks of the response playbook (A8), the leak check (A9), the touched paths (U3) and the
/// check of the daemon's own processes (O4), codes 21 to 28, and a launcher scope's
/// registration, code 29.
fn read_playbook(code: u8, r: &mut Reader<'_>) -> Result<AdminAsk, InternalError> {
    Ok(match code {
        21 => AdminAsk::Unfreeze {
            uid: r.u32()?,
            approver_pid: r.u32()?,
            scope: read_flag_hash(r)?,
            commit: r.flag()?,
        },
        22 => AdminAsk::PrepareGuard {
            uid: r.u32()?,
            approver_pid: r.u32()?,
            text: r.bytes(MAX_NAME)?,
        },
        23 => AdminAsk::GuardConfig {
            uid: r.u32()?,
            accepted: read_flag_hash(r)?,
        },
        24 => AdminAsk::PrepareWithdraw {
            uid: r.u32()?,
            program: array(r)?,
        },
        25 => AdminAsk::PlaybookStatus { uid: r.u32()? },
        26 => AdminAsk::LeakCheck { uid: r.u32()? },
        27 => AdminAsk::Touched {
            uid: r.u32()?,
            offender: array(r)?,
            since: r.u64()?,
            page: r.u32()?,
        },
        28 => AdminAsk::DaemonRecords {
            pids: [r.u32()?, r.u32()?, r.u32()?, r.u32()?],
        },
        29 => AdminAsk::RegisterScope {
            uid: r.u32()?,
            approver_pid: r.u32()?,
            id: r.u64()?,
            cgroup: r.bytes(MAX_NAME)?,
        },
        _ => return Err(InternalError),
    })
}

fn read_guard_api(r: &mut Reader<'_>) -> Result<AdminAsk, InternalError> {
    Ok(AdminAsk::GuardApi {
        uid: r.u32()?,
        pid: r.u32()?,
        start_ticks: r.u64()?,
        path: array(r)?,
        touch: ApiTouch::from_code(r.u8()?).ok_or(InternalError)?,
    })
}

fn put_guard_set(out: &mut Vec<u8>, uid: u32, hashes: &[[u8; 32]]) -> Result<(), InternalError> {
    if hashes.len() > MAX_GUARD_HASHES {
        return Err(InternalError);
    }
    out.push(16);
    out.extend_from_slice(&uid.to_be_bytes());
    out.extend_from_slice(
        &u32::try_from(hashes.len())
            .map_err(|_| InternalError)?
            .to_be_bytes(),
    );
    for hash in hashes {
        out.extend_from_slice(hash);
    }
    Ok(())
}

/// The bytes of a [`AdminAsk::RegisterScope`].
fn put_scope(
    out: &mut Vec<u8>,
    [uid, approver_pid]: [u32; 2],
    id: u64,
    cgroup: &[u8],
) -> Result<(), InternalError> {
    out.push(29);
    out.extend_from_slice(&uid.to_be_bytes());
    out.extend_from_slice(&approver_pid.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    put_name(out, cgroup)
}

impl AdminAsk {
    /// The bytes.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for a value over a limit.
    #[expect(clippy::too_many_lines, reason = "a flat match over every message")]
    pub fn encode(&self) -> Result<Vec<u8>, InternalError> {
        let mut out = Vec::new();
        match self {
            AdminAsk::List { uid } => put_uid(&mut out, 1, *uid),
            AdminAsk::Prepare {
                uid,
                id,
                answer,
                approver_pid,
            } => {
                out.push(2);
                out.extend_from_slice(&uid.to_be_bytes());
                out.extend_from_slice(&id.to_be_bytes());
                out.push(answer.code());
                out.extend_from_slice(&approver_pid.to_be_bytes());
            }
            AdminAsk::Commit { uid, id, answer } => {
                out.push(3);
                out.extend_from_slice(&uid.to_be_bytes());
                out.extend_from_slice(&id.to_be_bytes());
                out.push(answer.code());
            }
            AdminAsk::Expect { uid, policy } => {
                out.push(4);
                out.extend_from_slice(&uid.to_be_bytes());
                out.push(u8::from(policy.is_some()));
                if let Some(hash) = policy {
                    out.extend_from_slice(hash);
                }
            }
            AdminAsk::GuardSet { uid, hashes } => put_guard_set(&mut out, *uid, hashes)?,
            AdminAsk::GuardStatus { uid } => put_uid(&mut out, 17, *uid),
            AdminAsk::GuardLearning { uid } => put_uid(&mut out, 19, *uid),
            AdminAsk::Unfreeze {
                uid,
                approver_pid,
                scope,
                commit,
            } => {
                put_uid(&mut out, 21, *uid);
                out.extend_from_slice(&approver_pid.to_be_bytes());
                put_flag_hash(&mut out, scope.as_ref());
                out.push(u8::from(*commit));
            }
            AdminAsk::PrepareGuard {
                uid,
                approver_pid,
                text,
            } => {
                put_uid(&mut out, 22, *uid);
                out.extend_from_slice(&approver_pid.to_be_bytes());
                put_bytes(&mut out, text, MAX_NAME)?;
            }
            AdminAsk::GuardConfig { uid, accepted } => {
                put_uid(&mut out, 23, *uid);
                put_flag_hash(&mut out, accepted.as_ref());
            }
            AdminAsk::PrepareWithdraw { uid, program } => {
                put_uid(&mut out, 24, *uid);
                out.extend_from_slice(program);
            }
            AdminAsk::PlaybookStatus { uid } => put_uid(&mut out, 25, *uid),
            AdminAsk::LeakCheck { uid } => put_uid(&mut out, 26, *uid),
            AdminAsk::Touched {
                uid,
                offender,
                since,
                page,
            } => {
                put_uid(&mut out, 27, *uid);
                out.extend_from_slice(offender);
                out.extend_from_slice(&since.to_be_bytes());
                out.extend_from_slice(&page.to_be_bytes());
            }
            AdminAsk::DaemonRecords { pids } => {
                out.push(28);
                for pid in pids {
                    out.extend_from_slice(&pid.to_be_bytes());
                }
            }
            AdminAsk::GuardApi {
                uid,
                pid,
                start_ticks,
                path,
                touch,
            } => put_guard_api(&mut out, [*uid, *pid], *start_ticks, path, *touch),
            AdminAsk::GuardState {
                uid,
                started,
                exceptions,
            } => put_guard_state(&mut out, *uid, *started, exceptions)?,
            AdminAsk::Summaries { uid } => put_uid(&mut out, 5, *uid),
            AdminAsk::Taint { uid } => put_uid(&mut out, 8, *uid),
            AdminAsk::Restore { uid, set } => {
                out.push(9);
                out.extend_from_slice(&uid.to_be_bytes());
                put_name(&mut out, set)?;
            }
            AdminAsk::Review {
                uid,
                approver_pid,
                commit,
                writes,
            } => {
                out.push(10);
                out.extend_from_slice(&uid.to_be_bytes());
                out.extend_from_slice(&approver_pid.to_be_bytes());
                out.push(u8::from(*commit));
                out.extend_from_slice(&writes.to_be_bytes());
            }
            AdminAsk::Feed { uid, agent } => {
                out.push(11);
                out.extend_from_slice(&uid.to_be_bytes());
                put_bytes(&mut out, agent.as_bytes(), MAX_AGENT_NAME)?;
            }
            AdminAsk::PreparePolicy {
                uid,
                approver_pid,
                section,
            } => {
                out.push(12);
                out.extend_from_slice(&uid.to_be_bytes());
                out.extend_from_slice(&approver_pid.to_be_bytes());
                put_name(&mut out, section)?;
            }
            AdminAsk::CommitPolicy { uid } => put_uid(&mut out, 13, *uid),
            AdminAsk::Rules { uid } => put_uid(&mut out, 14, *uid),
            AdminAsk::PrepareRevoke {
                uid,
                approver_pid,
                rule,
                policy,
            } => put_revoke(&mut out, [*uid, *approver_pid, *rule], policy),
            AdminAsk::RegisterScope {
                uid,
                approver_pid,
                cgroup,
                id,
            } => put_scope(&mut out, [*uid, *approver_pid], *id, cgroup)?,
            AdminAsk::PolkitStart { subject, action } => {
                out.push(6);
                put_subject(&mut out, subject, action);
            }
            AdminAsk::PolkitPoll { subject, action } => {
                out.push(7);
                put_subject(&mut out, subject, action);
            }
        }
        finish(out, MAX_ADMIN)
    }

    /// Reads a message back.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for anything that is not exactly what [`encode`](Self::encode) writes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InternalError> {
        if bytes.len() > MAX_ADMIN {
            return Err(InternalError);
        }
        let mut r = Reader(bytes);
        let ask = match r.u8()? {
            1 => AdminAsk::List { uid: r.u32()? },
            2 => AdminAsk::Prepare {
                uid: r.u32()?,
                id: r.u64()?,
                answer: Answer::from_code(r.u8()?).ok_or(InternalError)?,
                approver_pid: r.u32()?,
            },
            3 => AdminAsk::Commit {
                uid: r.u32()?,
                id: r.u64()?,
                answer: Answer::from_code(r.u8()?).ok_or(InternalError)?,
            },
            4 => {
                let uid = r.u32()?;
                let policy = if r.flag()? {
                    Some(array(&mut r)?)
                } else {
                    None
                };
                AdminAsk::Expect { uid, policy }
            }
            5 => AdminAsk::Summaries { uid: r.u32()? },
            8 => AdminAsk::Taint { uid: r.u32()? },
            9 => AdminAsk::Restore {
                uid: r.u32()?,
                set: r.bytes(MAX_NAME)?,
            },
            10 => AdminAsk::Review {
                uid: r.u32()?,
                approver_pid: r.u32()?,
                commit: r.flag()?,
                writes: r.u64()?,
            },
            11 => AdminAsk::Feed {
                uid: r.u32()?,
                agent: String::from_utf8(r.bytes(MAX_AGENT_NAME)?).map_err(|_| InternalError)?,
            },
            12 => AdminAsk::PreparePolicy {
                uid: r.u32()?,
                approver_pid: r.u32()?,
                section: r.bytes(MAX_NAME)?,
            },
            13 => AdminAsk::CommitPolicy { uid: r.u32()? },
            14 => AdminAsk::Rules { uid: r.u32()? },
            15 => AdminAsk::PrepareRevoke {
                uid: r.u32()?,
                approver_pid: r.u32()?,
                rule: r.u32()?,
                policy: array(&mut r)?,
            },
            6 => {
                let (subject, action) = subject(&mut r)?;
                AdminAsk::PolkitStart { subject, action }
            }
            7 => {
                let (subject, action) = subject(&mut r)?;
                AdminAsk::PolkitPoll { subject, action }
            }
            16 => {
                let uid = r.u32()?;
                let count = usize::try_from(r.u32()?).map_err(|_| InternalError)?;
                if count > MAX_GUARD_HASHES {
                    return Err(InternalError);
                }
                let mut hashes = Vec::with_capacity(count);
                for _ in 0..count {
                    hashes.push(array(&mut r)?);
                }
                AdminAsk::GuardSet { uid, hashes }
            }
            17 => AdminAsk::GuardStatus { uid: r.u32()? },
            18 => {
                let uid = r.u32()?;
                let started = r.u64()?;
                let count = usize::try_from(r.u32()?).map_err(|_| InternalError)?;
                if count > MAX_GUARD_HASHES {
                    return Err(InternalError);
                }
                let mut exceptions = Vec::with_capacity(count);
                for _ in 0..count {
                    exceptions.push(array(&mut r)?);
                }
                AdminAsk::GuardState {
                    uid,
                    started,
                    exceptions,
                }
            }
            19 => AdminAsk::GuardLearning { uid: r.u32()? },
            20 => read_guard_api(&mut r)?,
            code @ 21..=29 => read_playbook(code, &mut r)?,
            _ => return Err(InternalError),
        };
        r.end()?;
        Ok(ask)
    }
}

impl AdminReply {
    /// The bytes.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for a value over a limit.
    pub fn encode(&self) -> Result<Vec<u8>, InternalError> {
        let mut out = Vec::new();
        match self {
            AdminReply::Prompts { notice, list } => {
                if list.len() > MAX_LIST {
                    return Err(InternalError);
                }
                out.push(1);
                put_bytes(&mut out, notice.as_bytes(), MAX_WHY)?;
                out.push(u8::try_from(list.len()).map_err(|_| InternalError)?);
                for p in list {
                    if p.tree.len() > MAX_ANCESTORS {
                        return Err(InternalError);
                    }
                    out.extend_from_slice(&p.id.to_be_bytes());
                    out.extend_from_slice(&p.age_ms.to_be_bytes());
                    out.extend_from_slice(&p.pid.to_be_bytes());
                    out.extend_from_slice(&p.start_ticks.to_be_bytes());
                    out.extend_from_slice(&p.program);
                    put_name(&mut out, &p.exe_path)?;
                    out.push(u8::try_from(p.tree.len()).map_err(|_| InternalError)?);
                    for hash in &p.tree {
                        out.extend_from_slice(hash);
                    }
                    put_name(&mut out, &p.path)?;
                    out.push(p.operation);
                    put_bytes(&mut out, &p.changed, MAX_CHANGED)?;
                }
            }
            AdminReply::Prepared(p) => {
                out.push(2);
                out.extend_from_slice(&p.approver_program);
                out.extend_from_slice(&p.subject_program);
                out.extend_from_slice(&p.subject_path);
                out.push(p.operation);
                out.extend_from_slice(&p.old_policy);
                out.extend_from_slice(&p.new_policy);
            }
            AdminReply::Done => out.push(3),
            AdminReply::Refused(why) => {
                out.push(4);
                put_bytes(&mut out, why.as_bytes(), MAX_WHY)?;
            }
            AdminReply::Summaries(list) => {
                if list.len() > MAX_SUMMARIES {
                    return Err(InternalError);
                }
                out.push(5);
                out.push(u8::try_from(list.len()).map_err(|_| InternalError)?);
                for details in list {
                    put_bytes(&mut out, details, MAX_SUMMARY)?;
                }
            }
            AdminReply::Polkit {
                subject,
                action,
                answer,
            } => {
                out.push(6);
                put_subject(&mut out, subject, action);
                out.push(match answer {
                    None => 0,
                    Some(PolkitAnswer::Authorized) => 1,
                    Some(PolkitAnswer::Refused) => 2,
                    Some(_) => 3,
                });
            }
        }
        finish(out, MAX_ADMIN)
    }

    /// Reads a message back.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for anything that is not exactly what [`encode`](Self::encode) writes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InternalError> {
        if bytes.len() > MAX_ADMIN {
            return Err(InternalError);
        }
        let mut r = Reader(bytes);
        let reply = match r.u8()? {
            1 => {
                let notice = String::from_utf8(r.bytes(MAX_WHY)?).map_err(|_| InternalError)?;
                let count = usize::from(r.u8()?);
                if count > MAX_LIST {
                    return Err(InternalError);
                }
                let mut list = Vec::new();
                for _ in 0..count {
                    let id = r.u64()?;
                    let age_ms = r.u64()?;
                    let pid = r.u32()?;
                    let start_ticks = r.u64()?;
                    let program = array(&mut r)?;
                    let exe_path = r.bytes(MAX_NAME)?;
                    let members = usize::from(r.u8()?);
                    if members > MAX_ANCESTORS {
                        return Err(InternalError);
                    }
                    let mut tree = Vec::new();
                    for _ in 0..members {
                        tree.push(array(&mut r)?);
                    }
                    list.push(PromptRecord {
                        id,
                        age_ms,
                        pid,
                        start_ticks,
                        program,
                        exe_path,
                        tree,
                        path: r.bytes(MAX_NAME)?,
                        operation: r.u8()?,
                        changed: r.bytes(MAX_CHANGED)?,
                    });
                }
                AdminReply::Prompts { notice, list }
            }
            2 => AdminReply::Prepared(Prepared {
                approver_program: array(&mut r)?,
                subject_program: array(&mut r)?,
                subject_path: array(&mut r)?,
                operation: r.u8()?,
                old_policy: array(&mut r)?,
                new_policy: array(&mut r)?,
            }),
            3 => AdminReply::Done,
            4 => AdminReply::Refused(
                String::from_utf8(r.bytes(MAX_WHY)?).map_err(|_| InternalError)?,
            ),
            5 => {
                let count = usize::from(r.u8()?);
                if count > MAX_SUMMARIES {
                    return Err(InternalError);
                }
                let mut list = Vec::new();
                for _ in 0..count {
                    list.push(r.bytes(MAX_SUMMARY)?);
                }
                AdminReply::Summaries(list)
            }
            6 => {
                let (subject, action) = subject(&mut r)?;
                let answer = match r.u8()? {
                    0 => None,
                    1 => Some(PolkitAnswer::Authorized),
                    2 => Some(PolkitAnswer::Refused),
                    3 => Some(PolkitAnswer::Unavailable),
                    _ => return Err(InternalError),
                };
                AdminReply::Polkit {
                    subject,
                    action,
                    answer,
                }
            }
            _ => return Err(InternalError),
        };
        r.end()?;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_line_has_one_reading_and_refuses_what_is_not_one() {
        for level in ScopeLine::ALERT..=ScopeLine::EMERGENCY {
            for tree in [None, Some([7; 32])] {
                let line = ScopeLine {
                    tree,
                    level,
                    seconds: u64::from(level) * 1000,
                };
                let bytes = line.encode();
                assert_eq!(bytes.len(), ScopeLine::LEN);
                assert_eq!(ScopeLine::decode(&bytes), Some(line));
            }
        }
        let good = ScopeLine {
            tree: Some([1; 32]),
            level: ScopeLine::FREEZE,
            seconds: 5,
        }
        .encode();
        assert_eq!(ScopeLine::decode(&good[..good.len() - 1]), None, "short");
        assert_eq!(
            ScopeLine::decode(&[good.clone(), vec![0]].concat()),
            None,
            "long"
        );
        for (at, bad) in [(0, 2), (0, 255), (33, 0), (33, 5)] {
            let mut line = good.clone();
            line[at] = bad;
            assert_eq!(ScopeLine::decode(&line), None, "byte {at} = {bad}");
        }
        let mut vault = ScopeLine {
            tree: None,
            level: 1,
            seconds: 0,
        }
        .encode();
        vault[5] = 1;
        assert_eq!(
            ScopeLine::decode(&vault),
            None,
            "a hash on the vault's line"
        );
    }

    fn record(n: u8) -> PromptRecord {
        PromptRecord {
            id: u64::from(n),
            age_ms: 5,
            pid: 77,
            start_ticks: 9,
            program: [n; 32],
            exe_path: b"/usr/bin/tool".to_vec(),
            tree: vec![[1; 32], [2; 32]],
            path: b"src/a.rs".to_vec(),
            operation: 5,
            changed: b"src/b.rs, src/c.rs".to_vec(),
        }
    }

    fn playbook_asks() -> Vec<AdminAsk> {
        vec![
            AdminAsk::Unfreeze {
                uid: 3,
                approver_pid: 31,
                scope: None,
                commit: false,
            },
            AdminAsk::Unfreeze {
                uid: 3,
                approver_pid: 31,
                scope: Some([6; 32]),
                commit: true,
            },
            AdminAsk::PrepareGuard {
                uid: 3,
                approver_pid: 31,
                text: b"[playbook]\nfreeze_score = 250\n".to_vec(),
            },
            AdminAsk::PrepareGuard {
                uid: 3,
                approver_pid: 31,
                text: vec![b'#'; MAX_NAME],
            },
            AdminAsk::GuardConfig {
                uid: 3,
                accepted: None,
            },
            AdminAsk::GuardConfig {
                uid: 3,
                accepted: Some([2; 32]),
            },
            AdminAsk::PrepareWithdraw {
                uid: 3,
                program: [5; 32],
            },
            AdminAsk::PlaybookStatus { uid: 3 },
            AdminAsk::LeakCheck { uid: 3 },
            AdminAsk::Touched {
                uid: 3,
                offender: [4; 32],
                since: 1_700_000_000,
                page: TOUCHED_PAGES,
            },
            AdminAsk::DaemonRecords {
                pids: [1, 2, u32::MAX, 4],
            },
        ]
    }

    fn asks() -> Vec<AdminAsk> {
        vec![
            AdminAsk::List { uid: 1000 },
            AdminAsk::Prepare {
                uid: 1000,
                id: u64::MAX,
                answer: Answer::Always,
                approver_pid: 31,
            },
            AdminAsk::Commit {
                uid: 1,
                id: 2,
                answer: Answer::Deny,
            },
            AdminAsk::Expect {
                uid: 1,
                policy: Some([7; 32]),
            },
            AdminAsk::Expect {
                uid: 1,
                policy: None,
            },
            AdminAsk::Summaries { uid: 3 },
            AdminAsk::Taint { uid: 3 },
            AdminAsk::Restore {
                uid: 3,
                set: vec![1, 2, 3],
            },
            AdminAsk::Review {
                uid: 3,
                approver_pid: 31,
                commit: true,
                writes: 77,
            },
            AdminAsk::Feed {
                uid: 3,
                agent: "claude-code".to_owned(),
            },
            AdminAsk::PreparePolicy {
                uid: 3,
                approver_pid: 31,
                section: b"[[agent]]\nname = \"mine\"\n".to_vec(),
            },
            AdminAsk::CommitPolicy { uid: 3 },
            AdminAsk::Rules { uid: 3 },
            AdminAsk::GuardSet {
                uid: 3,
                hashes: Vec::new(),
            },
            AdminAsk::GuardSet {
                uid: 3,
                hashes: vec![[1; 32]; MAX_GUARD_HASHES],
            },
            AdminAsk::GuardStatus { uid: 3 },
            AdminAsk::GuardState {
                uid: 3,
                started: u64::MAX,
                exceptions: vec![[1; 32]; MAX_GUARD_HASHES],
            },
            AdminAsk::GuardLearning { uid: 3 },
            AdminAsk::GuardApi {
                uid: 3,
                pid: u32::MAX,
                start_ticks: u64::MAX,
                path: [9; 32],
                touch: ApiTouch::Restore,
            },
            AdminAsk::PrepareRevoke {
                uid: 3,
                approver_pid: 31,
                rule: u32::MAX,
                policy: [7; 32],
            },
            AdminAsk::RegisterScope {
                uid: 3,
                approver_pid: 31,
                cgroup: b"/a/crypthix-agent-codex-1.scope".to_vec(),
                id: u64::MAX >> 1,
            },
            AdminAsk::PolkitStart {
                subject: PolkitSubject {
                    pid: 4242,
                    start_ticks: u64::MAX,
                    uid: 1000,
                },
                action: [8; 32],
            },
            AdminAsk::PolkitPoll {
                subject: PolkitSubject {
                    pid: 1,
                    start_ticks: 2,
                    uid: 3,
                },
                action: [0; 32],
            },
        ]
    }

    fn replies() -> Vec<AdminReply> {
        vec![
            AdminReply::Prompts {
                notice: "the policy file was refused".to_owned(),
                list: vec![record(1), record(2)],
            },
            AdminReply::Prompts {
                notice: String::new(),
                list: Vec::new(),
            },
            AdminReply::Prepared(Prepared {
                approver_program: [1; 32],
                subject_program: [2; 32],
                subject_path: [3; 32],
                operation: 6,
                old_policy: [4; 32],
                new_policy: [5; 32],
            }),
            AdminReply::Done,
            AdminReply::Refused("not from a terminal".to_owned()),
            AdminReply::Summaries(vec![vec![1, 2, 3], Vec::new()]),
        ]
        .into_iter()
        .chain(
            [None, Some(PolkitAnswer::Authorized)]
                .into_iter()
                .chain([Some(PolkitAnswer::Refused), Some(PolkitAnswer::Unavailable)])
                .map(|answer| AdminReply::Polkit {
                    subject: PolkitSubject {
                        pid: 7,
                        start_ticks: 9,
                        uid: 1000,
                    },
                    action: [6; 32],
                    answer,
                }),
        )
        .collect()
    }

    #[test]
    fn an_api_touch_names_one_of_three_touches_and_nothing_else() {
        let mut bytes = AdminAsk::GuardApi {
            uid: 3,
            pid: 4,
            start_ticks: 5,
            path: [1; 32],
            touch: ApiTouch::Get,
        }
        .encode()
        .expect("fits");
        assert_eq!(bytes[0], 20);
        let at = bytes.len() - 1;
        for good in 1..=3 {
            bytes[at] = good;
            assert!(AdminAsk::decode(&bytes).is_ok(), "touch {good}");
        }
        for bad in [0, 4, 255] {
            bytes[at] = bad;
            assert!(AdminAsk::decode(&bytes).is_err(), "touch {bad}");
        }
        for touch in [ApiTouch::Get, ApiTouch::Put, ApiTouch::Restore] {
            assert_eq!(ApiTouch::from_code(touch.code()), Some(touch));
        }
        assert_eq!(ApiTouch::from_code(0), None);
        assert_eq!(ApiTouch::from_code(4), None);
    }

    #[test]
    fn a_guard_state_is_bounded_when_written_and_when_read() {
        let over = AdminAsk::GuardState {
            uid: 3,
            started: 1,
            exceptions: vec![[1; 32]; MAX_GUARD_HASHES + 1],
        };
        assert!(over.encode().is_err());
        let mut by_hand = vec![18];
        by_hand.extend_from_slice(&3_u32.to_be_bytes());
        by_hand.extend_from_slice(&1_u64.to_be_bytes());
        by_hand.extend_from_slice(
            &u32::try_from(MAX_GUARD_HASHES + 1)
                .expect("small")
                .to_be_bytes(),
        );
        for _ in 0..=MAX_GUARD_HASHES {
            by_hand.extend_from_slice(&[1; 32]);
        }
        assert!(
            AdminAsk::decode(&by_hand).is_err(),
            "a reader checks the count first"
        );
    }

    #[test]
    fn a_guard_set_is_bounded_when_written_and_when_read() {
        let over = AdminAsk::GuardSet {
            uid: 3,
            hashes: vec![[1; 32]; MAX_GUARD_HASHES + 1],
        };
        assert!(over.encode().is_err());
        let mut by_hand = vec![16];
        by_hand.extend_from_slice(&3_u32.to_be_bytes());
        by_hand.extend_from_slice(
            &u32::try_from(MAX_GUARD_HASHES + 1)
                .expect("small")
                .to_be_bytes(),
        );
        for _ in 0..=MAX_GUARD_HASHES {
            by_hand.extend_from_slice(&[1; 32]);
        }
        assert!(
            AdminAsk::decode(&by_hand).is_err(),
            "a reader checks the count first"
        );
    }

    #[test]
    fn every_message_has_one_reading_and_no_prefix_or_extra_byte_decodes() {
        for ask in asks().into_iter().chain(playbook_asks()) {
            let good = ask.encode().expect("fits");
            assert_eq!(AdminAsk::decode(&good).as_ref(), Ok(&ask));
            for n in 0..good.len() {
                assert!(AdminAsk::decode(&good[..n]).is_err(), "{ask:?} prefix {n}");
            }
            let mut long = good.clone();
            long.push(0);
            assert!(AdminAsk::decode(&long).is_err(), "{ask:?} trailing byte");
        }
        for reply in replies() {
            let good = reply.encode().expect("fits");
            assert_eq!(AdminReply::decode(&good).as_ref(), Ok(&reply));
            for n in 0..good.len() {
                assert!(
                    AdminReply::decode(&good[..n]).is_err(),
                    "{reply:?} prefix {n}"
                );
            }
            let mut long = good;
            long.push(0);
            assert!(AdminReply::decode(&long).is_err(), "{reply:?} trailing");
        }
    }

    #[test]
    fn a_flag_or_answer_that_is_not_one_of_the_protocol_is_refused() {
        let mut expect = AdminAsk::Expect {
            uid: 1,
            policy: None,
        }
        .encode()
        .expect("fits");
        expect[5] = 2;
        assert!(AdminAsk::decode(&expect).is_err());
        let mut prepare = asks()[1].encode().expect("fits");
        for answer in [0, 4, 255] {
            prepare[13] = answer;
            assert!(AdminAsk::decode(&prepare).is_err(), "{answer}");
        }
        assert!(AdminAsk::decode(&[9]).is_err());
        assert!(AdminReply::decode(&[0]).is_err());
    }

    #[test]
    fn a_polkit_verdict_that_is_not_one_of_the_four_is_refused() {
        let mut bytes = replies()
            .into_iter()
            .find(|r| matches!(r, AdminReply::Polkit { .. }))
            .expect("one")
            .encode()
            .expect("fits");
        let last = bytes.len() - 1;
        for code in [4, 9, 255] {
            bytes[last] = code;
            assert!(AdminReply::decode(&bytes).is_err(), "{code}");
        }
    }

    #[test]
    fn an_agent_name_and_a_taint_set_are_bounded() {
        let feed = |agent: String| AdminAsk::Feed { uid: 1, agent };
        assert!(feed("a".repeat(MAX_AGENT_NAME)).encode().is_ok());
        assert!(feed("a".repeat(MAX_AGENT_NAME + 1)).encode().is_err());
        let restore = |n: usize| AdminAsk::Restore {
            uid: 1,
            set: vec![0; n],
        };
        assert!(restore(MAX_NAME).encode().is_ok());
        assert!(restore(MAX_NAME + 1).encode().is_err());
        let policy = |n: usize| AdminAsk::PreparePolicy {
            uid: 1,
            approver_pid: 2,
            section: vec![b'a'; n],
        };
        assert!(policy(MAX_NAME).encode().is_ok());
        assert!(policy(MAX_NAME + 1).encode().is_err());
        let mut bytes = feed("a".to_owned()).encode().expect("fits");
        *bytes.last_mut().expect("a byte") = 0xff;
        assert!(AdminAsk::decode(&bytes).is_err(), "not text");
    }

    #[test]
    fn the_limits_hold_at_their_value_and_one_above() {
        let mut full = record(1);
        full.exe_path = vec![b'a'; MAX_NAME];
        full.path = vec![b'b'; MAX_NAME];
        full.tree = vec![[0; 32]; MAX_ANCESTORS];
        let list = vec![full.clone(); MAX_LIST];
        let bytes = AdminReply::Prompts {
            notice: String::new(),
            list,
        }
        .encode()
        .expect("fits");
        assert!(bytes.len() <= MAX_ADMIN, "{}", bytes.len());
        assert_eq!(
            AdminReply::Prompts {
                notice: String::new(),
                list: vec![full.clone(); MAX_LIST + 1]
            }
            .encode(),
            Err(InternalError)
        );
        full.path.push(b'x');
        assert_eq!(
            AdminReply::Prompts {
                notice: String::new(),
                list: vec![full.clone()]
            }
            .encode(),
            Err(InternalError)
        );
        full.path.pop();
        full.tree.push([0; 32]);
        assert_eq!(
            AdminReply::Prompts {
                notice: String::new(),
                list: vec![full]
            }
            .encode(),
            Err(InternalError)
        );
        assert_eq!(
            AdminReply::Refused("x".repeat(MAX_WHY + 1)).encode(),
            Err(InternalError)
        );
        assert!(AdminReply::Refused("x".repeat(MAX_WHY)).encode().is_ok());
        assert_eq!(
            AdminReply::Summaries(vec![Vec::new(); MAX_SUMMARIES + 1]).encode(),
            Err(InternalError)
        );
    }

    #[test]
    fn a_process_check_has_one_code_and_a_sentence_and_an_unknown_code_is_none() {
        use std::collections::HashSet;
        let all = [
            ProcessCheck::Verified,
            ProcessCheck::Missing,
            ProcessCheck::Stale,
            ProcessCheck::Mismatch,
            ProcessCheck::Unavailable,
            ProcessCheck::Foreign,
            ProcessCheck::Unreadable,
        ];
        let mut codes = HashSet::new();
        let mut words = HashSet::new();
        for check in all {
            assert_eq!(ProcessCheck::from_code(check.code()), Some(check));
            assert!(codes.insert(check.code()) && words.insert(check.describe()));
        }
        assert_eq!(ProcessCheck::from_code(7), None);
        assert_eq!(ProcessCheck::from_code(255), None);
        assert_eq!(DAEMON_PROCESSES.len(), 4);
    }

    #[test]
    fn a_check_of_the_daemons_processes_is_exactly_four_numbers() {
        let ask = AdminAsk::DaemonRecords { pids: [9, 8, 7, 6] };
        let bytes = ask.encode().expect("encodes");
        assert_eq!(bytes.len(), 1 + 16);
        assert_eq!(AdminAsk::decode(&bytes), Ok(ask));
        assert!(AdminAsk::decode(&bytes[..16]).is_err(), "short");
        let mut long = bytes;
        long.push(0);
        assert!(AdminAsk::decode(&long).is_err(), "trailing");
    }
}

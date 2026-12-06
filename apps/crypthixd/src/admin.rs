//! The decider's side of protected prompt answers (A3, A14, M-7, M-26): what the key holder asks
//! over the admin channel ([`crypthix_api::admin_channel`]).
//!
//! An answer takes two questions. `Prepare` checks who sent it (a native tool on a terminal,
//! read from `/proc` by the process ID the front took from the kernel, never an editor, a
//! browser or a script's interpreter, so the VS Code extension alone cannot answer, M-26) and,
//! for "always", works out the policy text that would result. The key holder checks presence
//! and logs the change; then `Commit` writes the file, puts the policy in force and closes the
//! prompt. A file that the log does not name is not policy ([`PolicyDecision::load_approved`]).

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crypthix_api::admin_channel::{
    AdminAsk, AdminReply, Answer, ApiTouch, Prepared, ProcessCheck, PromptRecord,
};
use crypthix_api::presence::PolkitCheck;
use crypthix_hardening::bpf::exec_check::RecordVerdict;
use crypthix_hardening::bpf::layout::KIND_DAEMON;
use crypthix_hardening::bpf::telemetry::Snapshot;

use crypthix_policy::agent::ScopeError;
use crypthix_policy::denylog::tagged_hash;
use crypthix_policy::identity::{ExeHash, ProcessIdentity, Resolver};
use crypthix_policy::prompts::{AnswerError, Resolution, Subject};
use crypthix_policy::rules::{
    ChangeKind, Policy, ProgramKind, add_agent_profiles, add_always_rule, classify_change,
    launch_is_untrusted, policy_hash, revoke_rule, standing_rules, withdraw_program,
};

use crate::policy::PolicyDecision;
use crate::polkit::{PKCHECK, Pkcheck, PolkitJobs};
use crate::prompts::PromptState;
use crypthix_guard::{Subject as GuardSubject, Touch};

/// The code of a write in a prompt ([`crate::policy`]'s operation codes).
const WRITE_CODE: u8 = 6;

/// Who may answer a prompt.
pub trait Approvers: Send + Sync {
    /// The program of process `pid` and the processes it descends from, if it may answer
    /// prompts of user `uid`.
    ///
    /// # Errors
    ///
    /// The reason it may not, in words for the user.
    fn check(&self, pid: u32, uid: u32) -> Result<Approver, String>;

    /// Whether the process (by ID and start time) is a long-lived parent that every terminal of
    /// the user shares, which is no sign that a program started its own answer: the first
    /// process, or a root-owned native tool of a system folder (the user's service manager, a
    /// terminal emulator). A shell, an interpreter, an editor and anything the user can write
    /// are not; one that cannot be read is not.
    fn long_lived(&self, pid: u32, start_ticks: u64) -> bool;

    /// What is read of process `pid`, if it is a process of user `uid`, whether or not it may
    /// answer prompts: the guard counts what any program does. The default reads nothing.
    fn resolve(&self, _pid: u32, _uid: u32) -> Option<ProcessIdentity> {
        None
    }

    /// The programs an emergency never withdraws the approvals of: the installed command line
    /// the user answers with and the daemon itself (A8). The default has none; every program
    /// that answered as an approver is kept apart from this.
    fn protected(&self) -> Vec<[u8; 32]> {
        Vec::new()
    }
}

/// One process of an answerer's family, named so that a reused ID is another process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Member {
    /// Its process ID.
    pub pid: u32,
    /// Its start time in clock ticks.
    pub start_ticks: u64,
}

/// A process that may answer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Approver {
    /// The hash of its program.
    pub program: [u8; 32],
    /// Itself and its parents: a program that started the answer is not the one who answers
    /// it (R-51).
    pub family: Vec<Member>,
    /// What the resolver read of it, so that the policy can tell whether it runs in an agent's
    /// tree.
    pub identity: ProcessIdentity,
}

/// Why a review cleared nothing: the agent wrote after the check, so the user did not see all of
/// what it changed.
pub const CHANGED_DURING_REVIEW: &str = "the agent changed files while the review waited, so nothing was cleared; \
     look at the new list and run the review again";

/// Why a scope is not registered: it is not a launcher scope of the user's, as the control group
/// file system shows it.
pub const NOT_A_SCOPE: &str = "that is not a control group of yours that crypthix agent run made";

/// Why a scope is not registered when the registry holds its most: none is dropped for it.
pub const TOO_MANY_SCOPES: &str = "too many agents are running: end one, then start this one again";

/// The one reason that is given for every refusal of an approver: it does not tell a script from
/// an editor from an unknown process.
pub const NOT_AN_APPROVER: &str =
    "the answer did not come from the installed crypthix command line in a terminal";

/// [`Approvers`] by `/proc`: a native tool with a controlling terminal, of the same user.
pub struct ProcApprovers(Mutex<Resolver>);

impl ProcApprovers {
    /// Reads the daemon's own namespaces.
    ///
    /// # Errors
    ///
    /// A text when they cannot be read.
    pub fn new() -> Result<Self, String> {
        // The helper's exec-time record of an approver or a daemon process corroborates what is
        // read from `/proc` (M-20); a helper that is not there leaves the identity degraded.
        Resolver::new()
            .map(|r| {
                r.with_exec_records(Arc::new(crypthix_fs::guard_client::HelperRecords::new(
                    crate::holder::HELPER_SOCKET,
                )))
            })
            .map(|r| Self(Mutex::new(r)))
            .map_err(|e| format!("the caller's identity cannot be read: {e}"))
    }
}

/// Whether a process may answer a prompt of `uid` (M-26, R-51): a real process, running as that
/// user (its file-system user), with a controlling terminal, a clean launch, and the program
/// `crypthix` at a place only root can change. A name alone proves nothing (T-04), so a copy of
/// an interpreter or an unknown program under any name, in a folder the user can write, is not
/// one; the check is the file's place, and the hash of the file is what the log records.
fn is_approver(
    pid: u32,
    uid: u32,
    process_uid: u32,
    has_tty: bool,
    exe_path: &[u8],
    exe_protected: bool,
    launch_untrusted: bool,
) -> bool {
    let name = exe_path
        .rsplit(|byte| *byte == b'/')
        .next()
        .unwrap_or_default();
    pid != 0
        && process_uid == uid
        && has_tty
        && !launch_untrusted
        && exe_protected
        && name == b"crypthix"
}

/// What the helper's exec-time record says of a process that should be one of the daemon's
/// (M-20, R-133): the resolver read it through the process's own pinned descriptors and
/// compared it with the file the process runs, so a record that is not there, is older than the
/// process, names another file, or is a record of some other program is not a daemon process
/// the kernel saw start. `None` is a process that could not be read.
fn daemon_check(found: Option<&ProcessIdentity>) -> ProcessCheck {
    let Some(identity) = found else {
        return ProcessCheck::Unreadable;
    };
    match identity.exec_record {
        RecordVerdict::Verified { kind } if kind == u32::from(KIND_DAEMON) => {
            ProcessCheck::Verified
        }
        RecordVerdict::Verified { .. } => ProcessCheck::Foreign,
        RecordVerdict::Missing => ProcessCheck::Missing,
        RecordVerdict::Stale => ProcessCheck::Stale,
        RecordVerdict::Mismatch => ProcessCheck::Mismatch,
        // Told as it is, and also what a verdict this build does not know is: the process is
        // not shown to be the daemon's.
        _ => ProcessCheck::Unavailable,
    }
}

/// The code a level has on the admin channel: every level named, so a new one does not compile
/// until the channel says what it is.
fn level_code(level: crypthix_guard::playbook::Level) -> u8 {
    use crypthix_api::admin_channel::ScopeLine;
    use crypthix_guard::playbook::Level;
    match level {
        Level::Alert => ScopeLine::ALERT,
        Level::Throttle => ScopeLine::THROTTLE,
        Level::Freeze => ScopeLine::FREEZE,
        Level::Emergency => ScopeLine::EMERGENCY,
    }
}

impl Approvers for ProcApprovers {
    fn resolve(&self, pid: u32, uid: u32) -> Option<ProcessIdentity> {
        let identity = self.0.lock().ok()?.resolve(pid).ok()?;
        (identity.uids[3] == uid).then_some(identity)
    }

    fn protected(&self) -> Vec<[u8; 32]> {
        let me = std::env::current_exe().ok();
        let cli = me
            .as_ref()
            .and_then(|path| path.parent())
            .map(|dir| dir.join("crypthix"));
        me.into_iter()
            .chain(cli)
            .filter_map(|path| std::fs::File::open(path).ok())
            .filter_map(|file| crypthix_policy::identity::hash_executable(file).ok())
            .map(|hash| *hash.as_bytes())
            .collect()
    }

    fn check(&self, pid: u32, uid: u32) -> Result<Approver, String> {
        let identity = self
            .0
            .lock()
            .map_err(|_| NOT_AN_APPROVER.to_owned())?
            .resolve(pid)
            .map_err(|_| NOT_AN_APPROVER.to_owned())?;
        if !is_approver(
            pid,
            uid,
            identity.uids[3],
            identity.has_tty,
            &identity.exe_path,
            identity.exe_protected,
            launch_is_untrusted(&identity),
        ) {
            return Err(NOT_AN_APPROVER.to_owned());
        }
        let family = std::iter::once(Member {
            pid: identity.pid,
            start_ticks: identity.start_ticks,
        })
        .chain(identity.ancestors.iter().map(|a| Member {
            pid: a.pid,
            start_ticks: a.start_ticks,
        }))
        .collect();
        Ok(Approver {
            program: *identity.program.hash.as_bytes(),
            family,
            identity,
        })
    }

    fn long_lived(&self, pid: u32, start_ticks: u64) -> bool {
        if pid == 1 {
            return start_ticks != 0;
        }
        let Ok(mut resolver) = self.0.lock() else {
            return false;
        };
        resolver.resolve(pid).is_ok_and(|identity| {
            identity.start_ticks == start_ticks
                && identity.exe_protected
                && kind_is_known(&identity.exe_path)
                && ProgramKind::of_path(&identity.exe_path) == ProgramKind::Tool
        })
    }
}

/// Whether the answerer's family and the waiting process's own are one process anywhere that
/// is no shared long-lived parent (R-51): the waiting process or any program of its tree that
/// started the answer or sits above it in the answerer's own parents, as a sibling, a parent or
/// a cousin does. The process that waits itself is never excused.
fn answered_from_the_prompts_own_family(
    approvers: &dyn Approvers,
    approver: &Approver,
    subject: &Subject,
) -> bool {
    let same = |pid: u32, start_ticks: u64| {
        approver
            .family
            .iter()
            .any(|m| m.pid == pid && m.start_ticks == start_ticks)
    };
    same(subject.pid, subject.start_ticks)
        || subject
            .tree
            .iter()
            .any(|m| same(m.pid, m.start_ticks) && !approvers.long_lived(m.pid, m.start_ticks))
}

/// The ID a prepared policy proposal has in place of a prompt's: above every ID a request can
/// carry ([`crypthix_api::request::MAX_ID`]), so no answer to a prompt can commit it.
const POLICY_ID: u64 = u64::MAX;

struct Pending {
    id: u64,
    text: Vec<u8>,
    hash: [u8; 32],
}

/// What the decider keeps for one user.
pub struct UserState {
    /// The prompts and denials.
    pub prompts: Arc<PromptState>,
    decision: Mutex<Option<Arc<PolicyDecision>>>,
    approved: Mutex<Option<[u8; 32]>>,
    pending: Mutex<Option<Pending>>,
    file: Mutex<Option<PathBuf>>,
    /// A `guard.toml` the guard accepts and the key holder has yet to log (A8).
    guard_pending: Mutex<Option<Pending>>,
    /// The hash the log names for `guard.toml`, as the key holder last said.
    guard_accepted: Mutex<Option<[u8; 32]>>,
    /// The programs that answered as approvers: never withdrawn in an emergency.
    answered: Mutex<std::collections::HashSet<[u8; 32]>>,
    /// The ledger's answer of the rollback now reading it page by page: the ledger is split once,
    /// at its first page, and the guard's lock is not taken again for the rest (U3).
    touched: Mutex<Option<TouchedCache>>,
}

/// The pages of one rollback's [`AdminAsk::Touched`] answer.
struct TouchedCache {
    /// The offender and the time the ledger was asked from.
    asked: ([u8; 32], u64),
    entries: Vec<Vec<u8>>,
    dropped: bool,
    lost_until: u64,
}

impl UserState {
    fn new() -> Self {
        Self {
            prompts: Arc::new(PromptState::new()),
            decision: Mutex::new(None),
            approved: Mutex::new(None),
            pending: Mutex::new(None),
            file: Mutex::new(None),
            guard_pending: Mutex::new(None),
            guard_accepted: Mutex::new(None),
            answered: Mutex::new(std::collections::HashSet::new()),
            touched: Mutex::new(None),
        }
    }

    /// Where the accepted `guard.toml` lives: beside the policy file, so the vault's `config`
    /// folder holds both. It is a file the decider's own user owns, and it is used only when
    /// the log names its hash (A8): a file alone proves nothing.
    fn guard_file(&self) -> Option<PathBuf> {
        self.file
            .lock()
            .expect("file is not poisoned")
            .as_ref()
            .map(|file| file.with_file_name("guard.toml"))
    }

    /// Puts the settings the log names in force: the file's text when its hash is the one the
    /// log holds and it reads, the safe defaults for anything else (no hash, no file, a file
    /// that someone else may write, a text that does not match or does not parse). It never
    /// fails open. Returns false, and says so on standard error without a path or a hash, when
    /// the log names a hash that no readable file meets, so that a damaged or replaced file is
    /// not taken for the settings the user approved (W61).
    fn load_guard(&self) -> bool {
        let accepted = *self
            .guard_accepted
            .lock()
            .expect("guard_accepted is not poisoned");
        let owner = rustix::process::geteuid().as_raw();
        let text = accepted.zip(self.guard_file()).and_then(|(hash, file)| {
            let text = crypthix_policy::rules::read_policy_file(&file, owner).ok()?;
            (policy_hash(&text) == hash)
                .then(|| String::from_utf8(text).ok())
                .flatten()
        });
        let met = text.is_some() || accepted.is_none();
        if !met {
            let _ = writeln!(
                std::io::stderr(),
                "crypthixd: guard.toml is not the file the log names, so the default thresholds run"
            );
        }
        self.prompts.reconfigure(
            text.map_or_else(crypthix_guard::playbook::Config::default, |text| {
                crypthix_guard::playbook::Config::parse(&text).0
            }),
        );
        met
    }

    /// The program as the guard names it: in its agent's tree if the policy of a mount says it
    /// is in one, and alone where no mount has registered a policy yet.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the decision, which is a bug.
    #[must_use]
    pub fn guard_subject(&self, identity: &ProcessIdentity) -> GuardSubject {
        let decision = self
            .decision
            .lock()
            .expect("decision is not poisoned")
            .clone();
        decision.map_or_else(
            || GuardSubject {
                program: *identity.program.hash.as_bytes(),
                device: identity.program.file.dev,
                inode: identity.program.file.ino,
                start_ticks: identity.start_ticks,
                tree: None,
            },
            |decision| decision.guard_subject(identity),
        )
    }

    /// The hash the log names as the current policy, as the key holder last said.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held it, which is a bug.
    #[must_use]
    pub fn approved(&self) -> Option<[u8; 32]> {
        *self.approved.lock().expect("approved is not poisoned")
    }

    /// Registers the user's policy and where its file is: the one an answer changes.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held them, which is a bug.
    pub fn register(&self, decision: Arc<PolicyDecision>, file: PathBuf) {
        let old = self
            .decision
            .lock()
            .expect("decision is not poisoned")
            .replace(decision);
        // A mount that is replaced (the vault was locked and unlocked) leaves nothing behind.
        if let Some(old) = old {
            old.invalidate();
        }
        *self.file.lock().expect("file is not poisoned") = Some(file);
        let _ = self.load_guard();
    }
}

/// The decider's state for every user and the questions it answers.
pub struct Admin {
    users: Mutex<HashMap<u32, Arc<UserState>>>,
    approvers: Box<dyn Approvers>,
    /// The polkit checks the key holder asked for (A14, M-56).
    polkit: PolkitJobs,
    /// Whether the kind a program's name gives is one a policy may declare for it.
    kind_known: fn(&[u8]) -> bool,
    /// The root of the tree that holds `proc` and `sys`, for the leak check (A9).
    leak_root: PathBuf,
    /// When the telemetry's losses were last told on standard error (M-155).
    loss_told: Mutex<Option<Instant>>,
    /// The inode and owner of a control group's directory.
    scope_dir: fn(&str) -> Option<(u64, u32)>,
}

/// The least time between two lines about what the telemetry shed.
const LOSS_EVERY: Duration = Duration::from_secs(60);

/// The line for standard error about what one snapshot shed: events the ring could not take
/// (and the total), programs left out of the snapshot and processes forgotten by the table. No
/// path and no program name (M-155, never silent). `None` when nothing was lost.
fn loss_line(snapshot: &Snapshot) -> Option<String> {
    if snapshot.new_drops == 0 && snapshot.folded == 0 && snapshot.evicted == 0 {
        return None;
    }
    Some(format!(
        "crypthixd: the telemetry lost events: {} dropped by the ring ({} since it started), {} programs left out, {} processes forgotten{}",
        snapshot.new_drops,
        snapshot.total_drops,
        snapshot.folded,
        snapshot.evicted,
        if snapshot.deferred > 0 {
            ", more events wait for the next look"
        } else {
            ""
        }
    ))
}

/// The inode and owner of the control group at `path`, from the control group file system.
fn real_scope_dir(path: &str) -> Option<(u64, u32)> {
    use std::os::unix::fs::MetadataExt;

    let id = crypthix_policy::agent::cgroup_dir_id(path)?;
    let meta =
        std::fs::symlink_metadata(format!("{}{path}", crypthix_policy::agent::CGROUP_ROOT)).ok()?;
    Some((id, meta.uid()))
}

fn kind_is_known(exe_path: &[u8]) -> bool {
    !ProgramKind::needs_declared_kind(exe_path)
}

fn hash_of_program(program: &[u8; 32]) -> ExeHash {
    ExeHash::from_bytes(*program)
}

impl Admin {
    /// An admin that lets `approvers` say who may answer.
    #[must_use]
    pub fn new(approvers: Box<dyn Approvers>) -> Self {
        Self::with_polkit(approvers, Arc::new(Pkcheck::new(PKCHECK)))
    }

    /// An admin whose polkit checks are run by `polkit`.
    #[must_use]
    pub fn with_polkit(
        approvers: Box<dyn Approvers>,
        polkit: Arc<dyn PolkitCheck + Send + Sync>,
    ) -> Self {
        Self {
            users: Mutex::new(HashMap::new()),
            approvers,
            polkit: PolkitJobs::new(polkit),
            kind_known: kind_is_known,
            leak_root: PathBuf::from("/"),
            loss_told: Mutex::new(None),
            scope_dir: real_scope_dir,
        }
    }

    /// Looks for `proc` and `sys` below `root` in the leak check, for tests.
    #[cfg(test)]
    fn set_leak_root(&mut self, root: PathBuf) {
        self.leak_root = root;
    }

    /// An admin whose idea of a known program kind is `kind_known`, for tests whose programs
    /// are not in a system folder.
    #[cfg(test)]
    fn with_kind_check(approvers: Box<dyn Approvers>, kind_known: fn(&[u8]) -> bool) -> Self {
        Self {
            kind_known,
            ..Self::new(approvers)
        }
    }

    /// An admin that reads control group directories through `scope_dir`, for tests.
    #[cfg(test)]
    fn with_scope_dir(
        approvers: Box<dyn Approvers>,
        scope_dir: fn(&str) -> Option<(u64, u32)>,
    ) -> Self {
        Self {
            scope_dir,
            ..Self::new(approvers)
        }
    }

    /// The state of `uid`, made on first use.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the table, which is a bug.
    pub fn user(&self, uid: u32) -> Arc<UserState> {
        Arc::clone(
            self.users
                .lock()
                .expect("the users are not poisoned")
                .entry(uid)
                .or_insert_with(|| Arc::new(UserState::new())),
        )
    }

    /// The line to tell about what `snapshot` lost, at most one in [`LOSS_EVERY`].
    fn loss_to_tell(&self, snapshot: &Snapshot, now: Instant) -> Option<String> {
        let line = loss_line(snapshot)?;
        let mut told = self.loss_told.lock().ok()?;
        if told.is_some_and(|at| now.saturating_duration_since(at) < LOSS_EVERY) {
            return None;
        }
        *told = Some(now);
        Some(line)
    }

    /// What the helper's telemetry saw, asked on `socket` and joined to the guard of every user
    /// that has a policy loaded (O6, M-155). The telemetry is the machine's, so each user's guard
    /// weighs it against that user's own baselines and exceptions. A helper that cannot be
    /// asked, or has no telemetry, changes nothing and the daemon serves as before. Returns the
    /// programs joined and the programs that did not check out.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the users, which is a bug.
    pub fn telemetry_pass(&self, socket: &std::path::Path) -> (usize, usize) {
        let Ok(snapshot) = crypthix_fs::guard_client::telemetry(socket) else {
            return (0, 0);
        };
        if let Some(line) = self.loss_to_tell(&snapshot, Instant::now()) {
            let _ = writeln!(std::io::stderr(), "{line}");
        }
        let decisions: Vec<(u32, Arc<PolicyDecision>)> = self
            .users
            .lock()
            .expect("the users are not poisoned")
            .iter()
            .filter_map(|(uid, user)| Some((*uid, user.decision.lock().ok()?.clone()?)))
            .collect();
        // Each user's guard is told only the programs of that user (T-75, OQ-7).
        decisions
            .iter()
            .map(|(uid, decision)| decision.feed_telemetry(&snapshot, *uid))
            .fold((0, 0), |(a, b), (c, d)| (a + c, b + d))
    }

    /// A get, a put or a restore of the process `pid`: one touch of the path for its program. A
    /// process that cannot be read (it exited first), or whose start time is not the one the
    /// front saw, is an unknown program: the touch of a canary is still an alert and no other
    /// program is blamed for it (a reused process ID).
    fn guard_api(&self, uid: u32, pid: u32, start_ticks: u64, path: &[u8; 32], touch: ApiTouch) {
        let touch = match touch {
            ApiTouch::Get => Touch::Read,
            ApiTouch::Put => Touch::Create,
            _ => Touch::Write,
        };
        let state = self.user(uid);
        let known = self
            .approvers
            .resolve(pid, uid)
            .filter(|who| start_ticks == 0 || who.start_ticks == start_ticks);
        let subject = match known {
            Some(identity) => state.guard_subject(&identity),
            None => GuardSubject {
                program: [0; 32],
                device: 0,
                inode: 0,
                start_ticks,
                tree: None,
            },
        };
        state.prompts.guard_touch(subject, path, touch);
        if touch != Touch::Read {
            // The API's put or restore is made when it is asked for: the caller changed the path.
            state.prompts.guard_changed(subject, path);
        }
    }

    /// The learning state of `uid`'s guard, as four big-endian numbers.
    fn guard_learning(&self, uid: u32) -> AdminReply {
        let (started, learning, ends, held) = self.user(uid).prompts.guard_learning();
        let mut line = Vec::with_capacity(32);
        line.extend_from_slice(&started.to_be_bytes());
        line.extend_from_slice(&u64::from(learning).to_be_bytes());
        line.extend_from_slice(&ends.to_be_bytes());
        line.extend_from_slice(&u64::from(held).to_be_bytes());
        AdminReply::Summaries(vec![line])
    }

    /// Answers one question of the key holder.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held this process's state, which is a bug.
    #[expect(clippy::too_many_lines, reason = "one arm for each question")]
    pub fn handle(&self, ask: &AdminAsk) -> AdminReply {
        match *ask {
            AdminAsk::List { uid } => self.list(uid),
            AdminAsk::Prepare {
                uid,
                id,
                answer,
                approver_pid,
            } => self.prepare(uid, id, answer, approver_pid),
            AdminAsk::Commit { uid, id, answer } => self.commit(uid, id, answer),
            AdminAsk::Expect { uid, policy } => {
                *self
                    .user(uid)
                    .approved
                    .lock()
                    .expect("approved is not poisoned") = policy;
                AdminReply::Done
            }
            AdminAsk::PreparePolicy {
                uid,
                approver_pid,
                ref section,
            } => self.prepare_policy(uid, approver_pid, section),
            AdminAsk::CommitPolicy { uid } => self.commit_policy(uid),
            AdminAsk::Rules { uid } => self.rules(uid),
            AdminAsk::PrepareRevoke {
                uid,
                approver_pid,
                rule,
                policy,
            } => self.prepare_revoke(uid, approver_pid, rule, policy),
            AdminAsk::PolkitStart { subject, action } => match self.polkit.start(&subject, &action)
            {
                Ok(()) => AdminReply::Polkit {
                    subject,
                    action,
                    answer: None,
                },
                Err(why) => AdminReply::Refused(why),
            },
            AdminAsk::PolkitPoll { subject, action } => match self.polkit.poll(&subject, &action) {
                Some(answer) => AdminReply::Polkit {
                    subject,
                    action,
                    answer,
                },
                None => AdminReply::Refused("no such polkit check".to_owned()),
            },
            AdminAsk::Taint { uid } => AdminReply::Summaries(self.taint_news(uid)),
            AdminAsk::Restore { uid, ref set } => self.restore(uid, set),
            AdminAsk::Review {
                uid,
                approver_pid,
                commit,
                writes,
            } => self.review(uid, approver_pid, commit, writes),
            AdminAsk::RegisterScope {
                uid,
                approver_pid,
                ref cgroup,
                id,
            } => self.register_scope(uid, approver_pid, cgroup, id),
            AdminAsk::Feed { uid, ref agent } => AdminReply::Summaries(self.feed(uid, agent)),
            AdminAsk::GuardSet { uid, ref hashes } => {
                self.user(uid).prompts.guard_set(hashes);
                AdminReply::Done
            }
            AdminAsk::GuardStatus { uid } => self.guard_status(uid),
            AdminAsk::GuardState {
                uid,
                started,
                ref exceptions,
            } => {
                self.user(uid).prompts.guard_state(started, exceptions);
                AdminReply::Done
            }
            AdminAsk::GuardApi {
                uid,
                pid,
                start_ticks,
                path,
                touch,
            } => {
                self.guard_api(uid, pid, start_ticks, &path, touch);
                AdminReply::Done
            }
            AdminAsk::GuardLearning { uid } => self.guard_learning(uid),
            AdminAsk::Unfreeze {
                uid,
                approver_pid,
                scope,
                commit,
            } => self.unfreeze(uid, approver_pid, scope, commit),
            AdminAsk::PrepareGuard {
                uid,
                approver_pid,
                ref text,
            } => self.prepare_guard(uid, approver_pid, text),
            AdminAsk::GuardConfig { uid, accepted } => self.guard_config(uid, accepted),
            AdminAsk::PrepareWithdraw { uid, program } => self.prepare_withdraw(uid, &program),
            AdminAsk::PlaybookStatus { uid } => self.playbook_status(uid),
            AdminAsk::LeakCheck { uid } => self.leak_check(uid),
            AdminAsk::Touched {
                uid,
                offender,
                since,
                page,
            } => self.touched(uid, &offender, since, page),
            AdminAsk::DaemonRecords { pids } => self.daemon_records(pids),
            AdminAsk::Summaries { uid } => self.summaries(uid),
        }
    }

    /// The daemon's own processes against the helper's exec-time records (M-20, R-133): each is
    /// resolved here, where `/proc` is read, as a process of the daemon's own user (a process of
    /// another user is not one of the daemon's), and the answer is one [`ProcessCheck`] for each.
    /// It reads, and decides nothing: what the key holder does with a process that is not
    /// verified is to say so and go on serving.
    fn daemon_records(&self, pids: [u32; 4]) -> AdminReply {
        let me = rustix::process::geteuid().as_raw();
        let checks = pids.iter().map(|&pid| {
            let found = (pid != 0)
                .then(|| self.approvers.resolve(pid, me))
                .flatten();
            vec![daemon_check(found.as_ref()).code()]
        });
        AdminReply::Summaries(checks.collect())
    }

    /// An unlock of `uid`: looks at the machine's swap and starts the notices of this unlock
    /// afresh (A9, M-27). What it finds is shown as a notice, never sent back.
    fn leak_check(&self, uid: u32) -> AdminReply {
        let found = crypthix_fs::leak::swap::findings(&self.leak_root);
        self.user(uid).prompts.leaks.begin_unlock(&found);
        AdminReply::Done
    }

    /// The tainted projects the log does not hold yet, as the details of one taint record, or
    /// nothing (M-24). The key holder checks them and writes the entry.
    fn taint_news(&self, uid: u32) -> Vec<Vec<u8>> {
        let Some(set) = self.user(uid).prompts.take_unsaved_taint() else {
            return Vec::new();
        };
        let record = crypthix_log::AdminRecord {
            action: crypthix_log::ProtectedAction::AgentTaint,
            answer: None,
            presence: crypthix_log::Presence::None,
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
        };
        record.encode().into_iter().collect()
    }

    /// Puts back the set of a taint or review record the log holds.
    fn restore(&self, uid: u32, details: &[u8]) -> AdminReply {
        use crypthix_log::ProtectedAction;
        match crypthix_log::AdminRecord::decode(details) {
            Ok(record)
                if matches!(
                    record.action,
                    ProtectedAction::AgentTaint | ProtectedAction::AgentReview
                ) =>
            {
                if let Some(set) = &record.taint {
                    self.user(uid).prompts.restore_taint(set);
                }
                AdminReply::Done
            }
            _ => AdminReply::Refused("not a record of tainted projects".to_owned()),
        }
    }

    /// Checks who asks for a review and answers with the count of the agent's writes; with
    /// `commit` it forgets every taint, unless the tree wrote since `writes` (M-24). The asker
    /// is an approver as for a prompt and is not in an agent's tree, since the agent must not
    /// clear what it caused (T-121); a tree is told by the user's own policy, profiles included.
    fn review(&self, uid: u32, approver_pid: u32, commit: bool, writes: u64) -> AdminReply {
        let approver = match self.approvers.check(approver_pid, uid) {
            Ok(approver) => approver,
            Err(why) => return AdminReply::Refused(why),
        };
        let user = self.user(uid);
        let in_agent_tree = user
            .decision
            .lock()
            .expect("decision is not poisoned")
            .as_ref()
            .map_or_else(
                || Policy::default().in_agent_tree(&approver.identity),
                |d| d.in_agent_tree(&approver.identity),
            );
        if in_agent_tree {
            return AdminReply::Refused(NOT_AN_APPROVER.to_owned());
        }
        if !commit {
            return AdminReply::Summaries(vec![user.prompts.agent_writes().to_be_bytes().to_vec()]);
        }
        if user.prompts.clear_taint_seen(writes) {
            AdminReply::Done
        } else {
            AdminReply::Refused(CHANGED_DURING_REVIEW.to_owned())
        }
    }

    /// Registers the launcher scope the installed command line made. The asker is an
    /// approver as for a review and is outside every agent tree, since an agent must not make a
    /// scope that grants it code. The path and inode are checked against the control group file
    /// system here, and the directory must be the user's own, so the registry holds only a scope
    /// that exists and that the user made.
    fn register_scope(&self, uid: u32, approver_pid: u32, cgroup: &[u8], id: u64) -> AdminReply {
        let approver = match self.approvers.check(approver_pid, uid) {
            Ok(approver) => approver,
            Err(why) => return AdminReply::Refused(why),
        };
        let user = self.user(uid);
        let in_agent_tree = user
            .decision
            .lock()
            .expect("decision is not poisoned")
            .as_ref()
            .map_or_else(
                || Policy::default().in_agent_tree(&approver.identity),
                |d| d.in_agent_tree(&approver.identity),
            );
        if in_agent_tree {
            return AdminReply::Refused(NOT_AN_APPROVER.to_owned());
        }
        let Ok(path) = std::str::from_utf8(cgroup) else {
            return AdminReply::Refused(NOT_A_SCOPE.to_owned());
        };
        match (self.scope_dir)(path) {
            Some((found, owner)) if found == id && owner == uid => {}
            _ => return AdminReply::Refused(NOT_A_SCOPE.to_owned()),
        }
        // Scopes that ended, or whose inode is another cgroup's now, are forgotten first.
        user.prompts
            .scopes
            .prune(|p, i| (self.scope_dir)(p).is_some_and(|(found, _)| found == i));
        let launcher = (approver.identity.pid, approver.identity.start_ticks);
        match user.prompts.scopes.register(path, id, launcher) {
            Ok(()) => AdminReply::Done,
            Err(ScopeError::Full) => AdminReply::Refused(TOO_MANY_SCOPES.to_owned()),
            Err(_) => AdminReply::Refused(NOT_A_SCOPE.to_owned()),
        }
    }

    /// The names of the agents with accesses, or the last accesses of one: eight bytes of Unix
    /// seconds, the operation's code, 1 if it was allowed and else 0, the length of the name of
    /// the program that asked (one byte), that name and the path.
    fn feed(&self, uid: u32, agent: &str) -> Vec<Vec<u8>> {
        let prompts = &self.user(uid).prompts;
        if agent.is_empty() {
            return prompts
                .agent_names()
                .into_iter()
                .map(String::into_bytes)
                .collect();
        }
        prompts
            .agent_feed(agent, crypthix_api::admin_channel::MAX_SUMMARIES)
            .into_iter()
            .map(|entry| {
                let mut line = entry.at.to_be_bytes().to_vec();
                line.push(entry.operation);
                line.push(u8::from(entry.allowed));
                // The name is at most `MAX_FEED_PROGRAM` bytes, so its length fits a byte.
                line.push(u8::try_from(entry.program.len()).unwrap_or(0));
                line.extend_from_slice(&entry.program);
                line.extend_from_slice(&entry.path);
                line
            })
            .collect()
    }

    fn list(&self, uid: u32) -> AdminReply {
        let user = self.user(uid);
        let now = user.prompts.now_ms();
        let list = user
            .prompts
            .queue
            .list(uid, now)
            .into_iter()
            .take(crypthix_api::admin_channel::MAX_LIST)
            .map(|view| PromptRecord {
                id: view.id,
                age_ms: view.age_ms,
                pid: view.subject.pid,
                start_ticks: view.subject.start_ticks,
                program: view.subject.program,
                exe_path: view.subject.exe_path,
                tree: view.subject.tree.iter().map(|m| m.program).collect(),
                path: view.subject.path,
                operation: view.subject.operation,
                changed: view.subject.changed,
            })
            .collect();
        let notice = user
            .decision
            .lock()
            .expect("decision is not poisoned")
            .as_ref()
            .map_or_else(String::new, |d| d.notice());
        let leaks = user.prompts.leaks.text();
        let notice = match (notice.is_empty(), leaks.is_empty()) {
            (_, true) => notice,
            (true, false) => leaks,
            (false, false) => format!("{notice}; {leaks}"),
        };
        AdminReply::Prompts { notice, list }
    }

    fn prepare(&self, uid: u32, id: u64, answer: Answer, approver_pid: u32) -> AdminReply {
        let approver = match self.approvers.check(approver_pid, uid) {
            Ok(approver) => approver,
            Err(why) => return AdminReply::Refused(why),
        };
        let user = self.user(uid);
        let now = user.prompts.now_ms();
        let Ok(subject) = user.prompts.queue.peek(id, uid, now) else {
            return AdminReply::Refused("no such prompt".to_owned());
        };
        // The program that waits, one that started the answer and any process of its tree that
        // the answer descends from or shares does not answer for itself (R-51, F-115).
        if answered_from_the_prompts_own_family(self.approvers.as_ref(), &approver, &subject) {
            return AdminReply::Refused(NOT_AN_APPROVER.to_owned());
        }
        let (old_text, old_hash) = user
            .decision
            .lock()
            .expect("decision is not poisoned")
            .as_ref()
            .map_or((Vec::new(), [0; 32]), |d| d.text());
        let mut new_hash = [0; 32];
        let mut pending = user.pending.lock().expect("pending is not poisoned");
        *pending = None;
        if answer == Answer::Always {
            let old = String::from_utf8_lossy(&old_text).into_owned();
            // A name is no proof of what a program is (T-04): one the table does not know,
            // outside the system's own folders, could be an interpreter under another name, and
            // its kind would be written into the signed policy by that name (M-25).
            if !(self.kind_known)(&subject.exe_path) {
                return AdminReply::Refused(
                    "this program cannot be told from an interpreter by its name and place; \
                     answer once"
                        .to_owned(),
                );
            }
            let kind = ProgramKind::of_path(&subject.exe_path);
            let text = match add_always_rule(
                &old,
                &hash_of_program(&subject.program),
                kind,
                &subject.path,
                subject.operation != WRITE_CODE,
            ) {
                Ok(text) => text,
                Err(error) => {
                    return AdminReply::Refused(format!(
                        "an always answer cannot be written for this path ({error:?}); answer once"
                    ));
                }
            };
            // Whatever the writer made, it must be a loosening and a policy that loads.
            match classify_change(&old_text, text.as_bytes()) {
                Ok(ChangeKind::Loosening) => {}
                _ => return AdminReply::Refused("the rule did not change the policy".to_owned()),
            }
            new_hash = policy_hash(text.as_bytes());
            *pending = Some(Pending {
                id,
                text: text.into_bytes(),
                hash: new_hash,
            });
        }
        AdminReply::Prepared(Prepared {
            approver_program: approver.program,
            subject_program: subject.program,
            subject_path: tagged_hash("path", &subject.path),
            operation: subject.operation,
            old_policy: old_hash,
            new_policy: new_hash,
        })
    }

    /// The denial and response summaries whose windows are over, as the log holds them.
    fn summaries(&self, uid: u32) -> AdminReply {
        // The machine's telemetry joins the guard before the windows are read, so what it raises
        // goes out in this poll or the next. A helper that is not there changes nothing.
        let _ = self.telemetry_pass(std::path::Path::new(crate::holder::HELPER_SOCKET));
        AdminReply::Summaries(
            self.user(uid)
                .prompts
                .take_summaries()
                .iter()
                .filter_map(|s| s.encode().ok())
                .collect(),
        )
    }

    /// The four numbers of the guard's status (see [`AdminAsk::GuardStatus`]).
    fn guard_status(&self, uid: u32) -> AdminReply {
        let status = self.user(uid).prompts.guard_status_shown();
        let mut line = Vec::with_capacity(32);
        line.extend_from_slice(&u64::from(status.canaries).to_be_bytes());
        line.extend_from_slice(&status.alerts.to_be_bytes());
        line.extend_from_slice(&status.suppressed.to_be_bytes());
        line.extend_from_slice(&u64::from(status.programs).to_be_bytes());
        AdminReply::Summaries(vec![line])
    }

    /// What the guard saw `offender` and every other identity change, one page (see
    /// [`AdminAsk::Touched`]): hashes only. The ledger is split at the first page and the rest
    /// are cut from that copy, so a rollback takes the guard's lock once and not once for each
    /// page, and every page is of the same moment.
    fn touched(&self, uid: u32, offender: &[u8; 32], since: u64, page: u32) -> AdminReply {
        use crypthix_api::admin_channel::{TOUCHED_ENTRIES, TOUCHED_PAGES, TOUCHED_PER_ENTRY};
        let user = self.user(uid);
        let mut cache = user.touched.lock().expect("touched is not poisoned");
        if page == 0
            || cache
                .as_ref()
                .is_none_or(|held| held.asked != (*offender, since))
        {
            let split = user.prompts.guard_touched(offender, since);
            let mut entries: Vec<Vec<u8>> = Vec::new();
            for (tag, hashes) in [(0_u8, &split.own), (1, &split.others)] {
                for chunk in hashes.chunks(TOUCHED_PER_ENTRY) {
                    let mut entry = vec![tag];
                    for hash in chunk {
                        entry.extend_from_slice(hash);
                    }
                    entries.push(entry);
                }
            }
            *cache = Some(TouchedCache {
                asked: (*offender, since),
                entries,
                dropped: split.dropped,
                lost_until: split.lost_until,
            });
        }
        let Some(held) = cache.as_ref() else {
            return AdminReply::Summaries(Vec::new());
        };
        let first = usize::try_from(page)
            .unwrap_or(usize::MAX)
            .saturating_mul(TOUCHED_ENTRIES);
        let rest = held.entries.len().saturating_sub(first);
        let mut more = rest > TOUCHED_ENTRIES;
        let mut dropped = held.dropped;
        if more && page + 1 >= TOUCHED_PAGES {
            // The last page a rollback reads: what is beyond it is dropped, and said so.
            more = false;
            dropped = true;
        }
        let mut header = vec![u8::from(more), u8::from(dropped)];
        header.extend_from_slice(&held.lost_until.to_be_bytes());
        let mut list = vec![header];
        list.extend(
            held.entries
                .iter()
                .skip(first)
                .take(TOUCHED_ENTRIES)
                .cloned(),
        );
        if !more {
            // The rollback has what it came for: the copy is not kept.
            *cache = None;
        }
        AdminReply::Summaries(list)
    }

    /// What the playbook holds of the user's scopes, one line each (see
    /// [`AdminAsk::PlaybookStatus`]): hashes and numbers, never a path.
    fn playbook_status(&self, uid: u32) -> AdminReply {
        use crypthix_api::admin_channel::ScopeLine;
        use crypthix_guard::playbook::Scope;
        AdminReply::Summaries(
            self.user(uid)
                .prompts
                .playbook_status()
                .iter()
                .take(crypthix_api::admin_channel::MAX_SUMMARIES)
                .map(|scope| {
                    ScopeLine {
                        tree: match scope.scope {
                            Scope::Vault => None,
                            Scope::Tree(key) => Some(key),
                        },
                        level: level_code(scope.level),
                        seconds: scope.cooldown_secs,
                    }
                    .encode()
                })
                .collect(),
        )
    }

    /// The sender of a protected request of the playbook: an approver as for a prompt, outside
    /// every agent's tree. It is remembered as a program an emergency never withdraws.
    fn checked_approver(&self, uid: u32, pid: u32) -> Result<(Approver, Arc<UserState>), String> {
        let approver = self.approvers.check(pid, uid)?;
        let user = self.user(uid);
        let in_agent_tree = user
            .decision
            .lock()
            .expect("decision is not poisoned")
            .as_ref()
            .map_or_else(
                || Policy::default().in_agent_tree(&approver.identity),
                |d| d.in_agent_tree(&approver.identity),
            );
        if in_agent_tree || self.approver_is_frozen(&user, &approver) {
            return Err(NOT_AN_APPROVER.to_owned());
        }
        user.answered
            .lock()
            .expect("answered is not poisoned")
            .insert(approver.program);
        Ok((approver, user))
    }

    /// Whether the sender, or a program above it that is no shared long-lived parent, is frozen
    /// on its own (W29, R-54): a frozen program that starts the installed command line in a
    /// terminal of its own would lift its own freeze with the user's passphrase phished (W27),
    /// as a prompt's answer from the waiting program's own family is refused (R-51). The
    /// installed command line and the daemon are never counted: a same-user program that makes
    /// the guard freeze them (`crypthix get` of a guessed canary) must not block every unfreeze.
    fn approver_is_frozen(&self, user: &UserState, approver: &Approver) -> bool {
        let protected = self.approvers.protected();
        let frozen = |tree: Option<[u8; 32]>, program: [u8; 32]| {
            !protected.contains(&program) && user.prompts.identity_frozen_alone(tree, program)
        };
        let own = user.guard_subject(&approver.identity);
        frozen(own.tree, own.program)
            || approver.identity.ancestors.iter().any(|above| {
                frozen(None, *above.program.hash.as_bytes())
                    && !self.approvers.long_lived(above.pid, above.start_ticks)
            })
    }

    /// An unfreeze (A8, W29): the sender is an approver outside every agent's tree and neither
    /// it nor a program above it is frozen, so a program the guard froze cannot lift its own
    /// freeze; something is
    /// frozen under `scope`; with `commit` the freeze is lifted, after the key holder saw
    /// presence and logged it.
    fn unfreeze(
        &self,
        uid: u32,
        approver_pid: u32,
        scope: Option<[u8; 32]>,
        commit: bool,
    ) -> AdminReply {
        use crypthix_guard::playbook::{Level, Scope};
        let (approver, user) = match self.checked_approver(uid, approver_pid) {
            Ok(checked) => checked,
            Err(why) => return AdminReply::Refused(why),
        };
        let frozen = user.prompts.playbook_status().iter().any(|s| {
            s.level >= Level::Freeze
                && match scope {
                    None => true,
                    Some(key) => s.scope == Scope::Tree(key),
                }
        });
        if !frozen {
            return AdminReply::Refused("nothing is frozen there".to_owned());
        }
        if !commit {
            return AdminReply::Summaries(vec![approver.program.to_vec()]);
        }
        if user.prompts.unfreeze(scope) {
            AdminReply::Done
        } else {
            AdminReply::Refused("nothing is frozen there".to_owned())
        }
    }

    /// Checks who proposes a new `guard.toml` and that the guard accepts its text, and keeps it
    /// for [`Self::guard_config`] (A8). The text never takes effect from here.
    fn prepare_guard(&self, uid: u32, approver_pid: u32, text: &[u8]) -> AdminReply {
        let (approver, user) = match self.checked_approver(uid, approver_pid) {
            Ok(checked) => checked,
            Err(why) => return AdminReply::Refused(why),
        };
        let mut pending = user
            .guard_pending
            .lock()
            .expect("guard_pending is not poisoned");
        *pending = None;
        // The log must not name a file that cannot be written (R-52).
        if user.guard_file().is_none() {
            return AdminReply::Refused(
                "no policy is loaded for this user: mount the vault first".to_owned(),
            );
        }
        let Ok(text) = std::str::from_utf8(text) else {
            return AdminReply::Refused("guard.toml is not text".to_owned());
        };
        if !crypthix_guard::playbook::Config::parse(text).1 {
            return AdminReply::Refused(
                "guard.toml is refused: it is not a well-formed, consistent file".to_owned(),
            );
        }
        let hash = policy_hash(text.as_bytes());
        *pending = Some(Pending {
            id: POLICY_ID,
            text: text.as_bytes().to_vec(),
            hash,
        });
        let old = user
            .guard_accepted
            .lock()
            .expect("guard_accepted is not poisoned")
            .unwrap_or([0; 32]);
        AdminReply::Prepared(Prepared {
            approver_program: approver.program,
            subject_program: [0; 32],
            subject_path: [0; 32],
            operation: 0,
            old_policy: old,
            new_policy: hash,
        })
    }

    /// The hash the log names for `guard.toml`: writes the prepared text when it is the one,
    /// then loads the file held to the hash (A8).
    fn guard_config(&self, uid: u32, accepted: Option<[u8; 32]>) -> AdminReply {
        let user = self.user(uid);
        *user
            .guard_accepted
            .lock()
            .expect("guard_accepted is not poisoned") = accepted;
        let pending = user
            .guard_pending
            .lock()
            .expect("guard_pending is not poisoned")
            .take()
            .filter(|p| Some(p.hash) == accepted);
        let wrote = match (pending, user.guard_file()) {
            (Some(pending), Some(file)) => write_file(&file, &pending.text),
            _ => Ok(()),
        };
        let loaded = user.load_guard();
        match wrote {
            Ok(()) if loaded => AdminReply::Done,
            Ok(()) => AdminReply::Refused(
                "the change is logged but its file could not be read back, so the default thresholds run"
                    .to_owned(),
            ),
            Err(why) => AdminReply::Refused(why),
        }
    }

    /// The policy without the standing approvals of `program` (A8): never the user's own command
    /// line or the key holder, and only when something is there to withdraw. A tightening, so
    /// the key holder logs it without presence and then has [`Self::commit_policy`] write it.
    fn prepare_withdraw(&self, uid: u32, program: &[u8; 32]) -> AdminReply {
        let user = self.user(uid);
        let own = self.approvers.protected().contains(program)
            || user
                .answered
                .lock()
                .expect("answered is not poisoned")
                .contains(program);
        if own {
            return AdminReply::Refused(
                "that program is the user's own command line or the key holder".to_owned(),
            );
        }
        self.prepare_from(uid, None, |old_text, _| {
            let old =
                String::from_utf8(old_text).map_err(|_| "the policy is not text".to_owned())?;
            let done = withdraw_program(&old, &hash_of_program(program))
                .map_err(|error| error.to_string())?;
            if done.removed == 0 {
                return Err("nothing to withdraw".to_owned());
            }
            Ok(done.text)
        })
    }

    /// Checks who proposes `[[agent]]` tables (an approver, as for a prompt, and not in an
    /// agent's tree: a profile is what the agent must not write for itself, T-138, T-121) and
    /// works out the policy text and hash that adding them would give. Nothing is written until
    /// [`Self::commit_policy`], after the key holder has seen presence and logged the change.
    fn prepare_policy(&self, uid: u32, approver_pid: u32, section: &[u8]) -> AdminReply {
        self.prepare_edit(uid, approver_pid, |old_text, _| {
            let (Ok(section), Ok(old)) =
                (std::str::from_utf8(section), String::from_utf8(old_text))
            else {
                return Err("the proposal is not text".to_owned());
            };
            add_agent_profiles(&old, section).map_err(|error| error.to_string())
        })
    }

    /// Checks who asks to take back the rule `rule` of the policy `policy` and works out the
    /// text without it (A5, A14). A tightening: [`revoke_rule`] returns nothing that is not one.
    /// A policy that is not the one the number was listed from is refused, so that no other rule
    /// is cut.
    fn prepare_revoke(
        &self,
        uid: u32,
        approver_pid: u32,
        rule: u32,
        policy: [u8; 32],
    ) -> AdminReply {
        self.prepare_edit(uid, approver_pid, |old_text, old_hash| {
            if old_hash != policy {
                return Err(
                    "the policy changed since the list was made: list the approvals again"
                        .to_owned(),
                );
            }
            let old =
                String::from_utf8(old_text).map_err(|_| "the policy is not text".to_owned())?;
            revoke_rule(&old, rule).map_err(|error| error.to_string())
        })
    }

    /// The common part of a change of the policy: the sender is an approver outside every agent's
    /// tree, the user's policy is loaded, `edit` makes the new text from the old text and hash,
    /// and the result is kept, with its hash, for [`Self::commit_policy`].
    fn prepare_edit(
        &self,
        uid: u32,
        approver_pid: u32,
        edit: impl FnOnce(Vec<u8>, [u8; 32]) -> Result<String, String>,
    ) -> AdminReply {
        let approver = match self.approvers.check(approver_pid, uid) {
            Ok(approver) => approver,
            Err(why) => return AdminReply::Refused(why),
        };
        self.prepare_from(uid, Some(approver), edit)
    }

    /// [`Self::prepare_edit`] after the sender was checked; without one (`None`) the change is
    /// the key holder's own, from a decision the decider took (a withdrawal).
    fn prepare_from(
        &self,
        uid: u32,
        approver: Option<Approver>,
        edit: impl FnOnce(Vec<u8>, [u8; 32]) -> Result<String, String>,
    ) -> AdminReply {
        let user = self.user(uid);
        let mut pending = user.pending.lock().expect("pending is not poisoned");
        *pending = None;
        // One look at the policy gives both the verdict on the sender and the base text, so
        // they cannot come from two versions.
        let looked = user
            .decision
            .lock()
            .expect("decision is not poisoned")
            .as_ref()
            .map(|d| {
                (
                    approver
                        .as_ref()
                        .is_some_and(|a| d.in_agent_tree(&a.identity)),
                    d.text(),
                )
            });
        // A user whose policy was never loaded (no mount yet) has no file that is known, and the
        // log must not name a policy that cannot be written: the next load would drop every rule
        // (M-7, R-52).
        let Some((in_agent_tree, (old_text, old_hash))) = looked else {
            return AdminReply::Refused(
                "no policy is loaded for this user: mount the vault first".to_owned(),
            );
        };
        if in_agent_tree {
            return AdminReply::Refused(NOT_AN_APPROVER.to_owned());
        }
        let text = match edit(old_text, old_hash) {
            Ok(text) => text,
            Err(why) => return AdminReply::Refused(why),
        };
        let new_hash = policy_hash(text.as_bytes());
        *pending = Some(Pending {
            id: POLICY_ID,
            text: text.into_bytes(),
            hash: new_hash,
        });
        AdminReply::Prepared(Prepared {
            approver_program: approver.map_or([0; 32], |a| a.program),
            subject_program: [0; 32],
            subject_path: [0; 32],
            operation: 0,
            old_policy: old_hash,
            new_policy: new_hash,
        })
    }

    /// The standing approvals of the user's policy: its hash, then each rule that only grants as
    /// its number and a line of text (A5). The policy and its paths are the user's own and show
    /// to any process of the user that the front admits, as prompts do (W15).
    fn rules(&self, uid: u32) -> AdminReply {
        let user = self.user(uid);
        let looked = user
            .decision
            .lock()
            .expect("decision is not poisoned")
            .as_ref()
            .map(|d| d.text());
        let Some((text, hash)) = looked else {
            return AdminReply::Summaries(vec![[0_u8; 32].to_vec()]);
        };
        let Ok(text) = String::from_utf8(text) else {
            return AdminReply::Refused("the policy is not text".to_owned());
        };
        let Ok(rules) = standing_rules(&text) else {
            return AdminReply::Refused("the policy cannot be read".to_owned());
        };
        let mut list = vec![hash.to_vec()];
        for rule in rules
            .iter()
            .take(crypthix_api::admin_channel::MAX_SUMMARIES - 1)
        {
            let programs: Vec<String> = rule
                .allow
                .iter()
                .map(|p| {
                    p.strip_prefix("hash:").map_or_else(
                        || p.clone(),
                        |h| format!("hash:{}", h.chars().take(16).collect::<String>()),
                    )
                })
                .collect();
            let mut line = rule.index.to_be_bytes().to_vec();
            line.extend_from_slice(
                format!(
                    "{} for {}{}",
                    rule.path,
                    programs.join(" "),
                    if rule.read_only { " (reads only)" } else { "" }
                )
                .as_bytes(),
            );
            line.truncate(crypthix_api::admin_channel::MAX_SUMMARY);
            // A cut can leave half a character: the key holder reads the text lossy.
            list.push(line);
        }
        AdminReply::Summaries(list)
    }

    /// Writes the proposal [`Self::prepare_policy`] made and puts it in force.
    fn commit_policy(&self, uid: u32) -> AdminReply {
        let user = self.user(uid);
        let taken = user
            .pending
            .lock()
            .expect("pending is not poisoned")
            .take()
            .filter(|p| p.id == POLICY_ID);
        let Some(pending) = taken else {
            return AdminReply::Refused("no proposal was prepared".to_owned());
        };
        match write_policy(&user, &pending) {
            Ok(()) => AdminReply::Done,
            Err(why) => AdminReply::Refused(why),
        }
    }

    fn commit(&self, uid: u32, id: u64, answer: Answer) -> AdminReply {
        let user = self.user(uid);
        let now = user.prompts.now_ms();
        if answer == Answer::Always {
            let taken = user
                .pending
                .lock()
                .expect("pending is not poisoned")
                .take()
                .filter(|p| p.id == id);
            let Some(pending) = taken else {
                return AdminReply::Refused("no answer was prepared for this prompt".to_owned());
            };
            if let Err(why) = write_policy(&user, &pending) {
                return AdminReply::Refused(why);
            }
        }
        let how = if answer == Answer::Deny {
            Resolution::Deny
        } else {
            Resolution::Allow
        };
        match user.prompts.queue.resolve(id, uid, how, now) {
            Ok(subject) => {
                // An approval or a refusal changes what the program may do next: no answer
                // worked out before it is used after it.
                if let Some(decision) = user
                    .decision
                    .lock()
                    .expect("decision is not poisoned")
                    .as_ref()
                {
                    decision.invalidate();
                }
                if answer == Answer::Always {
                    user.prompts
                        .queue
                        .forget_denials(uid, &subject.program, &subject.path);
                }
                AdminReply::Done
            }
            Err(AnswerError::Unknown) => AdminReply::Refused("no such prompt".to_owned()),
        }
    }
}

/// Writes `text` beside `file` and renames it over (the file is never half written).
fn write_file(file: &std::path::Path, text: &[u8]) -> Result<(), String> {
    let dir = file
        .parent()
        .ok_or_else(|| "the policy file has no folder".to_owned())?;
    let io = |what: &str, e: std::io::Error| format!("{what}: {}", e.kind());
    std::fs::create_dir_all(dir).map_err(|e| io("the policy folder", e))?;
    let temp = file.with_extension("toml.new");
    let _ = std::fs::remove_file(&temp);
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|e| io("the new policy file", e))?;
        out.write_all(text)
            .and_then(|()| out.sync_all())
            .map_err(|e| io("the new policy file", e))?;
    }
    std::fs::rename(&temp, file).map_err(|e| io("the policy file", e))?;
    if let Ok(parent) = std::fs::File::open(dir) {
        let _ = parent.sync_all();
    }
    Ok(())
}

/// Writes the new policy beside its file and renames it over, then puts it in force.
fn write_policy(user: &UserState, pending: &Pending) -> Result<(), String> {
    let policy = Policy::parse(&pending.text).map_err(|e| format!("the policy is refused: {e}"))?;
    let file = user
        .file
        .lock()
        .expect("file is not poisoned")
        .clone()
        .ok_or_else(|| "no policy file is known for this user".to_owned())?;
    write_file(&file, &pending.text)?;
    if let Some(decision) = user
        .decision
        .lock()
        .expect("decision is not poisoned")
        .as_ref()
    {
        decision.replace_policy(policy);
        decision.set_text(pending.text.clone(), pending.hash);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;
    use crypthix_fs::decision::{Caller, Decision, Operation, Verdict};
    use crypthix_hardening::bpf::exec_check::NS_PER_TICK;
    use crypthix_hardening::bpf::layout::ExecRecord;
    use crypthix_hardening::bpf::telemetry::ProgramRates;
    use crypthix_policy::prompts::TreeMember;
    use crypthix_policy::rules::NormalPath;

    #[test]
    fn only_the_installed_crypthix_with_a_terminal_of_the_same_user_may_answer() {
        // R-51, M-26, T-04.
        let ok = |pid, user, tty, path: &[u8], protected, untrusted| {
            is_approver(pid, 1000, user, tty, path, protected, untrusted)
        };
        let cli: &[u8] = b"/usr/bin/crypthix";
        assert!(ok(7, 1000, true, cli, true, false));
        assert!(!ok(0, 1000, true, cli, true, false), "no process behind it");
        assert!(!ok(7, 1001, true, cli, true, false), "another user");
        assert!(!ok(7, 0, true, cli, true, false), "root is not the user");
        assert!(!ok(7, 1000, false, cli, true, false), "no terminal");
        assert!(
            !ok(7, 1000, true, cli, true, true),
            "a launch that steers it"
        );
        assert!(
            !ok(7, 1000, true, b"/home/u/.cache/crypthix", false, false),
            "a program the user can write, under the right name"
        );
        // An unknown name, an interpreter, an editor and a browser, each even in a system folder.
        for path in [
            &b"/usr/bin/claude"[..],
            b"/usr/bin/python3",
            b"/usr/bin/code",
            b"/usr/bin/firefox",
            b"/home/u/.cache/q",
            b"/tmp/crypthix-not",
        ] {
            assert!(!ok(7, 1000, true, path, true, false), "{path:?}");
        }
    }

    #[test]
    fn the_guard_takes_a_set_of_hashes_per_user_and_reports_counts_only() {
        let admin = Admin::new(Box::new(Fixed::of(Ok([1; 32]), Vec::new(), Vec::new())));
        let set = |uid, hashes: Vec<[u8; 32]>| admin.handle(&AdminAsk::GuardSet { uid, hashes });
        assert_eq!(set(1, vec![[1; 32], [2; 32]]), AdminReply::Done);
        let status = |uid| match admin.handle(&AdminAsk::GuardStatus { uid }) {
            AdminReply::Summaries(list) => list,
            other => panic!("{other:?}"),
        };
        let mut want = Vec::new();
        want.extend_from_slice(&2_u64.to_be_bytes());
        want.extend_from_slice(&[0; 24]);
        assert_eq!(status(1), vec![want]);
        // Another user's guard is its own.
        assert_eq!(status(2)[0][..8], 0_u64.to_be_bytes());
        // A new set replaces the old.
        assert_eq!(set(1, Vec::new()), AdminReply::Done);
        assert_eq!(status(1)[0][..8], 0_u64.to_be_bytes());
    }

    #[test]
    fn an_api_touch_of_a_canary_counts_for_the_program_that_made_it_and_an_unknown_one_still_alerts()
     {
        let alerts = |admin: &Admin| -> Vec<u8> {
            admin
                .user(1)
                .prompts
                .take_summaries_at(u64::MAX / 2)
                .iter()
                .map(|s| s.operation)
                .filter(|op| (10..crypthix_log::OP_RESPONSE_THROTTLE).contains(op))
                .collect()
        };
        let watching = || {
            let admin = Admin::new(Box::new(Fixed::of(Ok([1; 32]), Vec::new(), Vec::new())));
            let canary = [7_u8; 32];
            assert_eq!(
                admin.handle(&AdminAsk::GuardSet {
                    uid: 1,
                    hashes: vec![canary]
                }),
                AdminReply::Done
            );
            (admin, canary)
        };
        let touch = |admin: &Admin, pid, start_ticks, path, touch| {
            admin.guard_api(1, pid, start_ticks, &path, touch);
        };
        // A get of a canary and a put over one are the signals of a read and a change.
        let (admin, canary) = watching();
        touch(&admin, 5, 0, canary, ApiTouch::Get);
        touch(&admin, 5, 0, [8; 32], ApiTouch::Get);
        assert_eq!(alerts(&admin), [10]);
        assert_eq!(admin.user(1).prompts.guard_status().programs, 1);
        let (admin, canary) = watching();
        touch(&admin, 5, 0, canary, ApiTouch::Put);
        assert_eq!(alerts(&admin), [11]);
        // A process that cannot be read (it exited first) is an unknown program, and the touch
        // of a canary is not lost; so is a process whose start time is not the one the front saw
        // (a reused process ID is no other program's touch).
        for (pid, start_ticks) in [(0, 0), (5, 99)] {
            let (admin, canary) = watching();
            touch(&admin, pid, start_ticks, canary, ApiTouch::Get);
            assert_eq!(alerts(&admin), [10], "pid {pid} start {start_ticks}");
        }
    }

    #[test]
    fn the_limits_of_the_exceptions_agree_in_every_crate_that_holds_one() {
        let held = crypthix_guard::guard::MAX_EXCEPTIONS;
        assert_eq!(held, crypthix_log::MAX_EXCEPTIONS);
        assert_eq!(held, crypthix_api::admin_channel::MAX_GUARD_HASHES);
    }

    #[test]
    fn learning_state_is_pushed_per_user_and_read_back_as_four_numbers() {
        let admin = Admin::new(Box::new(Fixed::of(Ok([1; 32]), Vec::new(), Vec::new())));
        let learning = |uid| match admin.handle(&AdminAsk::GuardLearning { uid }) {
            AdminReply::Summaries(list) => list,
            other => panic!("{other:?}"),
        };
        // A guard no one has told about learning starts in learning mode, with no start.
        assert_eq!(learning(1)[0][..8], 0_u64.to_be_bytes());
        assert_eq!(learning(1)[0][8..16], 1_u64.to_be_bytes());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| d.as_secs());
        let told = admin.handle(&AdminAsk::GuardState {
            uid: 1,
            started: now,
            exceptions: vec![[4; 32]],
        });
        assert_eq!(told, AdminReply::Done);
        let line = &learning(1)[0];
        assert_eq!(line.len(), 32);
        assert_eq!(line[..8], now.to_be_bytes(), "started");
        assert_eq!(line[8..16], 1_u64.to_be_bytes(), "learning");
        assert_eq!(line[24..], 1_u64.to_be_bytes(), "exceptions");
        // A week and a second later it is over.
        let old = admin.handle(&AdminAsk::GuardState {
            uid: 1,
            started: now.saturating_sub(7 * 86_400 + 1),
            exceptions: Vec::new(),
        });
        assert_eq!(old, AdminReply::Done);
        assert_eq!(learning(1)[0][8..16], 0_u64.to_be_bytes());
        // Another user's guard is its own.
        assert_eq!(learning(2)[0][..8], 0_u64.to_be_bytes());
    }

    fn taint_for(rig: &Rig, projects: u8) {
        for n in 0..projects {
            rig.admin.user(rig.uid).prompts.agent_access(
                "claude-code",
                crypthix_policy::agent::FeedEntry {
                    at: 7,
                    operation: 6,
                    allowed: true,
                    path: vec![b'a' + n],
                    program: b"cat".to_vec(),
                },
                Some(&NormalPath::parse(&[b'p', b'/', b'a' + n, b'/', b'f']).expect("path")),
            );
        }
    }

    #[test]
    fn a_new_taint_is_handed_to_the_key_holder_once_as_a_taint_record() {
        let rig = rig("taint-news", Ok([1; 32]));
        taint_for(&rig, 2);
        let AdminReply::Summaries(list) = rig.admin.handle(&AdminAsk::Taint { uid: rig.uid })
        else {
            panic!("a list");
        };
        assert_eq!(list.len(), 1);
        let record = crypthix_log::AdminRecord::decode(&list[0]).expect("a record");
        assert_eq!(record.action, crypthix_log::ProtectedAction::AgentTaint);
        assert_eq!(record.taint.expect("a set").projects.len(), 2);
        assert_eq!(record.approver_uid, rig.uid);
        let AdminReply::Summaries(again) = rig.admin.handle(&AdminAsk::Taint { uid: rig.uid })
        else {
            panic!("a list");
        };
        assert_eq!(again.len(), 0, "once");
    }

    #[test]
    fn a_restored_set_taints_without_news_and_only_a_taint_or_review_record_restores() {
        let first = rig("taint-restore", Ok([1; 32]));
        taint_for(&first, 1);
        let AdminReply::Summaries(list) = first.admin.handle(&AdminAsk::Taint { uid: first.uid })
        else {
            panic!("a list");
        };
        let other = rig("taint-restore-2", Ok([1; 32]));
        // A write that is not in the log yet is not lost to a restore: the restore adds to the
        // set and the unwritten project goes to the log with the next flush (M-24).
        taint_for(&other, 2);
        let restored = other.admin.handle(&AdminAsk::Restore {
            uid: other.uid,
            set: list[0].clone(),
        });
        assert_eq!(restored, AdminReply::Done);
        let prompts = &other.admin.user(other.uid).prompts;
        let path = NormalPath::parse(b"p/a/.env").expect("path");
        assert!(prompts.tainted_changes(&path).is_some());
        assert!(
            prompts
                .tainted_changes(&NormalPath::parse(b"p/b/.env").expect("path"))
                .is_some()
        );
        let unsaved = prompts
            .take_unsaved_taint()
            .expect("the unwritten project is queued");
        assert_eq!(unsaved.projects.len(), 2);
        // A restore that brings nothing new leaves nothing to write.
        let third = rig("taint-restore-3", Ok([1; 32]));
        let _ = third.admin.handle(&AdminAsk::Restore {
            uid: third.uid,
            set: list[0].clone(),
        });
        let held = &third.admin.user(third.uid).prompts;
        assert!(held.tainted_changes(&path).is_some());
        assert!(held.take_unsaved_taint().is_none());
        // Bytes that are no record, and a record of another action, are refused.
        for set in [vec![1, 2, 3], {
            let mut record = crypthix_log::AdminRecord::decode(&list[0]).expect("record");
            record.action = crypthix_log::ProtectedAction::PolicyTighten;
            record.taint = None;
            record.encode().expect("encodes")
        }] {
            assert!(matches!(
                other.admin.handle(&AdminAsk::Restore {
                    uid: other.uid,
                    set
                }),
                AdminReply::Refused(_)
            ));
        }
    }

    #[test]
    fn a_review_is_checked_for_who_asks_and_only_the_commit_clears_the_taint() {
        let rig = rig("taint-review", Ok([1; 32]));
        taint_for(&rig, 1);
        let prompts = &rig.admin.user(rig.uid).prompts;
        let path = NormalPath::parse(b"p/a/.env").expect("path");
        let review = |pid, commit, writes| {
            rig.admin.handle(&AdminAsk::Review {
                uid: rig.uid,
                approver_pid: pid,
                commit,
                writes,
            })
        };
        let counted = |reply: AdminReply| {
            let AdminReply::Summaries(list) = reply else {
                panic!("a count");
            };
            u64::from_be_bytes(list[0][..8].try_into().expect("eight bytes"))
        };
        // The process that is no approver is refused, and the taint stays.
        assert!(matches!(review(0, true, 0), AdminReply::Refused(_)));
        assert!(prompts.tainted_changes(&path).is_some());
        let seen = counted(review(4242, false, 0));
        assert_eq!(seen, 1, "one write so far");
        assert!(
            prompts.tainted_changes(&path).is_some(),
            "a check clears nothing"
        );
        assert_eq!(review(4242, true, seen), AdminReply::Done);
        assert!(prompts.tainted_changes(&path).is_none());
    }

    #[test]
    fn a_review_does_not_clear_what_the_agent_wrote_while_it_waited() {
        let rig = rig("taint-race", Ok([1; 32]));
        taint_for(&rig, 1);
        let prompts = &rig.admin.user(rig.uid).prompts;
        let ask = |commit, writes| {
            rig.admin.handle(&AdminAsk::Review {
                uid: rig.uid,
                approver_pid: 4242,
                commit,
                writes,
            })
        };
        let AdminReply::Summaries(list) = ask(false, 0) else {
            panic!("a count");
        };
        let seen = u64::from_be_bytes(list[0][..8].try_into().expect("eight bytes"));
        // The presence dialog is open and the agent writes in a project of its own choosing.
        prompts.agent_access(
            "claude-code",
            crypthix_policy::agent::FeedEntry {
                at: 8,
                operation: 6,
                allowed: true,
                path: b"n".to_vec(),
                program: b"cat".to_vec(),
            },
            Some(&NormalPath::parse(b"new/proj/f").expect("path")),
        );
        let _ = prompts.take_unsaved_taint();
        assert_eq!(
            ask(true, seen),
            AdminReply::Refused(CHANGED_DURING_REVIEW.to_owned())
        );
        let still = |p: &str| {
            prompts
                .tainted_changes(&NormalPath::parse(p.as_bytes()).expect("path"))
                .is_some()
        };
        assert!(
            still("p/a/.env") && still("new/proj/.env"),
            "nothing was cleared"
        );
        let queued = prompts.take_unsaved_taint().expect("the log must catch up");
        assert_eq!(queued.projects.len(), 2, "after the review's empty set");
        // Looked at again, the review clears it all.
        let AdminReply::Summaries(list) = ask(false, 0) else {
            panic!("a count");
        };
        let seen = u64::from_be_bytes(list[0][..8].try_into().expect("eight bytes"));
        assert_eq!(ask(true, seen), AdminReply::Done);
        assert!(!still("p/a/.env") && !still("new/proj/.env"));
    }

    #[test]
    fn a_process_in_an_agents_tree_cannot_review() {
        let rig = rig("taint-agent-review", Ok([1; 32]));
        taint_for(&rig, 1);
        let reply = rig.admin.handle(&AdminAsk::Review {
            uid: rig.uid,
            approver_pid: IN_AGENT_TREE,
            commit: false,
            writes: 0,
        });
        assert_eq!(reply, AdminReply::Refused(NOT_AN_APPROVER.to_owned()));
        let reply = rig.admin.handle(&AdminAsk::Review {
            uid: rig.uid,
            approver_pid: IN_AGENT_TREE,
            commit: true,
            writes: 1,
        });
        assert_eq!(reply, AdminReply::Refused(NOT_AN_APPROVER.to_owned()));
        let path = NormalPath::parse(b"p/a/.env").expect("path");
        assert!(
            rig.admin
                .user(rig.uid)
                .prompts
                .tainted_changes(&path)
                .is_some()
        );
    }

    #[test]
    fn the_feed_lists_the_agents_and_the_last_accesses_of_one() {
        let rig = rig("agent-feed", Ok([1; 32]));
        taint_for(&rig, 3);
        let ask = |agent: &str| {
            let AdminReply::Summaries(list) = rig.admin.handle(&AdminAsk::Feed {
                uid: rig.uid,
                agent: agent.to_owned(),
            }) else {
                panic!("a list");
            };
            list
        };
        assert_eq!(ask(""), [b"claude-code".to_vec()]);
        let lines = ask("claude-code");
        assert_eq!(lines.len(), 3);
        assert_eq!(&lines[0][..8], &7_u64.to_be_bytes());
        assert_eq!(&lines[0][8..10], &[6, 1]);
        // The program that asked (its name's length, then the name), then the path.
        assert_eq!(&lines[0][10..14], b"\x03cat");
        assert_eq!(&lines[0][14..], b"a");
        assert_eq!(ask("codex").len(), 0);
    }

    /// A process that the launcher's control group puts in an agent's tree.
    const IN_AGENT_TREE: u32 = 777;

    /// A control group file system of three directories: `-1` is the user's with inode 7, `-2`
    /// is another user's with inode 7, `-3` is the user's with inode 8 (a reused name), the rest
    /// do not exist.
    static FOUR_GONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    fn fake_dir(path: &str) -> Option<(u64, u32)> {
        let mine = rustix::process::geteuid().as_raw();
        if path.ends_with("-1.scope") {
            Some((7, mine))
        } else if path.ends_with("-2.scope") {
            Some((7, mine.wrapping_add(1)))
        } else if path.ends_with("-3.scope") {
            Some((8, mine))
        } else if path.ends_with("-4.scope") && !FOUR_GONE.load(std::sync::atomic::Ordering::SeqCst)
        {
            Some((9, mine))
        } else {
            None
        }
    }

    fn scope_ask(rig: &Rig, pid: u32, cgroup: &str, id: u64) -> AdminReply {
        rig.admin.handle(&AdminAsk::RegisterScope {
            uid: rig.uid,
            approver_pid: pid,
            cgroup: cgroup.as_bytes().to_vec(),
            id,
        })
    }

    fn registered(rig: &Rig, cgroup: &str, id: u64) -> bool {
        registered_under(rig, cgroup, id, 4242)
    }

    /// Whether a process that has `launcher` among its parents is vouched for.
    fn registered_under(rig: &Rig, cgroup: &str, id: u64, launcher: u32) -> bool {
        let mut evidence = crypthix_policy::identity::AgentEvidence {
            cgroup: Some(cgroup.to_owned()),
            scopes: vec![crypthix_policy::identity::LauncherScope {
                path: cgroup.to_owned(),
                id: Some(id),
            }],
            ..Default::default()
        };
        rig.admin
            .user(rig.uid)
            .prompts
            .scopes
            .vouch(&mut evidence, &[(launcher, 1)]);
        evidence.registered
    }

    const GOOD: &str = "/app.slice/crypthix-agent-codex-1.scope";

    #[test]
    fn a_scope_is_registered_only_from_the_installed_command_line_outside_every_agent_tree() {
        let mut rig = rig("scope-sender", Ok([1; 32]));
        rig.admin = Admin::with_scope_dir(
            Box::new(Fixed::of(Ok([1; 32]), Vec::new(), Vec::new())),
            fake_dir,
        );
        let user = rig.admin.user(rig.uid);
        user.register(Arc::clone(&rig.decision), rig.file.clone());
        // A process that is no approver (pid 0 in the fixture): refused, nothing registered.
        assert_eq!(
            scope_ask(&rig, 0, GOOD, 7),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
        assert!(!registered(&rig, GOOD, 7));
        // An approver inside an agent's tree (it would grant itself code): refused.
        assert_eq!(
            scope_ask(&rig, IN_AGENT_TREE, GOOD, 7),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
        assert!(!registered(&rig, GOOD, 7));
        // The installed command line: registered.
        assert_eq!(scope_ask(&rig, 4242, GOOD, 7), AdminReply::Done);
        assert!(registered(&rig, GOOD, 7));
        // The grant is to the launch that registered it: a process that only joined the scope
        // has no such parent (R-80).
        assert!(!registered_under(&rig, GOOD, 7, 4243));
    }

    #[test]
    fn a_scope_that_is_not_the_users_or_not_as_claimed_is_refused() {
        let mut rig = rig("scope-claim", Ok([1; 32]));
        rig.admin = Admin::with_scope_dir(
            Box::new(Fixed::of(Ok([1; 32]), Vec::new(), Vec::new())),
            fake_dir,
        );
        let refused =
            |reply: AdminReply| assert_eq!(reply, AdminReply::Refused(NOT_A_SCOPE.to_owned()));
        // Another inode than the directory has, another user's directory, no such directory.
        refused(scope_ask(&rig, 4242, GOOD, 9));
        refused(scope_ask(
            &rig,
            4242,
            "/app.slice/crypthix-agent-codex-2.scope",
            7,
        ));
        refused(scope_ask(
            &rig,
            4242,
            "/app.slice/crypthix-agent-codex-9.scope",
            7,
        ));
        // A path that is no launcher scope, a link out of the tree, and bytes that are not text.
        refused(scope_ask(&rig, 4242, "/app.slice/other-1.scope", 7));
        refused(scope_ask(
            &rig,
            4242,
            "/app.slice/../crypthix-agent-codex-1.scope",
            7,
        ));
        assert_eq!(
            rig.admin.handle(&AdminAsk::RegisterScope {
                uid: rig.uid,
                approver_pid: 4242,
                cgroup: vec![0xff, 0xfe],
                id: 7
            }),
            AdminReply::Refused(NOT_A_SCOPE.to_owned())
        );
        assert!(!registered(&rig, GOOD, 7));
    }

    #[test]
    fn an_inode_reused_by_another_scope_is_not_trusted() {
        let mut rig = rig("scope-reuse", Ok([1; 32]));
        rig.admin = Admin::with_scope_dir(
            Box::new(Fixed::of(Ok([1; 32]), Vec::new(), Vec::new())),
            fake_dir,
        );
        assert_eq!(scope_ask(&rig, 4242, GOOD, 7), AdminReply::Done);
        assert!(registered(&rig, GOOD, 7));
        // The scope ends; the next registration (of another scope) forgets it, and a scope that
        // appears later under the same name with another inode is not the registered one.
        let other = "/app.slice/crypthix-agent-codex-3.scope";
        assert_eq!(scope_ask(&rig, 4242, other, 8), AdminReply::Done);
        assert!(registered(&rig, other, 8));
        assert!(!registered(&rig, other, 7), "same name, another inode");
        assert!(registered(&rig, GOOD, 7), "a live scope stays");
        // A scope whose directory is gone is forgotten at the next registration.
        let gone = "/app.slice/crypthix-agent-codex-4.scope";
        assert_eq!(scope_ask(&rig, 4242, gone, 9), AdminReply::Done);
        assert!(registered(&rig, gone, 9));
        FOUR_GONE.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(scope_ask(&rig, 4242, other, 8), AdminReply::Done);
        assert!(!registered(&rig, gone, 9), "an ended scope is forgotten");
    }

    /// An answer for every process but 0, with the given parents; the processes with the IDs of
    /// the third field are long-lived shared parents. `keep` is the set of programs an emergency
    /// spares and `above` the programs above the approver, as `(pid, program)`.
    struct Fixed {
        answer: Result<[u8; 32], String>,
        family: Vec<Member>,
        long_lived: Vec<u32>,
        keep: Vec<[u8; 32]>,
        above: Vec<(u32, [u8; 32])>,
        /// What the helper's record says of a process, by its ID; none says missing.
        records: Vec<(u32, RecordVerdict)>,
    }

    impl Fixed {
        fn of(answer: Result<[u8; 32], String>, family: Vec<Member>, long_lived: Vec<u32>) -> Self {
            Self {
                answer,
                family,
                long_lived,
                keep: Vec::new(),
                above: Vec::new(),
                records: Vec::new(),
            }
        }
    }

    impl Approvers for Fixed {
        fn resolve(&self, pid: u32, uid: u32) -> Option<ProcessIdentity> {
            self.check(pid, uid).ok().map(|approver| approver.identity)
        }

        fn check(&self, pid: u32, _: u32) -> Result<Approver, String> {
            if pid == 0 {
                return Err(NOT_AN_APPROVER.to_owned());
            }
            self.answer.clone().map(|program| {
                let mut identity = ProcessIdentity::new(
                    crypthix_policy::identity::ProgramId::new(
                        crypthix_policy::identity::FileId::new(1, 1),
                        ExeHash::from_bytes(program),
                    ),
                    b"/usr/bin/crypthix".to_vec(),
                );
                identity.pid = pid;
                if let Some((_, verdict)) = self.records.iter().find(|(id, _)| *id == pid) {
                    identity.exec_record = *verdict;
                }
                identity.ancestors = self
                    .above
                    .iter()
                    .map(|(pid, program)| {
                        crypthix_policy::identity::Ancestor::new(
                            *pid,
                            1,
                            crypthix_policy::identity::ProgramId::new(
                                crypthix_policy::identity::FileId::new(1, 2),
                                ExeHash::from_bytes(*program),
                            ),
                            b"/usr/bin/bash".to_vec(),
                        )
                    })
                    .collect();
                if pid == IN_AGENT_TREE {
                    identity.evidence.cgroup =
                        Some("/app.slice/crypthix-agent-claude-code-1a2b.scope".to_owned());
                }
                Approver {
                    program,
                    family: self.family.clone(),
                    identity,
                }
            })
        }

        fn long_lived(&self, pid: u32, _: u64) -> bool {
            self.long_lived.contains(&pid)
        }

        fn protected(&self) -> Vec<[u8; 32]> {
            self.keep.clone()
        }
    }

    fn me() -> Caller {
        Caller {
            pid: std::process::id(),
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        }
    }

    struct Rig {
        admin: Admin,
        decision: Arc<PolicyDecision>,
        file: PathBuf,
        dir: PathBuf,
        uid: u32,
    }

    fn rig(name: &str, approver: Result<[u8; 32], String>) -> Rig {
        rig_with(name, approver, Vec::new(), Vec::new(), |_| true)
    }

    fn rig_with(
        name: &str,
        approver: Result<[u8; 32], String>,
        family: Vec<Member>,
        long_lived: Vec<u32>,
        kind_known: fn(&[u8]) -> bool,
    ) -> Rig {
        rig_around(name, Fixed::of(approver, family, long_lived), kind_known)
    }

    fn rig_around(name: &str, fixed: Fixed, kind_known: fn(&[u8]) -> bool) -> Rig {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!(
                "target/tmp-tests/admin-{name}-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let uid = me().uid;
        let admin = Admin::with_kind_check(Box::new(fixed), kind_known);
        let user = admin.user(uid);
        let decision = Arc::new(
            PolicyDecision::with_prompts(Policy::default(), Arc::clone(&user.prompts))
                .expect("resolver"),
        );
        let file = dir.join("config").join("policy.toml");
        user.register(Arc::clone(&decision), file.clone());
        Rig {
            admin,
            decision,
            file,
            dir,
            uid,
        }
    }

    #[test]
    fn a_leak_check_tells_of_an_unencrypted_swap_in_the_prompts_notice_once_per_unlock() {
        let mut rig = rig("leak", Err("no approver".to_owned()));
        let root = rig.dir.join("leakroot");
        std::fs::create_dir_all(root.join("proc")).expect("proc");
        std::fs::write(
            root.join("proc/swaps"),
            "Filename Type Size Used Priority\n/dev/sda2 partition 100 0 -2\n",
        )
        .expect("swaps");
        rig.admin.set_leak_root(root.clone());
        let notice = |rig: &Rig| match rig.admin.handle(&AdminAsk::List { uid: rig.uid }) {
            AdminReply::Prompts { notice, .. } => notice,
            other => panic!("a list: {other:?}"),
        };
        assert!(!notice(&rig).contains("swap"), "nothing before an unlock");
        assert_eq!(
            rig.admin.handle(&AdminAsk::LeakCheck { uid: rig.uid }),
            AdminReply::Done
        );
        let shown = notice(&rig);
        assert!(
            shown.contains("swap is not encrypted") && shown.contains("/dev/sda2"),
            "{shown}"
        );
        assert_eq!(shown.matches("/dev/sda2").count(), 1, "{shown}");
        // An encrypted swap on the next unlock: the notice goes.
        std::fs::write(
            root.join("proc/swaps"),
            "Filename Type Size Used Priority\n/dev/zram0 partition 1 0 100\n",
        )
        .expect("swaps");
        let _ = rig.admin.handle(&AdminAsk::LeakCheck { uid: rig.uid });
        assert!(!notice(&rig).contains("swap"));
        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    impl Rig {
        fn ask_for(&self, path: &[u8]) -> u64 {
            assert_eq!(
                self.decision.decide_waiting(&me(), path, Operation::Read),
                Verdict::Ask
            );
            let AdminReply::Prompts { list, .. } =
                self.admin.handle(&AdminAsk::List { uid: self.uid })
            else {
                panic!("a list");
            };
            list.iter().find(|p| p.path == path).expect("the prompt").id
        }

        fn answer(&self, id: u64, answer: Answer) -> (AdminReply, AdminReply) {
            let prepared = self.admin.handle(&AdminAsk::Prepare {
                uid: self.uid,
                id,
                answer,
                approver_pid: 4242,
            });
            let committed = self.admin.handle(&AdminAsk::Commit {
                uid: self.uid,
                id,
                answer,
            });
            (prepared, committed)
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn once_allows_that_access_and_deny_refuses_it_and_neither_writes_a_policy() {
        let rig = rig("once", Ok([5; 32]));
        let first = rig.ask_for(b"one.txt");
        let (prepared, committed) = rig.answer(first, Answer::Once);
        let AdminReply::Prepared(p) = prepared else {
            panic!("prepared: {prepared:?}");
        };
        assert_eq!(p.approver_program, [5; 32]);
        assert_eq!(p.new_policy, [0; 32], "once changes no policy");
        assert_eq!(committed, AdminReply::Done);
        assert_eq!(
            rig.decision.decide(&me(), b"one.txt", Operation::Read),
            Verdict::Allow
        );
        let second = rig.ask_for(b"two.txt");
        assert_eq!(rig.answer(second, Answer::Deny).1, AdminReply::Done);
        assert_eq!(
            rig.decision.decide(&me(), b"two.txt", Operation::Read),
            Verdict::Deny
        );
        assert!(!rig.file.exists());
    }

    #[test]
    fn always_writes_a_rule_for_exactly_that_program_and_path_and_puts_it_in_force() {
        let rig = rig("always", Ok([5; 32]));
        let id = rig.ask_for(b"src/a.rs");
        let (prepared, committed) = rig.answer(id, Answer::Always);
        let AdminReply::Prepared(p) = prepared else {
            panic!("prepared: {prepared:?}");
        };
        assert_eq!(p.old_policy, [0; 32]);
        assert_ne!(p.new_policy, [0; 32]);
        assert_eq!(committed, AdminReply::Done);
        let text = std::fs::read(&rig.file).expect("written");
        assert_eq!(
            policy_hash(&text),
            p.new_policy,
            "the hash the log will hold"
        );
        assert_eq!(
            std::fs::metadata(&rig.file)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // In force at once, for that path and not for another.
        assert_eq!(
            rig.decision.decide(&me(), b"src/a.rs", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(
            rig.decision.decide(&me(), b"src/b.rs", Operation::Read),
            Verdict::Ask
        );
        assert_eq!(rig.decision.text(), (text, p.new_policy));
        // The next always answer builds on it.
        let next = rig.ask_for(b"src/b.rs");
        let (prepared, _) = rig.answer(next, Answer::Always);
        let AdminReply::Prepared(q) = prepared else {
            panic!("prepared");
        };
        assert_eq!(q.old_policy, p.new_policy);
    }

    #[test]
    fn nothing_is_written_until_the_commit_and_a_commit_needs_its_own_prepare() {
        let rig = rig("twophase", Ok([5; 32]));
        let id = rig.ask_for(b"x.txt");
        let prepared = rig.admin.handle(&AdminAsk::Prepare {
            uid: rig.uid,
            id,
            answer: Answer::Always,
            approver_pid: 7,
        });
        assert!(matches!(prepared, AdminReply::Prepared(_)));
        assert!(!rig.file.exists(), "prepare changes nothing");
        // A commit for another prompt, or with no prepare, is refused.
        assert!(matches!(
            rig.admin.handle(&AdminAsk::Commit {
                uid: rig.uid,
                id: id + 1,
                answer: Answer::Always
            }),
            AdminReply::Refused(_)
        ));
        assert!(!rig.file.exists());
        // A prepare for another answer drops the always one.
        let _ = rig.admin.handle(&AdminAsk::Prepare {
            uid: rig.uid,
            id,
            answer: Answer::Once,
            approver_pid: 7,
        });
        assert!(matches!(
            rig.admin.handle(&AdminAsk::Commit {
                uid: rig.uid,
                id,
                answer: Answer::Always
            }),
            AdminReply::Refused(_)
        ));
    }

    const MINE: &str =
        "[[agent]]\nname = \"mine\"\nmatch_ancestor = [\"mine\"]\nallow = [\"src/**\"]\n";

    fn propose(rig: &Rig, pid: u32, section: &str) -> AdminReply {
        rig.admin.handle(&AdminAsk::PreparePolicy {
            uid: rig.uid,
            approver_pid: pid,
            section: section.as_bytes().to_vec(),
        })
    }

    #[test]
    fn agent_tables_are_written_only_after_a_prepare_from_an_approver_and_a_commit() {
        // M-26, A14: the proposal is checked and hashed first; the file changes at the commit.
        let rig = rig("agentadd", Ok([5; 32]));
        let AdminReply::Prepared(p) = propose(&rig, 4242, MINE) else {
            panic!("prepared");
        };
        assert_eq!(p.approver_program, [5; 32]);
        assert_eq!(p.old_policy, [0; 32]);
        assert!(!rig.file.exists(), "prepare changes nothing");
        assert_eq!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Done
        );
        let text = std::fs::read(&rig.file).expect("written");
        assert_eq!(policy_hash(&text), p.new_policy);
        assert!(String::from_utf8_lossy(&text).ends_with(MINE));
        assert_eq!(rig.decision.text(), (text, p.new_policy));
        // The commit is spent, and the next proposal builds on the new text.
        assert!(matches!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Refused(_)
        ));
        let other = MINE.replace("mine", "other");
        let AdminReply::Prepared(q) = propose(&rig, 4242, &other) else {
            panic!("prepared");
        };
        assert_eq!(q.old_policy, p.new_policy);
    }

    #[test]
    fn agent_tables_from_an_editor_a_script_or_an_agent_tree_are_refused_and_change_nothing() {
        // M-26: the extension's process, or anything that is not the installed command line in
        // a terminal, is no approver; nor is a process in an agent's tree (T-121).
        let rig = rig("agentadd-refused", Err(NOT_AN_APPROVER.to_owned()));
        assert_eq!(
            propose(&rig, 4242, MINE),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
        assert!(matches!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Refused(_)
        ));
        assert!(!rig.file.exists());
        let tree = rig_with("agentadd-tree", Ok([5; 32]), Vec::new(), Vec::new(), |_| {
            true
        });
        assert_eq!(
            propose(&tree, IN_AGENT_TREE, MINE),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
        assert!(!tree.file.exists());
    }

    #[test]
    fn a_section_that_is_not_agent_tables_or_a_name_in_use_is_refused_and_a_commit_needs_a_prepare()
    {
        let rig = rig("agentadd-bad", Ok([5; 32]));
        for bad in ["", "[[rule]]\npath = \"a\"\n", "allow = [\"**\"]\n"] {
            assert!(
                matches!(propose(&rig, 4242, bad), AdminReply::Refused(_)),
                "{bad:?}"
            );
        }
        assert!(matches!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Refused(_)
        ));
        let _ = propose(&rig, 4242, MINE);
        let _ = rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid });
        assert!(
            matches!(propose(&rig, 4242, MINE), AdminReply::Refused(_)),
            "a name in use"
        );
        // A refused proposal drops one that was prepared.
        let other = MINE.replace("mine", "other");
        let _ = propose(&rig, 4242, &other);
        let _ = propose(&rig, 4242, "");
        assert!(matches!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Refused(_)
        ));
    }

    #[test]
    fn agent_tables_before_any_policy_was_loaded_are_refused_before_anything_can_be_logged() {
        // M-7, R-52: with no mount there is no policy file that is known, so a change the log
        // named could never be written and the next load would drop the user's rules.
        let admin = Admin::with_kind_check(
            Box::new(Fixed::of(Ok([5; 32]), Vec::new(), Vec::new())),
            |_| true,
        );
        let reply = admin.handle(&AdminAsk::PreparePolicy {
            uid: me().uid,
            approver_pid: 4242,
            section: MINE.as_bytes().to_vec(),
        });
        let AdminReply::Refused(why) = reply else {
            panic!("refused, not prepared");
        };
        assert!(why.contains("mount the vault first"), "{why}");
        assert!(matches!(
            admin.handle(&AdminAsk::CommitPolicy { uid: me().uid }),
            AdminReply::Refused(_)
        ));
    }

    #[test]
    fn a_proposal_the_policy_refuses_says_why_in_words() {
        let rig = rig("agentadd-words", Ok([5; 32]));
        let AdminReply::Refused(why) = propose(&rig, 4242, "[[agent]]\nname = \"Bad Name\"\n")
        else {
            panic!("refused");
        };
        assert!(!why.contains("Policy("), "{why}");
        assert!(why.contains("agent profile"), "{why}");
    }

    /// A rig whose policy holds two rules that an always answer wrote, and the hash it has.
    fn with_two_rules(name: &str, approver: Result<[u8; 32], String>) -> (Rig, [u8; 32]) {
        use crypthix_policy::identity::ExeHash;
        let rig = rig(name, approver);
        let hash = |byte: u8| ExeHash::from_hex(&format!("{byte:02x}").repeat(32)).expect("hex");
        let one = add_always_rule("", &hash(1), ProgramKind::Tool, b"src/a.rs", true).expect("one");
        let text =
            add_always_rule(&one, &hash(2), ProgramKind::Tool, b"src/b.rs", false).expect("two");
        let digest = policy_hash(text.as_bytes());
        rig.decision
            .replace_policy(Policy::parse(text.as_bytes()).expect("parses"));
        rig.decision.set_text(text.into_bytes(), digest);
        (rig, digest)
    }

    fn revoke(rig: &Rig, pid: u32, rule: u32, policy: [u8; 32]) -> AdminReply {
        rig.admin.handle(&AdminAsk::PrepareRevoke {
            uid: rig.uid,
            approver_pid: pid,
            rule,
            policy,
        })
    }

    #[test]
    fn the_rules_are_listed_with_the_hash_of_the_policy_they_are_numbered_in() {
        let (rig, digest) = with_two_rules("rules", Ok([5; 32]));
        let AdminReply::Summaries(list) = rig.admin.handle(&AdminAsk::Rules { uid: rig.uid })
        else {
            panic!("a list");
        };
        assert_eq!(list[0], digest.to_vec());
        assert_eq!(list.len(), 3);
        assert_eq!(&list[1][..4], &0_u32.to_be_bytes());
        let line = String::from_utf8_lossy(&list[2][4..]).into_owned();
        assert!(
            line.starts_with("src/b.rs for hash:0202020202020202"),
            "{line}"
        );
        assert!(String::from_utf8_lossy(&list[1][4..]).contains("(reads only)"));
        // Before any policy is loaded the list is empty and the hash is zero.
        let empty = Admin::with_kind_check(
            Box::new(Fixed::of(Ok([5; 32]), Vec::new(), Vec::new())),
            |_| true,
        );
        assert_eq!(
            empty.handle(&AdminAsk::Rules { uid: me().uid }),
            AdminReply::Summaries(vec![vec![0; 32]])
        );
    }

    #[test]
    fn a_revoke_is_written_only_after_a_prepare_for_the_policy_in_force_and_a_commit() {
        // A5, A14: a tightening, from an approver, for the policy the list was made from.
        let (rig, digest) = with_two_rules("revoke", Ok([5; 32]));
        let AdminReply::Prepared(p) = revoke(&rig, 4242, 0, digest) else {
            panic!("prepared");
        };
        assert_eq!(p.old_policy, digest);
        assert_ne!(p.new_policy, digest);
        assert!(!rig.file.exists(), "prepare changes nothing");
        assert_eq!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Done
        );
        let text = std::fs::read(&rig.file).expect("written");
        assert_eq!(policy_hash(&text), p.new_policy);
        let text = String::from_utf8(text).expect("text");
        assert!(!text.contains("src/a.rs") && text.contains("src/b.rs"));
        assert_eq!(rig.decision.text().1, p.new_policy);
        // The list is made again and the next revoke needs the new hash.
        assert!(matches!(
            revoke(&rig, 4242, 0, digest),
            AdminReply::Refused(why) if why.contains("list the approvals again")
        ));
    }

    #[test]
    fn a_committed_revoke_and_a_committed_always_answer_each_drop_the_cached_answers() {
        // M-107: what the cache kept was worked out under the policy that is gone.
        let (rig, digest) = with_two_rules("revoke-cache", Ok([5; 32]));
        assert_eq!(
            rig.decision.decide(&me(), b".env", Operation::Read),
            Verdict::Deny
        );
        assert_eq!(rig.decision.cache_stats().entries, 1);
        let AdminReply::Prepared(_) = revoke(&rig, 4242, 0, digest) else {
            panic!("prepared");
        };
        assert_eq!(
            rig.decision.cache_stats().entries,
            1,
            "a prepare changes nothing"
        );
        assert_eq!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Done
        );
        assert_eq!(rig.decision.cache_stats().entries, 0, "the revoke");
        // The answer after it is the new policy's, worked out afresh.
        let misses = rig.decision.cache_stats().misses;
        assert_eq!(
            rig.decision.decide(&me(), b".env", Operation::Read),
            Verdict::Deny
        );
        assert_eq!(rig.decision.cache_stats().misses, misses + 1);
        assert_eq!(rig.decision.cache_stats().entries, 1);
        let id = rig.ask_for(b"always.txt");
        let (_, committed) = rig.answer(id, Answer::Always);
        assert_eq!(committed, AdminReply::Done);
        assert_eq!(rig.decision.cache_stats().entries, 0, "the always answer");
    }

    #[test]
    fn a_revoke_from_a_non_approver_for_a_missing_rule_or_before_a_policy_is_refused_and_changes_nothing()
     {
        let (rig, digest) = with_two_rules("revoke-refused", Ok([5; 32]));
        assert_eq!(
            revoke(&rig, 4242, 2, digest),
            AdminReply::Refused("there is no standing approval of that number".to_owned())
        );
        assert!(matches!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Refused(_)
        ));
        let (other, other_digest) =
            with_two_rules("revoke-editor", Err(NOT_AN_APPROVER.to_owned()));
        assert_eq!(
            revoke(&other, 4242, 0, other_digest),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
        let tree = rig_with("revoke-tree", Ok([5; 32]), Vec::new(), Vec::new(), |_| true);
        assert!(matches!(
            revoke(&tree, IN_AGENT_TREE, 0, [0; 32]),
            AdminReply::Refused(_)
        ));
        assert!(!other.file.exists() && !tree.file.exists() && !rig.file.exists());
        let bare = Admin::with_kind_check(
            Box::new(Fixed::of(Ok([5; 32]), Vec::new(), Vec::new())),
            |_| true,
        );
        let AdminReply::Refused(why) = bare.handle(&AdminAsk::PrepareRevoke {
            uid: me().uid,
            approver_pid: 4242,
            rule: 0,
            policy: [0; 32],
        }) else {
            panic!("refused");
        };
        assert!(why.contains("mount the vault first"), "{why}");
    }

    #[test]
    fn a_prepared_answer_to_a_prompt_and_a_prepared_policy_do_not_commit_each_other() {
        let rig = rig("agentadd-cross", Ok([5; 32]));
        let id = rig.ask_for(b"x.txt");
        let _ = propose(&rig, 4242, MINE);
        assert!(matches!(
            rig.admin.handle(&AdminAsk::Commit {
                uid: rig.uid,
                id,
                answer: Answer::Always
            }),
            AdminReply::Refused(_)
        ));
        let _ = rig.admin.handle(&AdminAsk::Prepare {
            uid: rig.uid,
            id,
            answer: Answer::Always,
            approver_pid: 4242,
        });
        assert!(matches!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Refused(_)
        ));
    }

    #[test]
    fn an_answer_from_what_is_not_an_approver_is_refused_before_anything_is_looked_at() {
        let rig = rig("approver", Err(NOT_AN_APPROVER.to_owned()));
        let id = rig.ask_for(b"x.txt");
        for answer in [Answer::Once, Answer::Always, Answer::Deny] {
            let reply = rig.admin.handle(&AdminAsk::Prepare {
                uid: rig.uid,
                id,
                answer,
                approver_pid: 31,
            });
            assert_eq!(reply, AdminReply::Refused(NOT_AN_APPROVER.to_owned()));
        }
        // No process behind the request is no approver either.
        let reply = rig.admin.handle(&AdminAsk::Prepare {
            uid: rig.uid,
            id,
            answer: Answer::Once,
            approver_pid: 0,
        });
        assert_eq!(reply, AdminReply::Refused(NOT_AN_APPROVER.to_owned()));
        assert_eq!(
            rig.decision.decide(&me(), b"x.txt", Operation::Read),
            Verdict::Ask,
            "the prompt is still open"
        );
    }

    #[test]
    fn a_prompt_of_another_user_or_one_that_is_gone_is_not_there() {
        let rig = rig("other", Ok([5; 32]));
        let id = rig.ask_for(b"x.txt");
        let other = rig.admin.handle(&AdminAsk::Prepare {
            uid: rig.uid.wrapping_add(1),
            id,
            answer: Answer::Once,
            approver_pid: 7,
        });
        assert_eq!(other, AdminReply::Refused("no such prompt".to_owned()));
        assert_eq!(rig.answer(id, Answer::Once).1, AdminReply::Done);
        let again = rig.answer(id, Answer::Once);
        assert_eq!(again.0, AdminReply::Refused("no such prompt".to_owned()));
        assert!(matches!(again.1, AdminReply::Refused(_)));
    }

    #[test]
    fn a_path_a_rule_could_widen_gets_no_always_answer() {
        let rig = rig("glob", Ok([5; 32]));
        let id = rig.ask_for(b"a*b.txt");
        let (prepared, committed) = rig.answer(id, Answer::Always);
        assert!(matches!(prepared, AdminReply::Refused(_)), "{prepared:?}");
        assert!(matches!(committed, AdminReply::Refused(_)));
        assert!(!rig.file.exists());
    }

    fn member(pid: u32, start_ticks: u64) -> Member {
        Member { pid, start_ticks }
    }

    /// A prompt of process 500 (started at tick 50) whose parent is 400 (40) and whose
    /// grandparent is 300 (30); the answerer is process 600 with the given family.
    fn tree_prompt(rig: &Rig) -> u64 {
        let user = rig.admin.user(rig.uid);
        let subject = Subject {
            uid: rig.uid,
            pid: 500,
            start_ticks: 50,
            program: [8; 32],
            exe_path: b"/usr/bin/cat".to_vec(),
            tree: vec![
                TreeMember {
                    program: [9; 32],
                    pid: 400,
                    start_ticks: 40,
                },
                TreeMember {
                    program: [10; 32],
                    pid: 300,
                    start_ticks: 30,
                },
            ],
            path: b"t.txt".to_vec(),
            operation: 5,
            changed: Vec::new(),
        };
        user.prompts.queue.request(&subject, user.prompts.now_ms());
        let AdminReply::Prompts { list, .. } = rig.admin.handle(&AdminAsk::List { uid: rig.uid })
        else {
            panic!("a list");
        };
        list.iter().find(|p| p.path == b"t.txt").expect("prompt").id
    }

    fn prepare_for(rig: &Rig, id: u64) -> AdminReply {
        rig.admin.handle(&AdminAsk::Prepare {
            uid: rig.uid,
            id,
            answer: Answer::Once,
            approver_pid: 600,
        })
    }

    #[test]
    fn the_program_that_waits_or_started_the_answer_cannot_answer_its_own_prompt() {
        // R-51: the subject's process is among the answerer's own and its parents.
        // The waiting process itself, a parent of the answerer: refused, even with a pid that
        // the answerer shares only as long-lived (the process that waits is never excused).
        let rig = rig_with(
            "family",
            Ok([5; 32]),
            vec![member(600, 60), member(500, 50)],
            vec![500],
            |_| true,
        );
        let id = tree_prompt(&rig);
        assert_eq!(
            prepare_for(&rig, id),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
    }

    #[test]
    fn a_sibling_a_parent_or_a_cousin_of_the_waiting_process_cannot_answer_for_it() {
        // F-115, R-51: the answerer shares a process of the waiting program's tree.
        for (name, family) in [
            // A child of the waiting process's parent: its sibling.
            ("sibling", vec![member(600, 60), member(400, 40)]),
            // The waiting process's own parent runs the answer.
            ("parent", vec![member(400, 40)]),
            // A descendant of the grandparent through another branch.
            (
                "cousin",
                vec![member(600, 60), member(550, 55), member(300, 30)],
            ),
        ] {
            let rig = rig_with(name, Ok([5; 32]), family, Vec::new(), |_| true);
            let id = tree_prompt(&rig);
            assert_eq!(
                prepare_for(&rig, id),
                AdminReply::Refused(NOT_AN_APPROVER.to_owned()),
                "{name}"
            );
        }
    }

    #[test]
    fn a_child_of_the_waiting_process_cannot_answer_for_it() {
        let rig = rig_with(
            "child",
            Ok([5; 32]),
            vec![member(600, 60), member(500, 50), member(400, 40)],
            Vec::new(),
            |_| true,
        );
        let id = tree_prompt(&rig);
        assert_eq!(
            prepare_for(&rig, id),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
    }

    #[test]
    fn a_shared_long_lived_parent_or_a_reused_process_id_is_no_reason_to_refuse() {
        // The user's service manager above both terminals is shared by every program.
        let rig = rig_with(
            "shared",
            Ok([5; 32]),
            vec![member(600, 60), member(300, 30)],
            vec![300],
            |_| true,
        );
        let id = tree_prompt(&rig);
        assert!(matches!(prepare_for(&rig, id), AdminReply::Prepared(_)));
        // The same process ID with another start time is another process.
        let rig = rig_with(
            "reused",
            Ok([5; 32]),
            vec![member(600, 60), member(400, 41)],
            Vec::new(),
            |_| true,
        );
        let id = tree_prompt(&rig);
        assert!(matches!(prepare_for(&rig, id), AdminReply::Prepared(_)));
    }

    #[test]
    fn only_the_first_process_or_a_protected_native_tool_is_a_long_lived_parent() {
        let approvers = ProcApprovers::new().expect("resolver");
        assert!(approvers.long_lived(1, 1));
        assert!(!approvers.long_lived(1, 0), "no start time, no proof");
        // This test process is a program of the user's build folder, not a protected tool, and a
        // process that is gone or has another start time is not one either.
        assert!(!approvers.long_lived(std::process::id(), 1));
        assert!(!approvers.long_lived(u32::MAX, 1));
    }

    #[test]
    fn an_always_answer_for_a_program_of_an_unknown_name_and_place_is_refused() {
        // T-04, M-25: its kind would be written by its name. Once is still possible.
        let rig = rig_with(
            "unknown",
            Ok([5; 32]),
            Vec::new(),
            Vec::new(),
            kind_is_known,
        );
        let id = rig.ask_for(b"u.txt");
        let (prepared, _) = rig.answer(id, Answer::Always);
        assert!(matches!(prepared, AdminReply::Refused(_)), "{prepared:?}");
        assert!(!rig.file.exists());
        assert!(!kind_is_known(b"/home/u/.cache/q"));
        assert!(!kind_is_known(b"/tmp/node-copy"));
        assert!(kind_is_known(b"/usr/bin/cat"));
        assert!(kind_is_known(b"/home/u/python3"), "a name the table knows");
        // Once is still possible: the answer for this program is an access, not a rule.
        let again = rig.answer(id, Answer::Once);
        assert!(matches!(again.0, AdminReply::Prepared(_)), "{:?}", again.0);
    }

    #[test]
    fn an_always_answer_to_a_read_grants_reads_only_and_one_to_a_write_grants_both() {
        // M-72: what the prompt showed is what is granted.
        let rig = rig("readonly", Ok([5; 32]));
        let id = rig.ask_for(b"ro.txt");
        let (_, committed) = rig.answer(id, Answer::Always);
        assert_eq!(committed, AdminReply::Done);
        assert!(
            std::fs::read_to_string(&rig.file)
                .expect("written")
                .contains("read_only = true")
        );
        assert_eq!(
            rig.decision.decide(&me(), b"ro.txt", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(
            rig.decision.decide(&me(), b"ro.txt", Operation::Write),
            Verdict::Ask
        );
        assert_eq!(
            rig.decision.decide(&me(), b"ro.txt", Operation::Create),
            Verdict::Ask
        );
    }

    #[test]
    fn an_answer_to_a_prompt_and_a_replaced_decision_each_drop_the_cached_answers() {
        let rig = rig("invalidate", Ok([5; 32]));
        // A denial is kept; an ask is not.
        assert_eq!(
            rig.decision.decide(&me(), b".env", Operation::Read),
            Verdict::Deny
        );
        let id = rig.ask_for(b"one.txt");
        assert_eq!(rig.decision.cache_stats().entries, 1);
        let (_, committed) = rig.answer(id, Answer::Once);
        assert_eq!(committed, AdminReply::Done);
        assert_eq!(
            rig.decision.cache_stats().entries,
            0,
            "an approval leaves no answer worked out before it"
        );
        // The mount is made again (a lock and an unlock): the old decision keeps nothing.
        assert_eq!(
            rig.decision.decide(&me(), b".env", Operation::Read),
            Verdict::Deny
        );
        assert_eq!(rig.decision.cache_stats().entries, 1);
        let fresh = Arc::new(
            PolicyDecision::with_prompts(
                Policy::default(),
                Arc::clone(&rig.admin.user(rig.uid).prompts),
            )
            .expect("resolver"),
        );
        rig.admin.user(rig.uid).register(fresh, rig.file.clone());
        assert_eq!(rig.decision.cache_stats().entries, 0);
    }

    #[test]
    fn the_expected_hash_is_kept_for_the_loader() {
        let admin = Admin::new(Box::new(Fixed::of(Ok([0; 32]), Vec::new(), Vec::new())));
        assert_eq!(admin.user(1).approved(), None);
        let hash = Some([3; 32]);
        assert_eq!(
            admin.handle(&AdminAsk::Expect {
                uid: 1,
                policy: hash
            }),
            AdminReply::Done
        );
        assert_eq!(admin.user(1).approved(), hash);
        assert_eq!(admin.user(2).approved(), None);
    }

    fn freeze_program(rig: &Rig, program: u8) {
        rig.admin.user(rig.uid).prompts.respond_to(
            &crypthix_guard::Alert {
                crossing: crypthix_guard::Crossing {
                    subject: GuardSubject {
                        program: [program; 32],
                        device: 1,
                        inode: 1,
                        start_ticks: 1,
                        tree: None,
                    },
                    signal: crypthix_guard::Signal::CanaryRead,
                    score: 1000,
                    immediate: true,
                },
                at: 0,
                suppressed: 0,
                learning: false,
                context: false,
            },
            &[9; 32],
        );
    }

    fn unfreeze(rig: &Rig, pid: u32, scope: Option<[u8; 32]>, commit: bool) -> AdminReply {
        rig.admin.handle(&AdminAsk::Unfreeze {
            uid: rig.uid,
            approver_pid: pid,
            scope,
            commit,
        })
    }

    #[test]
    fn an_unfreeze_is_checked_for_who_asks_and_only_the_commit_lifts_the_freeze() {
        let rig = rig("unfreeze", Ok([5; 32]));
        freeze_program(&rig, 1);
        let status = |rig: &Rig| rig.admin.user(rig.uid).prompts.playbook_status().len();
        assert_eq!(status(&rig), 1);
        // The check changes nothing and names the approver's program for the log.
        assert_eq!(
            unfreeze(&rig, 4242, Some([1; 32]), false),
            AdminReply::Summaries(vec![vec![5; 32]])
        );
        assert_eq!(status(&rig), 1);
        // What is frozen under another hash, or nothing at all, is refused.
        assert!(matches!(
            unfreeze(&rig, 4242, Some([2; 32]), false),
            AdminReply::Refused(_)
        ));
        assert_eq!(unfreeze(&rig, 4242, Some([1; 32]), true), AdminReply::Done);
        assert!(
            rig.admin
                .user(rig.uid)
                .prompts
                .playbook_status()
                .iter()
                .all(|s| s.level < crypthix_guard::playbook::Level::Freeze),
            "only the quiet period is left"
        );
        assert!(matches!(
            unfreeze(&rig, 4242, None, true),
            AdminReply::Refused(_)
        ));
    }

    #[test]
    fn a_process_in_an_agents_tree_or_a_script_cannot_unfreeze() {
        let rig = rig("unfreeze-tree", Ok([5; 32]));
        freeze_program(&rig, 1);
        assert_eq!(
            unfreeze(&rig, IN_AGENT_TREE, Some([1; 32]), false),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
        assert_eq!(
            unfreeze(&rig, IN_AGENT_TREE, Some([1; 32]), true),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
        assert_eq!(
            unfreeze(&rig, 0, Some([1; 32]), true),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
        assert_eq!(rig.admin.user(rig.uid).prompts.playbook_status().len(), 1);
    }

    #[test]
    fn a_program_the_guard_froze_cannot_lift_its_own_freeze_but_the_vault_freeze_does_not_block_the_user()
     {
        // The approver's own program is the frozen one.
        let own = rig("unfreeze-own", Ok([5; 32]));
        freeze_program(&own, 5);
        assert_eq!(
            unfreeze(&own, 4242, Some([5; 32]), true),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
        // A frozen vault is what the user unfreezes: the command line is not itself frozen.
        let vault = rig("unfreeze-vault", Ok([5; 32]));
        for program in 1..=3 {
            freeze_program(&vault, program);
        }
        assert_eq!(
            vault.admin.user(vault.uid).prompts.playbook_status()[0].scope,
            crypthix_guard::playbook::Scope::Vault
        );
        assert_eq!(unfreeze(&vault, 4242, None, true), AdminReply::Done);
        assert_eq!(
            vault
                .admin
                .user(vault.uid)
                .prompts
                .playbook_status()
                .iter()
                .filter(|s| s.level >= crypthix_guard::playbook::Level::Freeze)
                .count(),
            0
        );
    }

    #[test]
    fn a_same_user_program_that_gets_the_installed_command_line_frozen_blocks_no_unfreeze() {
        // `crypthix get <guessed canary>` makes the guard name the command line's own hash.
        let fixed = Fixed {
            keep: vec![[5; 32]],
            ..Fixed::of(Ok([5; 32]), Vec::new(), Vec::new())
        };
        let rig = rig_around("unfreeze-cli", fixed, |_| true);
        freeze_program(&rig, 5);
        freeze_program(&rig, 1);
        assert_eq!(
            unfreeze(&rig, 4242, Some([1; 32]), true),
            AdminReply::Done,
            "the command line is frozen and still lifts another freeze"
        );
        // Guard settings are no different.
        assert!(matches!(
            prepare_guard(&rig, 4242, GUARD_TEXT),
            AdminReply::Prepared(_)
        ));
    }

    #[test]
    fn a_program_above_the_approver_that_the_guard_froze_cannot_have_the_command_line_lift_it() {
        // A frozen `python` starts `crypthix guard unfreeze` in a terminal of its own (W27).
        let fixed = Fixed {
            above: vec![(300, [7; 32])],
            ..Fixed::of(Ok([5; 32]), Vec::new(), Vec::new())
        };
        let rig = rig_around("unfreeze-above", fixed, |_| true);
        freeze_program(&rig, 1);
        assert_eq!(
            unfreeze(&rig, 4242, Some([1; 32]), true),
            AdminReply::Done,
            "a parent that is not frozen"
        );
        freeze_program(&rig, 2);
        freeze_program(&rig, 7);
        assert_eq!(
            unfreeze(&rig, 4242, Some([2; 32]), true),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned()),
            "the parent is frozen"
        );
        assert_eq!(
            prepare_guard(&rig, 4242, GUARD_TEXT),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned()),
            "and may not change the settings either"
        );
        // The user's own long-lived parent (a terminal, the service manager) is no reason.
        let fixed = Fixed {
            above: vec![(300, [7; 32])],
            long_lived: vec![300],
            ..Fixed::of(Ok([5; 32]), Vec::new(), Vec::new())
        };
        let rig = rig_around("unfreeze-above-long", fixed, |_| true);
        freeze_program(&rig, 7);
        freeze_program(&rig, 2);
        assert_eq!(unfreeze(&rig, 4242, Some([2; 32]), true), AdminReply::Done);
    }

    #[test]
    fn the_installed_programs_are_spared_by_a_withdrawal_even_after_a_restart_of_the_decider() {
        // `answered` is empty here: only the installed set stands between 2 and its withdrawal.
        let fixed = Fixed {
            keep: vec![[2; 32]],
            ..Fixed::of(Ok([5; 32]), Vec::new(), Vec::new())
        };
        let rig = rig_around("withdraw-installed", fixed, |_| true);
        let text = {
            let hash =
                |byte: u8| ExeHash::from_hex(&format!("{byte:02x}").repeat(32)).expect("hex");
            let one =
                add_always_rule("", &hash(1), ProgramKind::Tool, b"src/a.rs", true).expect("one");
            add_always_rule(&one, &hash(2), ProgramKind::Tool, b"src/b.rs", false).expect("two")
        };
        let digest = policy_hash(text.as_bytes());
        rig.decision
            .replace_policy(Policy::parse(text.as_bytes()).expect("parses"));
        rig.decision.set_text(text.into_bytes(), digest);
        assert!(
            matches!(withdraw(&rig, 2), AdminReply::Refused(why) if why.contains("own command line"))
        );
        assert!(matches!(withdraw(&rig, 1), AdminReply::Prepared(_)));
    }

    #[test]
    fn the_real_protected_set_holds_the_hash_of_the_running_daemon_and_nothing_empty() {
        let approvers = ProcApprovers::new().expect("resolver");
        let mine = crypthix_policy::identity::hash_executable(
            std::fs::File::open(std::env::current_exe().expect("exe")).expect("open"),
        )
        .expect("hash");
        let protected = approvers.protected();
        assert!(
            protected.contains(mine.as_bytes()),
            "the daemon's own file is never withdrawn"
        );
        assert!(protected.iter().all(|hash| *hash != [0; 32]));
    }

    #[test]
    fn every_level_has_its_own_code_and_word_on_the_admin_channel() {
        use crypthix_api::admin_channel::ScopeLine;
        use crypthix_guard::playbook::Level;
        let all = [
            (Level::Alert, "alert"),
            (Level::Throttle, "throttle"),
            (Level::Freeze, "freeze"),
            (Level::Emergency, "emergency"),
        ];
        for (level, word) in all {
            let line = ScopeLine {
                tree: Some([1; 32]),
                level: level_code(level),
                seconds: 3,
            };
            let reply = AdminReply::Summaries(vec![line.encode()]);
            let text = crate::holder_admin::scopes_text(&reply);
            assert_eq!(text, format!("tree {} {word} 3\n", "01".repeat(32)));
        }
        let codes: std::collections::HashSet<u8> =
            all.iter().map(|(level, _)| level_code(*level)).collect();
        assert_eq!(codes.len(), all.len());
    }

    #[test]
    fn a_change_whose_file_cannot_be_read_back_is_told_and_the_defaults_run() {
        let rig = rig("guard-unreadable", Ok([5; 32]));
        let user = rig.admin.user(rig.uid);
        // The log names a hash that no file meets.
        assert!(matches!(
            rig.admin.handle(&AdminAsk::GuardConfig {
                uid: rig.uid,
                accepted: Some([9; 32])
            }),
            AdminReply::Refused(why) if why.contains("default thresholds")
        ));
        assert_eq!(
            user.prompts.playbook_config(),
            crypthix_guard::playbook::Config::default()
        );
    }

    const GUARD_TEXT: &str =
        "[playbook]\nthrottle_score = 120\nfreeze_score = 200\nemergency_score = 300\n";

    fn guard_file(rig: &Rig) -> PathBuf {
        rig.file.with_file_name("guard.toml")
    }

    fn prepare_guard(rig: &Rig, pid: u32, text: &str) -> AdminReply {
        rig.admin.handle(&AdminAsk::PrepareGuard {
            uid: rig.uid,
            approver_pid: pid,
            text: text.as_bytes().to_vec(),
        })
    }

    fn accepted(rig: &Rig, hash: Option<[u8; 32]>) -> AdminReply {
        rig.admin.handle(&AdminAsk::GuardConfig {
            uid: rig.uid,
            accepted: hash,
        })
    }

    fn freeze_score(rig: &Rig) -> u32 {
        rig.admin
            .user(rig.uid)
            .prompts
            .playbook_config()
            .freeze_score
    }

    #[test]
    fn a_guard_toml_takes_effect_only_after_an_approver_prepared_it_and_the_log_names_its_hash() {
        let rig = rig("guard-config", Ok([5; 32]));
        let defaults = freeze_score(&rig);
        let AdminReply::Prepared(p) = prepare_guard(&rig, 4242, GUARD_TEXT) else {
            panic!("prepared");
        };
        assert_eq!(p.new_policy, policy_hash(GUARD_TEXT.as_bytes()));
        assert_eq!((p.old_policy, p.approver_program), ([0; 32], [5; 32]));
        assert!(!guard_file(&rig).exists(), "prepare writes nothing");
        assert_eq!(freeze_score(&rig), defaults, "and changes nothing");
        // A hash the log does not name for this text writes nothing.
        assert!(matches!(
            accepted(&rig, Some([1; 32])),
            AdminReply::Refused(_)
        ));
        assert!(!guard_file(&rig).exists());
        assert_eq!(freeze_score(&rig), defaults);
        // The log names the prepared hash: the file is written and the numbers are in force.
        prepare_guard(&rig, 4242, GUARD_TEXT);
        assert_eq!(accepted(&rig, Some(p.new_policy)), AdminReply::Done);
        assert_eq!(
            std::fs::read_to_string(guard_file(&rig)).expect("written"),
            GUARD_TEXT
        );
        assert_eq!(freeze_score(&rig), 200);
        // The next prepare names the one in force as the old hash.
        let AdminReply::Prepared(next) = prepare_guard(&rig, 4242, "") else {
            panic!("prepared");
        };
        assert_eq!(next.old_policy, p.new_policy);
    }

    #[test]
    fn a_guard_toml_from_a_non_approver_or_that_the_guard_refuses_is_not_kept() {
        let rig = rig("guard-config-refused", Ok([5; 32]));
        assert_eq!(
            prepare_guard(&rig, IN_AGENT_TREE, GUARD_TEXT),
            AdminReply::Refused(NOT_AN_APPROVER.to_owned())
        );
        for bad in [
            "[playbook]\nfreeze_score = 0\n",
            "[playbook]\nunknown = 1\n",
            "[x",
        ] {
            assert!(
                matches!(prepare_guard(&rig, 4242, bad), AdminReply::Refused(_)),
                "{bad}"
            );
        }
        let not_text = rig.admin.handle(&AdminAsk::PrepareGuard {
            uid: rig.uid,
            approver_pid: 4242,
            text: vec![0xff, 0xfe],
        });
        assert!(matches!(not_text, AdminReply::Refused(_)));
        // Nothing was kept: a hash of any of them writes no file.
        assert!(matches!(
            accepted(&rig, Some(policy_hash(GUARD_TEXT.as_bytes()))),
            AdminReply::Refused(_)
        ));
        assert!(!guard_file(&rig).exists());
    }

    #[test]
    fn a_missing_changed_or_malformed_guard_toml_gives_the_defaults_and_never_fails_open() {
        let rig = rig("guard-config-load", Ok([5; 32]));
        let defaults = freeze_score(&rig);
        std::fs::create_dir_all(rig.file.parent().expect("dir")).expect("dir");
        let put = |text: &str| {
            let file = guard_file(&rig);
            let _ = std::fs::remove_file(&file);
            std::fs::write(&file, text).expect("write");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
        };
        // The log names a hash and there is no file.
        let hash = policy_hash(GUARD_TEXT.as_bytes());
        accepted(&rig, Some(hash));
        assert_eq!(freeze_score(&rig), defaults);
        // The file is there and matches.
        put(GUARD_TEXT);
        accepted(&rig, Some(hash));
        assert_eq!(freeze_score(&rig), 200);
        // The log names nothing: a file on disk alone is not used.
        accepted(&rig, None);
        assert_eq!(freeze_score(&rig), defaults);
        // Someone changed the file after it was accepted: the hash no longer matches.
        accepted(&rig, Some(hash));
        put("[playbook]\nthrottle_score = 10\nfreeze_score = 20\nemergency_score = 30\n");
        accepted(&rig, Some(hash));
        assert_eq!(freeze_score(&rig), defaults);
        // A malformed text that the log names (it should never have been accepted) is not used.
        put("[playbook\n");
        accepted(&rig, Some(policy_hash(b"[playbook\n")));
        assert_eq!(freeze_score(&rig), defaults);
        // A file anyone may write is untrusted.
        put(GUARD_TEXT);
        std::fs::set_permissions(guard_file(&rig), std::fs::Permissions::from_mode(0o666))
            .expect("mode");
        accepted(&rig, Some(hash));
        assert_eq!(freeze_score(&rig), defaults);
    }

    #[test]
    fn the_settings_the_log_names_load_when_the_policy_is_registered_after_them() {
        let admin = Admin::with_kind_check(
            Box::new(Fixed::of(Ok([5; 32]), Vec::new(), Vec::new())),
            |_| true,
        );
        let uid = me().uid;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!(
                "target/tmp-tests/admin-guard-late-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("config")).expect("dir");
        std::fs::set_permissions(dir.join("config"), std::fs::Permissions::from_mode(0o700))
            .expect("mode");
        let guard = dir.join("config").join("guard.toml");
        std::fs::write(&guard, GUARD_TEXT).expect("write");
        std::fs::set_permissions(&guard, std::fs::Permissions::from_mode(0o600)).expect("mode");
        // The key holder said the hash at unlock, before any mount registered a policy.
        admin.handle(&AdminAsk::GuardConfig {
            uid,
            accepted: Some(policy_hash(GUARD_TEXT.as_bytes())),
        });
        let user = admin.user(uid);
        assert_ne!(user.prompts.playbook_config().freeze_score, 200);
        let decision = Arc::new(
            PolicyDecision::with_prompts(Policy::default(), Arc::clone(&user.prompts))
                .expect("resolver"),
        );
        user.register(decision, dir.join("config").join("policy.toml"));
        assert_eq!(user.prompts.playbook_config().freeze_score, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn withdraw(rig: &Rig, program: u8) -> AdminReply {
        rig.admin.handle(&AdminAsk::PrepareWithdraw {
            uid: rig.uid,
            program: [program; 32],
        })
    }

    #[test]
    fn a_withdrawal_takes_back_one_programs_approvals_and_is_written_by_the_commit() {
        let (rig, digest) = with_two_rules("withdraw", Ok([5; 32]));
        let AdminReply::Prepared(p) = withdraw(&rig, 1) else {
            panic!("prepared");
        };
        assert_eq!((p.old_policy, p.approver_program), (digest, [0; 32]));
        assert_ne!(p.new_policy, digest);
        assert!(!rig.file.exists(), "prepare writes nothing");
        assert_eq!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Done
        );
        let text = std::fs::read_to_string(&rig.file).expect("written");
        assert!(
            !text.contains("src/a.rs") && text.contains("src/b.rs"),
            "{text}"
        );
        // A program with nothing to withdraw says so and changes nothing.
        assert!(matches!(withdraw(&rig, 9), AdminReply::Refused(_)));
        assert!(matches!(
            rig.admin.handle(&AdminAsk::CommitPolicy { uid: rig.uid }),
            AdminReply::Refused(_)
        ));
    }

    #[test]
    fn a_withdrawal_never_touches_the_program_that_answered_as_the_users_command_line() {
        // The approver is program 1: its approvals stay, whatever asks for them to go.
        let (rig, _) = with_two_rules("withdraw-own", Ok([1; 32]));
        assert!(
            matches!(unfreeze(&rig, 4242, None, false), AdminReply::Refused(_)),
            "nothing frozen, but the sender was an approver"
        );
        assert!(
            matches!(withdraw(&rig, 1), AdminReply::Refused(why) if why.contains("own command line"))
        );
        assert!(matches!(withdraw(&rig, 2), AdminReply::Prepared(_)));
    }

    #[test]
    fn a_withdrawal_before_any_policy_is_loaded_is_refused() {
        let admin = Admin::with_kind_check(
            Box::new(Fixed::of(Ok([5; 32]), Vec::new(), Vec::new())),
            |_| true,
        );
        assert!(matches!(
            admin.handle(&AdminAsk::PrepareWithdraw {
                uid: me().uid,
                program: [1; 32]
            }),
            AdminReply::Refused(_)
        ));
    }

    fn subject_of(program: u8) -> GuardSubject {
        GuardSubject {
            program: [program; 32],
            device: 1,
            inode: 1,
            start_ticks: 1,
            tree: None,
        }
    }

    /// A touch the policy scored: the guard sees it.
    fn scored_as(rig: &Rig, program: u8, path: &[u8], touch: crypthix_guard::Touch) {
        rig.admin.user(rig.uid).prompts.guard_touch(
            subject_of(program),
            &crypthix_guard::path_hash(path),
            touch,
        );
    }

    /// A touch the policy scored and allowed: a change that was made also enters the ledger.
    fn touch_as(rig: &Rig, program: u8, path: &[u8], touch: crypthix_guard::Touch) {
        scored_as(rig, program, path, touch);
        if touch != crypthix_guard::Touch::Read {
            rig.admin
                .user(rig.uid)
                .prompts
                .guard_changed(subject_of(program), &crypthix_guard::path_hash(path));
        }
    }

    /// The paths of one offender and the others, whether a bound dropped some, and when the
    /// ledger forgot an identity (the header of the first page).
    fn pages_with_lost(rig: &Rig, offender: u8) -> (Vec<[u8; 32]>, Vec<[u8; 32]>, bool, u64) {
        let (mut own, mut others, mut dropped, mut forgotten) = (Vec::new(), Vec::new(), false, 0);
        for page in 0..crypthix_api::admin_channel::TOUCHED_PAGES {
            let AdminReply::Summaries(list) = rig.admin.handle(&AdminAsk::Touched {
                uid: rig.uid,
                offender: [offender; 32],
                since: 0,
                page,
            }) else {
                panic!("a list");
            };
            let (head, entries) = list.split_first().expect("a header");
            assert_eq!(head.len(), 10, "more, dropped and the time lost");
            dropped |= head[1] == 1;
            forgotten = forgotten.max(u64::from_be_bytes(head[2..].try_into().unwrap()));
            for entry in entries {
                let into = if entry[0] == 0 { &mut own } else { &mut others };
                for hash in entry[1..].chunks(32) {
                    into.push(<[u8; 32]>::try_from(hash).unwrap());
                }
            }
            if head[0] == 0 {
                break;
            }
        }
        (own, others, dropped, forgotten)
    }

    fn pages(rig: &Rig, offender: u8) -> (Vec<[u8; 32]>, Vec<[u8; 32]>, bool) {
        let (own, others, dropped, _) = pages_with_lost(rig, offender);
        (own, others, dropped)
    }

    #[test]
    fn the_ledger_is_cut_at_the_time_asked_from_and_a_new_time_is_a_new_copy() {
        use crypthix_guard::Touch;
        let rig = rig("touched-since", Ok([5; 32]));
        touch_as(&rig, 1, b"p/a", Touch::Write);
        let ask = |since: u64, page: u32| {
            let AdminReply::Summaries(list) = rig.admin.handle(&AdminAsk::Touched {
                uid: rig.uid,
                offender: [1; 32],
                since,
                page,
            }) else {
                panic!("a list");
            };
            list.len() - 1
        };
        assert_eq!(ask(0, 0), 1, "changed after time 0");
        assert_eq!(
            ask(u64::MAX, 0),
            0,
            "nothing is changed after the end of time"
        );
        // A page of another time than the copy held is cut afresh, not from the old copy.
        assert_eq!(ask(0, 0), 1);
        assert_eq!(ask(u64::MAX, 1), 0);
    }

    #[test]
    fn a_touch_the_policy_denied_is_scored_but_never_credited_to_the_ledger() {
        use crypthix_guard::{Touch, path_hash};
        let rig = rig("touched-denied", Ok([5; 32]));
        touch_as(&rig, 2, b"p/other", Touch::Write);
        // The offender is denied the shield paths: the guard scores them, nothing changed.
        scored_as(&rig, 1, b"p/other", Touch::Write);
        scored_as(&rig, 1, b"p/shielded", Touch::Remove);
        touch_as(&rig, 1, b"p/real", Touch::Write);
        let (own, others, _) = pages(&rig, 1);
        assert_eq!(own, vec![path_hash(b"p/real")]);
        assert_eq!(others, vec![path_hash(b"p/other")]);
    }

    #[test]
    fn what_the_ledger_forgot_is_told_in_the_header_with_the_time_of_the_last_change() {
        use crypthix_guard::Touch;
        let rig = rig("touched-lost", Ok([5; 32]));
        for program in 1..=64_u8 {
            touch_as(&rig, program, b"p/x", Touch::Write);
        }
        assert_eq!(pages_with_lost(&rig, 1).3, 0, "exactly at the bound");
        touch_as(&rig, 65, b"p/y", Touch::Write);
        assert_ne!(pages_with_lost(&rig, 65).3, 0, "one above the bound");
    }

    #[test]
    fn the_ledger_answers_with_hashes_the_offender_changed_and_the_others_changed() {
        use crypthix_guard::{Touch, path_hash};
        let rig = rig("touched", Ok([5; 32]));
        touch_as(&rig, 1, b"p/a", Touch::Write);
        touch_as(&rig, 1, b"p/read", Touch::Read);
        touch_as(&rig, 2, b"p/b", Touch::Create);
        let (own, others, dropped) = pages(&rig, 1);
        assert_eq!(own, vec![path_hash(b"p/a")]);
        assert_eq!(others, vec![path_hash(b"p/b")]);
        assert!(!dropped);
    }

    #[test]
    fn a_long_ledger_comes_in_pages_of_bounded_entries() {
        use crypthix_guard::Touch;
        let rig = rig("touched-pages", Ok([5; 32]));
        for n in 0..5_000_u32 {
            touch_as(&rig, 1, format!("p/{n}").as_bytes(), Touch::Write);
        }
        let (own, others, _) = pages(&rig, 1);
        assert_eq!(own.len(), 5_000);
        assert_eq!(others, Vec::<[u8; 32]>::new());
        let AdminReply::Summaries(list) = rig.admin.handle(&AdminAsk::Touched {
            uid: rig.uid,
            offender: [1; 32],
            since: 0,
            page: 0,
        }) else {
            panic!("a list");
        };
        assert!(list.len() <= 1 + crypthix_api::admin_channel::TOUCHED_ENTRIES);
        assert!(
            list.iter()
                .all(|e| e.len() <= crypthix_api::admin_channel::MAX_SUMMARY)
        );
    }

    #[test]
    fn the_status_lists_scopes_by_hash_and_level_and_never_a_path() {
        let rig = rig("status", Ok([5; 32]));
        let ask = || rig.admin.handle(&AdminAsk::PlaybookStatus { uid: rig.uid });
        assert_eq!(ask(), AdminReply::Summaries(Vec::new()));
        freeze_program(&rig, 1);
        let AdminReply::Summaries(list) = ask() else {
            panic!("a list");
        };
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].len(), 1 + 32 + 1 + 8);
        assert_eq!(
            (list[0][0], &list[0][1..33], list[0][33]),
            (1, &[1_u8; 32][..], 3)
        );
    }

    /// A helper at `socket` that answers one telemetry question with `snapshot`.
    fn telemetry_helper(name: &str, snapshot: Snapshot) -> (PathBuf, std::thread::JoinHandle<()>) {
        use crypthix_fs::guard_proto::GuardQueries;
        use crypthix_fs::helper_server::{Helper, HelperConfig};
        use crypthix_fs::mounts::{MountOps, UnmountError};

        struct NoMounts;
        impl MountOps for NoMounts {
            fn mount(
                &mut self,
                _: &std::os::fd::OwnedFd,
                _: u32,
                _: u32,
            ) -> std::io::Result<std::os::fd::OwnedFd> {
                Err(std::io::Error::other("no mounts"))
            }
            fn unmount(&mut self, _: u32, _: &[u8]) -> Result<(), UnmountError> {
                Err(UnmountError::NotMounted)
            }
        }
        struct Sends(Snapshot);
        impl GuardQueries for Sends {
            fn guard_status(&mut self) -> (bool, String) {
                (true, String::new())
            }
            fn exec_record(&mut self, _: u32, _: u64) -> Result<Option<ExecRecord>, String> {
                Ok(None)
            }
            fn telemetry(&mut self) -> Result<Snapshot, String> {
                Ok(self.0.clone())
            }
        }
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!(
                "target/tmp-tests/tele-{name}-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let socket = dir.join("helper.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let uid = rustix::process::getuid().as_raw();
        let thread = std::thread::spawn(move || {
            let mut helper = Helper::new(
                HelperConfig {
                    store_root: "/nonexistent".into(),
                    store_uid: 0,
                    daemon_uid: uid,
                    daemon_exe: None,
                },
                NoMounts,
            );
            let (stream, _) = listener.accept().expect("accept");
            let _ = helper.serve_with(&stream, Some(&mut Sends(snapshot)));
        });
        (socket, thread)
    }

    /// The telemetry row of this very process, as the kernel would name it.
    fn own_rates(decision: &PolicyDecision) -> ProgramRates {
        use crypthix_hardening::bpf::layout::{FileKey, kernel_dev};
        use crypthix_hardening::bpf::telemetry::Counts;
        let identity = decision.resolve_for_test(std::process::id());
        ProgramRates {
            exe: FileKey {
                dev: kernel_dev(identity.program.file.dev).expect("fits"),
                ino: identity.program.file.ino,
            },
            pid: std::process::id(),
            start_ns: identity.start_ticks * NS_PER_TICK,
            own: Counts::default(),
            tree: Counts {
                opens: 20_000,
                renames: 0,
                unlinks: 0,
            },
            spawns: 0,
        }
    }

    #[test]
    fn the_telemetry_the_helper_sends_reaches_only_the_guard_of_the_programs_own_user() {
        let admin = Admin::new(Box::new(Fixed::of(Ok([1; 32]), Vec::new(), Vec::new())));
        let mut decisions = Vec::new();
        let mine = std::fs::metadata("/proc/self").expect("own process").uid();
        for uid in [mine, mine + 1] {
            let user = admin.user(uid);
            let decision = Arc::new(
                PolicyDecision::with_prompts(Policy::default(), Arc::clone(&user.prompts))
                    .expect("resolver"),
            );
            user.register(
                Arc::clone(&decision),
                PathBuf::from("/nonexistent/policy.toml"),
            );
            decisions.push(decision);
        }
        let snapshot = Snapshot {
            programs: vec![own_rates(&decisions[0])],
            ..Default::default()
        };
        let (socket, helper) = telemetry_helper("two", snapshot);
        // This process is the first user's: the other user's guard is told nothing of it.
        assert_eq!(admin.telemetry_pass(&socket), (1, 1));
        helper.join().expect("helper");
    }

    #[test]
    fn what_the_telemetry_lost_is_told_once_a_minute_and_nothing_lost_is_not_told() {
        let admin = Admin::new(Box::new(Fixed::of(Ok([1; 32]), Vec::new(), Vec::new())));
        let quiet = Snapshot::default();
        let t0 = Instant::now();
        assert_eq!(admin.loss_to_tell(&quiet, t0), None);
        let lost = Snapshot {
            new_drops: 1800,
            total_drops: 2000,
            folded: 3,
            evicted: 4,
            ..Snapshot::default()
        };
        let line = admin.loss_to_tell(&lost, t0).expect("told");
        for part in ["1800 dropped", "2000 since", "3 programs", "4 processes"] {
            assert!(line.contains(part), "{line}");
        }
        assert_eq!(
            admin.loss_to_tell(&lost, t0 + Duration::from_secs(59)),
            None,
            "inside the minute"
        );
        assert!(admin.loss_to_tell(&lost, t0 + LOSS_EVERY).is_some());
    }

    #[test]
    fn a_helper_that_is_not_there_changes_nothing() {
        let admin = Admin::new(Box::new(Fixed::of(Ok([1; 32]), Vec::new(), Vec::new())));
        assert_eq!(
            admin.telemetry_pass(std::path::Path::new("/nonexistent/helper.sock")),
            (0, 0)
        );
    }

    /// The decider's check of the daemon's own processes: only a record that the helper made for
    /// this process, of the daemon's own kind, is a verified process; every other case is told
    /// as itself, and a process the decider cannot read is one that cannot be checked (M-20).
    #[test]
    fn the_daemons_own_processes_are_checked_against_their_records_one_by_one() {
        use ProcessCheck as C;
        let mut fixed = Fixed::of(Ok([1; 32]), Vec::new(), Vec::new());
        fixed.records = vec![
            (11, RecordVerdict::Verified { kind: 1 }),
            (12, RecordVerdict::Verified { kind: 2 }),
            (13, RecordVerdict::Stale),
            (14, RecordVerdict::Mismatch),
            (15, RecordVerdict::Unavailable),
        ];
        let admin = Admin::new(Box::new(fixed));
        let ask = |pids| {
            let AdminReply::Summaries(list) = admin.handle(&AdminAsk::DaemonRecords { pids })
            else {
                panic!("a list");
            };
            list.iter()
                .map(|line| C::from_code(line[0]).expect("a check"))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ask([11, 12, 13, 14]),
            [C::Verified, C::Foreign, C::Stale, C::Mismatch],
            "a record of another kind of program is not the daemon's"
        );
        assert_eq!(
            ask([15, 16, 0, 11]),
            [C::Unavailable, C::Missing, C::Unreadable, C::Verified],
            "no record is missing, a pid of 0 is no process"
        );
    }

    #[test]
    fn a_process_the_decider_cannot_read_is_not_verified() {
        assert_eq!(daemon_check(None), ProcessCheck::Unreadable);
    }
}

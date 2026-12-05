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

use crypthix_api::admin_channel::{AdminAsk, AdminReply, Answer, Prepared, PromptRecord};
use crypthix_api::presence::PolkitCheck;
use crypthix_policy::agent::ScopeError;
use crypthix_policy::denylog::tagged_hash;
use crypthix_policy::identity::{ExeHash, ProcessIdentity, Resolver};
use crypthix_policy::prompts::{AnswerError, Resolution, Subject};
use crypthix_policy::rules::{
    ChangeKind, Policy, ProgramKind, add_agent_profiles, add_always_rule, classify_change,
    launch_is_untrusted, policy_hash, revoke_rule, standing_rules,
};

use crate::policy::PolicyDecision;
use crate::polkit::{PKCHECK, Pkcheck, PolkitJobs};
use crate::prompts::PromptState;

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
        Resolver::new()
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

impl Approvers for ProcApprovers {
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
}

impl UserState {
    fn new() -> Self {
        Self {
            prompts: Arc::new(PromptState::new()),
            decision: Mutex::new(None),
            approved: Mutex::new(None),
            pending: Mutex::new(None),
            file: Mutex::new(None),
        }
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
    /// The inode and owner of a control group's directory.
    scope_dir: fn(&str) -> Option<(u64, u32)>,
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
            scope_dir: real_scope_dir,
        }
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

    /// Answers one question of the key holder.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held this process's state, which is a bug.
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
            AdminAsk::Summaries { uid } => AdminReply::Summaries(
                self.user(uid)
                    .prompts
                    .take_summaries()
                    .iter()
                    .filter_map(|s| s.encode().ok())
                    .collect(),
            ),
        }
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
            .map(|d| (d.in_agent_tree(&approver.identity), d.text()));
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
            approver_program: approver.program,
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

/// Writes the new policy beside its file and renames it over (the file is never half written),
/// then puts it in force.
fn write_policy(user: &UserState, pending: &Pending) -> Result<(), String> {
    let policy = Policy::parse(&pending.text).map_err(|e| format!("the policy is refused: {e}"))?;
    let file = user
        .file
        .lock()
        .expect("file is not poisoned")
        .clone()
        .ok_or_else(|| "no policy file is known for this user".to_owned())?;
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
        out.write_all(&pending.text)
            .and_then(|()| out.sync_all())
            .map_err(|e| io("the new policy file", e))?;
    }
    std::fs::rename(&temp, &file).map_err(|e| io("the policy file", e))?;
    if let Ok(parent) = std::fs::File::open(dir) {
        let _ = parent.sync_all();
    }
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
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crypthix_fs::decision::{Caller, Decision, Operation, Verdict};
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
            Box::new(Fixed(Ok([1; 32]), Vec::new(), Vec::new())),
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
            Box::new(Fixed(Ok([1; 32]), Vec::new(), Vec::new())),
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
            Box::new(Fixed(Ok([1; 32]), Vec::new(), Vec::new())),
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
    /// the third field are long-lived shared parents.
    struct Fixed(Result<[u8; 32], String>, Vec<Member>, Vec<u32>);

    impl Approvers for Fixed {
        fn check(&self, pid: u32, _: u32) -> Result<Approver, String> {
            if pid == 0 {
                return Err(NOT_AN_APPROVER.to_owned());
            }
            self.0.clone().map(|program| {
                let mut identity = ProcessIdentity::new(
                    crypthix_policy::identity::ProgramId::new(
                        crypthix_policy::identity::FileId::new(1, 1),
                        ExeHash::from_bytes(program),
                    ),
                    b"/usr/bin/crypthix".to_vec(),
                );
                identity.pid = pid;
                if pid == IN_AGENT_TREE {
                    identity.evidence.cgroup =
                        Some("/app.slice/crypthix-agent-claude-code-1a2b.scope".to_owned());
                }
                Approver {
                    program,
                    family: self.1.clone(),
                    identity,
                }
            })
        }

        fn long_lived(&self, pid: u32, _: u64) -> bool {
            self.2.contains(&pid)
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
        let admin =
            Admin::with_kind_check(Box::new(Fixed(approver, family, long_lived)), kind_known);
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
        let admin =
            Admin::with_kind_check(Box::new(Fixed(Ok([5; 32]), Vec::new(), Vec::new())), |_| {
                true
            });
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
        let empty =
            Admin::with_kind_check(Box::new(Fixed(Ok([5; 32]), Vec::new(), Vec::new())), |_| {
                true
            });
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
        let bare =
            Admin::with_kind_check(Box::new(Fixed(Ok([5; 32]), Vec::new(), Vec::new())), |_| {
                true
            });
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
        let admin = Admin::new(Box::new(Fixed(Ok([0; 32]), Vec::new(), Vec::new())));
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
}

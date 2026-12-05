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
use crypthix_policy::denylog::tagged_hash;
use crypthix_policy::identity::{ExeHash, Resolver};
use crypthix_policy::prompts::{AnswerError, Resolution};
use crypthix_policy::rules::{
    ChangeKind, Policy, ProgramKind, add_always_rule, classify_change, policy_hash,
};

use crate::policy::PolicyDecision;
use crate::prompts::PromptState;

/// Who may answer a prompt.
pub trait Approvers: Send + Sync {
    /// The hash of the program of process `pid`, if it may answer prompts of user `uid`.
    ///
    /// # Errors
    ///
    /// The reason it may not, in words for the user.
    fn check(&self, pid: u32, uid: u32) -> Result<[u8; 32], String>;
}

/// The one reason that is given for every refusal of an approver: it does not tell a script from
/// an editor from an unknown process.
pub const NOT_AN_APPROVER: &str =
    "the answer did not come from the crypthix command line in a terminal";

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

/// Whether a process may answer a prompt of `uid` (M-26): a real process, running as that user
/// (its file-system user), with a controlling terminal, and a tool: never an editor, a browser or
/// an interpreter, which is what an extension or a script run by an agent is.
const fn is_approver(
    pid: u32,
    uid: u32,
    process_uid: u32,
    has_tty: bool,
    kind: ProgramKind,
) -> bool {
    pid != 0 && process_uid == uid && has_tty && matches!(kind, ProgramKind::Tool)
}

impl Approvers for ProcApprovers {
    fn check(&self, pid: u32, uid: u32) -> Result<[u8; 32], String> {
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
            ProgramKind::of_path(&identity.exe_path),
        ) {
            return Err(NOT_AN_APPROVER.to_owned());
        }
        Ok(*identity.program.hash.as_bytes())
    }
}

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
        *self.decision.lock().expect("decision is not poisoned") = Some(decision);
        *self.file.lock().expect("file is not poisoned") = Some(file);
    }
}

/// The decider's state for every user and the questions it answers.
pub struct Admin {
    users: Mutex<HashMap<u32, Arc<UserState>>>,
    approvers: Box<dyn Approvers>,
}

fn hash_of_program(program: &[u8; 32]) -> ExeHash {
    ExeHash::from_bytes(*program)
}

impl Admin {
    /// An admin that lets `approvers` say who may answer.
    #[must_use]
    pub fn new(approvers: Box<dyn Approvers>) -> Self {
        Self {
            users: Mutex::new(HashMap::new()),
            approvers,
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
            Ok(program) => program,
            Err(why) => return AdminReply::Refused(why),
        };
        let user = self.user(uid);
        let now = user.prompts.now_ms();
        let Ok(subject) = user.prompts.queue.peek(id, uid, now) else {
            return AdminReply::Refused("no such prompt".to_owned());
        };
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
            let kind = ProgramKind::of_path(&subject.exe_path);
            let text = match add_always_rule(
                &old,
                &hash_of_program(&subject.program),
                kind,
                &subject.path,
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
            approver_program: approver,
            subject_program: subject.program,
            subject_path: tagged_hash("path", &subject.path),
            operation: subject.operation,
            old_policy: old_hash,
            new_policy: new_hash,
        })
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

    #[test]
    fn only_a_tool_with_a_terminal_of_the_same_user_and_a_real_process_may_answer() {
        let ok = |pid, user, tty, kind| is_approver(pid, 1000, user, tty, kind);
        assert!(ok(7, 1000, true, ProgramKind::Tool));
        assert!(
            !ok(0, 1000, true, ProgramKind::Tool),
            "no process behind the answer"
        );
        assert!(!ok(7, 1001, true, ProgramKind::Tool), "another user");
        assert!(!ok(7, 0, true, ProgramKind::Tool), "root is not the user");
        assert!(
            !ok(7, 1000, false, ProgramKind::Tool),
            "no terminal: a script or a service"
        );
        for kind in [
            ProgramKind::Interpreter,
            ProgramKind::Editor,
            ProgramKind::Browser,
        ] {
            assert!(
                !ok(7, 1000, true, kind),
                "{kind:?} is never an approver (M-26)"
            );
        }
    }

    struct Fixed(Result<[u8; 32], String>);

    impl Approvers for Fixed {
        fn check(&self, pid: u32, _: u32) -> Result<[u8; 32], String> {
            if pid == 0 {
                return Err(NOT_AN_APPROVER.to_owned());
            }
            self.0.clone()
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
        let admin = Admin::new(Box::new(Fixed(approver)));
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

    #[test]
    fn the_expected_hash_is_kept_for_the_loader() {
        let admin = Admin::new(Box::new(Fixed(Ok([0; 32]))));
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

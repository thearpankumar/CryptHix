//! The decision of the mount, from the per-program policy (A2, M-3, M-15, M-23).
//!
//! Every request of the kernel that names a path is decided here: the calling process is
//! resolved from the request's process ID (its executable by device, inode and content hash,
//! its launch, its namespaces), and the user's policy decides what that program may do with the
//! path. A caller that cannot be resolved (gone, changed while it was read, unreadable), a path
//! the policy cannot read and an operation it does not know are refused, and each refusal is
//! counted for the deny log (A4). An `ask` of a metadata call is refused at once; any other opens
//! a prompt when the asker holds the request open (A3) and meets the answers already given.
//!
//! The policy is the user's `config/policy.toml` in the vault folder, read by
//! [`rules::read_policy_file`], which refuses a file anyone but the daemon's user could have
//! written, and used only if the log names its hash (M-7, [`PolicyDecision::load_approved`]).
//! With no usable file the built-in defaults apply: secret paths are denied and every other path
//! is asked about, so with no rule nothing is served until the user answers.

use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use crypthix_api::admin_channel::MAX_CHANGED;
use crypthix_fs::decision::{Caller, Decision, Operation, PathClass, Verdict};
use crypthix_log::{OP_SIGNAL_LOCKFILE, OP_SIGNAL_MANIFEST, TaintSet};
use crypthix_policy::agent::{Feed, FeedEntry};
use crypthix_policy::denylog::{Denial, tagged_hash};
use crypthix_policy::identity::{ProcessIdentity, Resolver};
use crypthix_policy::prompts::{MAX_TREE, Request as PromptRequest, Subject, TreeMember};
use crypthix_policy::rules::{
    self, NormalPath, Policy, PolicyError, Signal, Verdict as RuleVerdict, dependency_file,
};
use crypthix_policy::taint::{DEFAULT_PROJECT_DEPTH, Marked, TaintBook};

use crate::prompts::PromptState;

/// What the decider keeps of the agent trees.
struct AgentState {
    feed: Feed,
    taint: TaintBook,
    // The set the log does not hold yet; the key holder takes it and writes it.
    unsaved: Option<TaintSet>,
}

/// The policy of one user's mount, with the resolver of its callers.
pub struct PolicyDecision {
    policy: RwLock<Policy>,
    resolver: Mutex<Resolver>,
    prompts: Arc<PromptState>,
    // The text in force and its hash (empty and all zero for the built-in defaults), and why a
    // file was not used, if it was not.
    text: Mutex<(Vec<u8>, [u8; 32])>,
    notice: Mutex<String>,
    // What the agent trees did (U1): the feed the user reads, and the projects that hold their
    // unreviewed changes (M-24).
    agent: Mutex<AgentState>,
    // Tests run inside the developer's own coding agent, whose process tree would make every
    // caller an agent: unless a test asks for agents, the rules are plain.
    #[cfg(test)]
    agents: std::sync::atomic::AtomicBool,
}

impl PolicyDecision {
    /// Decides by `policy`.
    ///
    /// # Errors
    ///
    /// A text when this process's own namespaces cannot be read, so no caller could be placed.
    pub fn new(policy: Policy) -> Result<Self, String> {
        Self::with_prompts(policy, Arc::new(PromptState::new()))
    }

    /// As [`new`](Self::new), sharing the decider's prompts and denial log.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn with_prompts(policy: Policy, prompts: Arc<PromptState>) -> Result<Self, String> {
        let resolver =
            Resolver::new().map_err(|e| format!("the caller's identity cannot be read: {e}"))?;
        #[cfg(test)]
        let policy = policy.without_agents_for_tests();
        Ok(Self {
            policy: RwLock::new(policy),
            resolver: Mutex::new(resolver),
            prompts,
            text: Mutex::new((Vec::new(), [0; 32])),
            notice: Mutex::new(String::new()),
            agent: Mutex::new(AgentState {
                feed: Feed::new(),
                taint: TaintBook::new(DEFAULT_PROJECT_DEPTH),
                unsaved: None,
            }),
            #[cfg(test)]
            agents: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Decides by the policy file at `file`, owned by `owner`, only if its hash is `approved`,
    /// the newest policy hash the log holds (M-7, F-103); a file that is there and does not match
    /// is not used, and the built-in defaults apply with a [`notice`](Self::notice) that says
    /// why. No file at all is the defaults without a notice.
    ///
    /// # Errors
    ///
    /// A text when the file is there and refused for another reason (another owner, group or
    /// other permission bits, a link, a second name, a size over the limit, a syntax error).
    pub fn load_approved(
        file: &Path,
        owner: u32,
        approved: Option<[u8; 32]>,
        prompts: Arc<PromptState>,
    ) -> Result<Self, String> {
        let decision = Self::with_prompts(Policy::default(), prompts)?;
        if matches!(std::fs::symlink_metadata(file), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(decision);
        }
        match rules::load_approved_policy(file, owner, approved.as_ref()) {
            Ok((policy, text, hash)) => {
                decision.replace_policy(policy);
                decision.set_text(text, hash);
            }
            Err(PolicyError::NotApproved) => {
                decision.set_notice(&PolicyError::NotApproved.to_string());
            }
            Err(e) => {
                return Err(format!(
                    "the policy file is refused, so nothing is mounted: {e}"
                ));
            }
        }
        Ok(decision)
    }

    /// The text in force and its hash: empty and all zero for the built-in defaults.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the text, which is a bug.
    #[must_use]
    pub fn text(&self) -> (Vec<u8>, [u8; 32]) {
        self.text
            .lock()
            .expect("the policy text is not poisoned")
            .clone()
    }

    /// Records the text now in force.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the text, which is a bug.
    pub fn set_text(&self, text: Vec<u8>, hash: [u8; 32]) {
        *self.text.lock().expect("the policy text is not poisoned") = (text, hash);
    }

    /// Why the policy file is not in force, or an empty text.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the notice, which is a bug.
    #[must_use]
    pub fn notice(&self) -> String {
        self.notice
            .lock()
            .expect("the notice is not poisoned")
            .clone()
    }

    fn set_notice(&self, why: &str) {
        why.clone_into(&mut self.notice.lock().expect("the notice is not poisoned"));
    }

    /// Decides by `policy` from now on: the text an "always" answer wrote, or the defaults after
    /// a refused file.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the policy, which is a bug.
    pub fn replace_policy(&self, policy: Policy) {
        #[cfg(test)]
        let policy = if self.agents.load(std::sync::atomic::Ordering::SeqCst) {
            policy
        } else {
            policy.without_agents_for_tests()
        };
        *self.policy.write().expect("the policy is not poisoned") = policy;
    }
}

/// The changed files of a project as one line for a prompt, at most [`MAX_CHANGED`] bytes.
fn changed_line(changed: &crypthix_policy::taint::Changed) -> Vec<u8> {
    let mut line = Vec::new();
    let mut shown = 0_u64;
    for file in &changed.files {
        if line.len() + file.len() + 2 > MAX_CHANGED - 40 {
            break;
        }
        if !line.is_empty() {
            line.extend_from_slice(b", ");
        }
        line.extend_from_slice(file);
        shown += 1;
    }
    let more = changed.more + changed.files.len() as u64 - shown;
    if more > 0 {
        line.extend_from_slice(format!(" (+{more} more)").as_bytes());
    }
    if changed.unlisted {
        line.extend_from_slice(b" (and changes from before a restart, not listed)");
    }
    if line.is_empty() {
        line.extend_from_slice(b"changes not listed");
    }
    line
}

/// The code of an operation in a prompt and in a denial summary. The codes are part of what a
/// log entry says, so they never change: 1 lookup, 2 list, 3 attributes, 4 extended attribute,
/// 5 read, 6 write, 0 for one this build does not name.
const fn operation_code(op: rules::Operation) -> u8 {
    match op {
        rules::Operation::Lookup => 1,
        rules::Operation::ListDir => 2,
        rules::Operation::GetAttr => 3,
        rules::Operation::GetXattr => 4,
        rules::Operation::Read => 5,
        rules::Operation::Write => 6,
        _ => 0,
    }
}

/// The policy's operation for the mount's, or `None` for one it does not know.
const fn operation(op: Operation) -> Option<rules::Operation> {
    Some(match op {
        Operation::Lookup => rules::Operation::Lookup,
        Operation::GetAttr => rules::Operation::GetAttr,
        Operation::List => rules::Operation::ListDir,
        Operation::GetXattr => rules::Operation::GetXattr,
        Operation::Read | Operation::ReadLink => rules::Operation::Read,
        Operation::Write | Operation::Create | Operation::Remove | Operation::Rename => {
            rules::Operation::Write
        }
        _ => return None,
    })
}

impl PolicyDecision {
    /// The decision for one request. `register` says the asker holds the request open, so an
    /// `ask` may open a prompt (A3); without it the answers that exist are honoured and
    /// nothing is opened.
    fn verdict(&self, caller: &Caller, path: &[u8], op: Operation, register: bool) -> Verdict {
        let Some(op) = operation(op) else {
            self.denied_unknown(path, 0);
            return Verdict::Deny;
        };
        let identity = match self.resolver.lock() {
            Ok(mut resolver) => resolver.resolve(caller.pid),
            Err(_) => return Verdict::Deny,
        };
        // The process must still be the user the kernel named in the request (its file-system
        // user, the one the kernel checks against the mount).
        let Ok(identity) = identity else {
            // A caller that cannot be identified is counted too, under no program.
            self.denied_unknown(path, operation_code(op));
            return Verdict::Deny;
        };
        if identity.uids[3] != caller.uid {
            self.denied_unknown(path, operation_code(op));
            return Verdict::Deny;
        }
        // The root has no name a rule could match: it may be looked at, and what is in it is
        // decided entry by entry.
        if path.is_empty() {
            return if op.is_metadata() {
                Verdict::Allow
            } else {
                Verdict::Deny
            };
        }
        let Ok(normal) = NormalPath::parse(path) else {
            self.denied(&identity, path, op);
            return Verdict::Deny;
        };
        self.judge(&identity, caller, path, &normal, op, register)
    }

    /// The decision for a caller that is resolved: the policy's, with the agent tree's accesses
    /// fed and its writes noted (U1, M-24, M-6).
    fn judge(
        &self,
        identity: &ProcessIdentity,
        caller: &Caller,
        path: &[u8],
        normal: &NormalPath,
        op: rules::Operation,
        register: bool,
    ) -> Verdict {
        let (mut verdict, agent, secret) = {
            let policy = self.policy.read().expect("the policy is not poisoned");
            let evaluation = policy.evaluate(identity, normal, op);
            (
                evaluation.decision.verdict,
                evaluation.agent.map(|hit| hit.profile.name().to_owned()),
                policy.class_of(normal) == rules::PathClass::Secret,
            )
        };
        let mut changed = Vec::new();
        if let Some(name) = &agent {
            self.note_agent(name, identity, path, normal, op, verdict);
        } else if secret
            && op == rules::Operation::Read
            && matches!(verdict, RuleVerdict::Allow | RuleVerdict::Ask)
        {
            // A secret read in a project that holds an agent's unreviewed changes is asked
            // about, whatever the rules say (M-24).
            let state = self.agent.lock().expect("the agent state is not poisoned");
            if state.taint.is_tainted(normal) {
                verdict = RuleVerdict::Ask;
                changed = changed_line(&state.taint.changed(normal));
            }
        }
        match verdict {
            RuleVerdict::Allow => Verdict::Allow,
            RuleVerdict::Ask => self.asked(identity, caller, path, op, register, changed),
            _ => {
                self.denied(identity, path, op);
                Verdict::Deny
            }
        }
    }

    /// Feeds an access of an agent tree, notes a write it made as an unreviewed change and counts
    /// a write to a lockfile or a manifest as a signal.
    fn note_agent(
        &self,
        name: &str,
        identity: &ProcessIdentity,
        path: &[u8],
        normal: &NormalPath,
        op: rules::Operation,
        verdict: RuleVerdict,
    ) {
        let allowed = verdict == RuleVerdict::Allow;
        let at = self.prompts.wall_seconds();
        let mut state = self.agent.lock().expect("the agent state is not poisoned");
        state.feed.record(
            name,
            FeedEntry {
                at,
                operation: operation_code(op),
                allowed,
                path: path.to_vec(),
            },
        );
        if !(allowed && op == rules::Operation::Write) {
            return;
        }
        if state.taint.mark(normal) == Marked::NewProject {
            state.unsaved = Some(state.taint.set());
        }
        drop(state);
        let kind = match dependency_file(path) {
            Some(Signal::Lockfile) => OP_SIGNAL_LOCKFILE,
            Some(Signal::Manifest) => OP_SIGNAL_MANIFEST,
            _ => return,
        };
        self.prompts.deny(&Denial {
            program: *identity.program.hash.as_bytes(),
            path: tagged_hash("path", path),
            operation: kind,
            tree: &[],
        });
    }

    /// The last `limit` accesses of `agent`, oldest first.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the agent state, which is a bug.
    #[must_use]
    pub fn agent_feed(&self, agent: &str, limit: usize) -> Vec<FeedEntry> {
        let state = self.agent.lock().expect("the agent state is not poisoned");
        state.feed.entries(agent, limit)
    }

    /// The agents that have accesses in the feed.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the agent state, which is a bug.
    #[must_use]
    pub fn agent_names(&self) -> Vec<String> {
        let state = self.agent.lock().expect("the agent state is not poisoned");
        state.feed.names()
    }

    /// The tainted projects the log does not hold yet, once.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the agent state, which is a bug.
    #[must_use]
    pub fn take_unsaved_taint(&self) -> Option<TaintSet> {
        self.agent
            .lock()
            .expect("the agent state is not poisoned")
            .unsaved
            .take()
    }

    /// Puts back the tainted projects the log holds (after a restart): they are not news.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the agent state, which is a bug.
    pub fn restore_taint(&self, set: &TaintSet) {
        let mut state = self.agent.lock().expect("the agent state is not poisoned");
        state.taint = TaintBook::from_set(DEFAULT_PROJECT_DEPTH, set);
        state.unsaved = None;
    }

    /// Forgets every taint: the user reviewed the agent's changes with presence (M-24).
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the agent state, which is a bug.
    pub fn clear_taint(&self) {
        let mut state = self.agent.lock().expect("the agent state is not poisoned");
        state.taint.clear();
        state.unsaved = None;
    }

    /// An `ask` of the policy: a metadata call is refused (a prompt for a listing would only
    /// teach the user to click), anything else meets the answers the user already gave or opens
    /// a prompt.
    fn asked(
        &self,
        identity: &ProcessIdentity,
        caller: &Caller,
        path: &[u8],
        op: rules::Operation,
        register: bool,
        changed: Vec<u8>,
    ) -> Verdict {
        if op.is_metadata() {
            self.denied(identity, path, op);
            return Verdict::Deny;
        }
        let subject = Subject {
            uid: caller.uid,
            pid: identity.pid,
            start_ticks: identity.start_ticks,
            program: *identity.program.hash.as_bytes(),
            exe_path: identity.exe_path.clone(),
            tree: identity
                .ancestors
                .iter()
                .take(MAX_TREE)
                .map(|a| TreeMember {
                    program: *a.program.hash.as_bytes(),
                    pid: a.pid,
                    start_ticks: a.start_ticks,
                })
                .collect(),
            path: path.to_vec(),
            operation: operation_code(op),
            changed,
        };
        let now = self.prompts.now_ms();
        let answer = if register {
            Some(self.prompts.queue.request(&subject, now))
        } else {
            self.prompts.queue.check(&subject, now)
        };
        match answer {
            Some(PromptRequest::Granted) => Verdict::Allow,
            Some(PromptRequest::Pending(_)) | None => Verdict::Ask,
            Some(_) => {
                self.denied(identity, path, op);
                Verdict::Deny
            }
        }
    }

    /// Counts a denial of a caller that is no known program (not identified, not the user the
    /// kernel named, or an operation this build does not name), under no program.
    fn denied_unknown(&self, path: &[u8], operation: u8) {
        self.prompts.deny(&Denial {
            program: [0; 32],
            path: tagged_hash("path", path),
            operation,
            tree: &[],
        });
    }

    /// Counts a denial for the deny log: hashes only, bounded by the aggregator (A4).
    fn denied(&self, identity: &ProcessIdentity, path: &[u8], op: rules::Operation) {
        let tree: Vec<[u8; 32]> = identity
            .ancestors
            .iter()
            .take(MAX_TREE)
            .map(|a| *a.program.hash.as_bytes())
            .collect();
        self.prompts.deny(&Denial {
            program: *identity.program.hash.as_bytes(),
            path: tagged_hash("path", path),
            operation: operation_code(op),
            tree: &tree,
        });
    }
}

impl Decision for PolicyDecision {
    fn decide(&self, caller: &Caller, path: &[u8], op: Operation) -> Verdict {
        self.verdict(caller, path, op, false)
    }

    /// In the decider this does not wait: it opens the prompt and answers `Ask` at once, and
    /// the mount process, which holds the request open, asks again until the user answers or
    /// the wait is over ([`crate::decider::AskedDecision`]).
    fn decide_waiting(&self, caller: &Caller, path: &[u8], op: Operation) -> Verdict {
        self.verdict(caller, path, op, true)
    }

    fn class_of(&self, path: &[u8]) -> PathClass {
        if path.is_empty() {
            return PathClass::Ordinary;
        }
        match NormalPath::parse(path).map(|p| {
            self.policy
                .read()
                .expect("the policy is not poisoned")
                .class_of(&p)
        }) {
            // The uncompressed class has no writer option yet (R-35 (8)): stored as ordinary.
            Ok(rules::PathClass::Ordinary | rules::PathClass::Uncompressed) => PathClass::Ordinary,
            // A path the policy cannot read is treated as the stricter class.
            _ => PathClass::Secret,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypthix_policy::identity::{ExeHash, FileId, ProgramId};

    fn me() -> Caller {
        Caller {
            pid: std::process::id(),
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        }
    }

    #[test]
    fn without_a_rule_a_secret_path_is_denied_and_the_rest_is_asked_about() {
        let decision = PolicyDecision::new(Policy::default()).expect("resolver");
        assert_eq!(
            decision.decide(&me(), b".env", Operation::Read),
            Verdict::Deny
        );
        assert_eq!(
            decision.decide(&me(), b"src/main.rs", Operation::Read),
            Verdict::Ask
        );
        assert_eq!(decision.class_of(b".env"), PathClass::Secret);
        assert_eq!(decision.class_of(b"src/main.rs"), PathClass::Ordinary);
        // The root is looked at and listed, and nothing else is done to it.
        assert_eq!(decision.decide(&me(), b"", Operation::List), Verdict::Allow);
        assert_eq!(decision.decide(&me(), b"", Operation::Write), Verdict::Deny);
    }

    #[test]
    fn a_caller_that_is_gone_another_user_or_a_bad_path_is_refused() {
        let decision = PolicyDecision::new(Policy::default()).expect("resolver");
        let mut gone = std::process::Command::new("true").spawn().expect("starts");
        let pid = gone.id();
        gone.wait().expect("reaped");
        let caller = Caller { pid, ..me() };
        assert_eq!(
            decision.decide(&caller, b"a", Operation::Read),
            Verdict::Deny
        );
        let other = Caller {
            uid: me().uid.wrapping_add(1),
            ..me()
        };
        assert_eq!(decision.decide(&other, b"", Operation::List), Verdict::Deny);
        assert_eq!(
            decision.decide(&me(), b"a/../b", Operation::Read),
            Verdict::Deny
        );
        assert_eq!(decision.class_of(b"a//b"), PathClass::Secret);
    }

    /// A caller the policy takes for an agent tree (the marker of Claude Code), and one that is
    /// no agent: made by hand, since the test itself may run inside a coding agent.
    fn identity(path: &str, byte: u8, agent: bool) -> ProcessIdentity {
        let program = ProgramId::new(
            FileId::new(1, u64::from(byte)),
            ExeHash::from_bytes([byte; 32]),
        );
        let mut who = ProcessIdentity::new(program, path.as_bytes().to_vec());
        who.exe_protected = true;
        who.pid = 4000 + u32::from(byte);
        if agent {
            who.evidence.markers.push("CLAUDECODE");
        }
        who
    }

    fn agents_on(text: &str) -> PolicyDecision {
        let decision =
            PolicyDecision::with_prompts(Policy::default(), Arc::new(PromptState::new()))
                .expect("resolver");
        decision
            .agents
            .store(true, std::sync::atomic::Ordering::SeqCst);
        decision.replace_policy(Policy::parse(text.as_bytes()).expect("policy"));
        decision
    }

    fn judge(d: &PolicyDecision, who: &ProcessIdentity, path: &[u8], op: Operation) -> Verdict {
        let normal = NormalPath::parse(path).expect("path");
        d.judge(
            who,
            &me(),
            path,
            &normal,
            operation(op).expect("known"),
            false,
        )
    }

    const CAT_SECRET: &str = "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/cat\"]\n[[rule]]\npath = \"app/.env\"\nallow = [\"/usr/bin/cat\"]\n";

    #[test]
    fn an_agent_tree_reads_and_writes_code_and_never_a_secret_and_its_accesses_are_fed() {
        let d = agents_on("version = 1\n");
        let agent = identity("/usr/bin/cat", 1, true);
        assert_eq!(
            judge(&d, &agent, b"app/src/a.rs", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(
            judge(&d, &agent, b"app/.env", Operation::Read),
            Verdict::Deny
        );
        assert_eq!(
            judge(&d, &agent, b"app/src/a.rs", Operation::Write),
            Verdict::Allow
        );
        assert_eq!(d.agent_names(), ["claude-code"]);
        let feed = d.agent_feed("claude-code", 10);
        assert_eq!(feed.len(), 3);
        assert_eq!(feed[0].path, b"app/src/a.rs");
        assert!(feed[0].allowed && !feed[1].allowed && feed[2].operation == 6);
        // A caller that is no agent is not in any feed.
        let plain = identity("/usr/bin/cat", 2, false);
        let _ = judge(&d, &plain, b"app/src/a.rs", Operation::Read);
        assert_eq!(d.agent_feed("claude-code", 10).len(), 3);
    }

    #[test]
    fn a_secret_read_in_a_project_an_agent_wrote_in_is_asked_about_and_lists_the_files() {
        let d = agents_on(CAT_SECRET);
        let agent = identity("/usr/bin/cat", 1, true);
        let cat = identity("/usr/bin/cat", 2, false);
        assert_eq!(
            judge(&d, &cat, b"app/.env", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(
            judge(&d, &agent, b"app/src/a.rs", Operation::Write),
            Verdict::Allow
        );
        assert_eq!(judge(&d, &cat, b"app/.env", Operation::Read), Verdict::Ask);
        // Another project and an ordinary read are not asked about.
        assert_eq!(
            judge(&d, &cat, b"other/src/a.rs", Operation::Read),
            Verdict::Allow
        );
        // The prompt of a waiting read names the changed file.
        let normal = NormalPath::parse(b"app/.env").expect("path");
        let _ = d.judge(
            &cat,
            &me(),
            b"app/.env",
            &normal,
            rules::Operation::Read,
            true,
        );
        let listed = d.prompts.queue.list(me().uid, d.prompts.now_ms());
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].subject.changed, b"app/src/a.rs");
        // A review forgets the changes; a later write taints again.
        d.clear_taint();
        assert_eq!(
            judge(&d, &cat, b"app/.env", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(
            judge(&d, &agent, b"app/src/b.rs", Operation::Write),
            Verdict::Allow
        );
        assert_eq!(judge(&d, &cat, b"app/.env", Operation::Read), Verdict::Ask);
    }

    #[test]
    fn a_denied_agent_write_taints_nothing_and_a_new_project_is_handed_to_the_log_once() {
        let d = agents_on(CAT_SECRET);
        let agent = identity("/usr/bin/cat", 1, true);
        // A steering file is refused to the tree, so no change was made.
        assert_eq!(
            judge(&d, &agent, b"app/.cursorrules", Operation::Write),
            Verdict::Deny
        );
        assert!(d.take_unsaved_taint().is_none());
        assert_eq!(
            judge(&d, &agent, b"app/src/a.rs", Operation::Write),
            Verdict::Allow
        );
        let set = d.take_unsaved_taint().expect("a new project");
        assert_eq!(set.projects.len(), 1);
        assert!(d.take_unsaved_taint().is_none(), "taken once");
        assert_eq!(
            judge(&d, &agent, b"app/src/b.rs", Operation::Write),
            Verdict::Allow
        );
        assert!(d.take_unsaved_taint().is_none(), "the same project");
        // A restart restores the set: the secret is asked about without a list.
        let again = agents_on(CAT_SECRET);
        again.restore_taint(&set);
        let cat = identity("/usr/bin/cat", 2, false);
        assert_eq!(
            judge(&again, &cat, b"app/.env", Operation::Read),
            Verdict::Ask
        );
        assert!(
            again.take_unsaved_taint().is_none(),
            "restoring is not news"
        );
    }

    #[test]
    fn lockfile_and_manifest_writes_of_an_agent_tree_are_counted_as_signals() {
        let d = agents_on("version = 1\n");
        let agent = identity("/usr/bin/cat", 1, true);
        for path in [&b"app/Cargo.lock"[..], b"app/Cargo.lock", b"app/Cargo.toml"] {
            assert_eq!(judge(&d, &agent, path, Operation::Write), Verdict::Allow);
        }
        assert_eq!(
            judge(&d, &agent, b"app/Cargo.lock", Operation::Read),
            Verdict::Allow
        );
        // The clock moves past the window so the summaries are ready.
        let mut ops: Vec<(u8, u64)> = d
            .prompts
            .take_summaries_at(u64::MAX / 2)
            .iter()
            .map(|s| (s.operation, s.count))
            .collect();
        ops.sort_unstable();
        assert_eq!(ops, [(OP_SIGNAL_LOCKFILE, 2), (OP_SIGNAL_MANIFEST, 1)]);
        // A plain program's write is no signal.
        let plain = identity("/usr/bin/cat", 2, false);
        let _ = judge(&d, &plain, b"app/Cargo.lock", Operation::Write);
        assert_eq!(d.prompts.take_summaries_at(u64::MAX / 2).len(), 0);
    }

    fn with_prompts() -> (PolicyDecision, Arc<PromptState>) {
        let prompts = Arc::new(PromptState::new());
        let decision = PolicyDecision::with_prompts(Policy::default(), Arc::clone(&prompts))
            .expect("resolver");
        (decision, prompts)
    }

    #[test]
    fn an_ask_opens_a_prompt_only_for_a_request_that_waits_and_names_the_asker() {
        let (decision, prompts) = with_prompts();
        let uid = me().uid;
        // A request that cannot wait opens nothing.
        assert_eq!(
            decision.decide(&me(), b"src/a.rs", Operation::Read),
            Verdict::Ask
        );
        assert_eq!(prompts.queue.list(uid, prompts.now_ms()).len(), 0);
        // One that waits opens one prompt, however often it asks again.
        for _ in 0..3 {
            assert_eq!(
                decision.decide_waiting(&me(), b"src/a.rs", Operation::Read),
                Verdict::Ask
            );
        }
        let open = prompts.queue.list(uid, prompts.now_ms());
        assert_eq!(open.len(), 1);
        let subject = &open[0].subject;
        assert_eq!(subject.pid, std::process::id());
        assert_eq!(subject.path, b"src/a.rs");
        assert_eq!(subject.operation, 5, "a read");
        assert!(subject.exe_path.ends_with(b"crypthixd") || !subject.exe_path.is_empty());
        assert_ne!(subject.program, [0; 32]);
    }

    #[test]
    fn a_metadata_request_that_is_asked_about_is_refused_and_opens_no_prompt() {
        let (decision, prompts) = with_prompts();
        for op in [Operation::Lookup, Operation::GetAttr, Operation::List] {
            assert_eq!(
                decision.decide_waiting(&me(), b"src/a.rs", op),
                Verdict::Deny,
                "{op:?}"
            );
        }
        assert_eq!(prompts.queue.list(me().uid, prompts.now_ms()).len(), 0);
    }

    #[test]
    fn the_answer_to_a_prompt_decides_the_next_request_of_that_process() {
        use crypthix_policy::prompts::Resolution;
        let (decision, prompts) = with_prompts();
        let uid = me().uid;
        for (resolution, verdict) in [
            (Resolution::Allow, Verdict::Allow),
            (Resolution::Deny, Verdict::Deny),
        ] {
            let path: &[u8] = if resolution == Resolution::Allow {
                b"one.txt"
            } else {
                b"two.txt"
            };
            assert_eq!(
                decision.decide_waiting(&me(), path, Operation::Read),
                Verdict::Ask
            );
            let id = prompts.queue.list(uid, prompts.now_ms())[0].id;
            prompts
                .queue
                .resolve(id, uid, resolution, prompts.now_ms())
                .expect("resolves");
            assert_eq!(decision.decide(&me(), path, Operation::Read), verdict);
            assert_eq!(
                decision.decide_waiting(&me(), path, Operation::Read),
                verdict
            );
            // Bound to the operation: another operation on the same path is asked again.
            if resolution == Resolution::Allow {
                assert_eq!(decision.decide(&me(), path, Operation::Write), Verdict::Ask);
            }
        }
    }

    #[test]
    fn every_kind_of_refusal_that_reached_the_policy_is_counted() {
        let now = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let clock = Arc::clone(&now);
        let prompts = Arc::new(PromptState::with_clock(Box::new(move || {
            clock.load(std::sync::atomic::Ordering::SeqCst)
        })));
        let decision = PolicyDecision::with_prompts(Policy::default(), Arc::clone(&prompts))
            .expect("resolver");
        let total = |now_ms: u64| {
            now.store(now_ms, std::sync::atomic::Ordering::SeqCst);
            prompts
                .take_summaries()
                .iter()
                .map(|s| s.count)
                .sum::<u64>()
        };
        // A metadata call on a path whose rule is `ask` is refused at once.
        assert_eq!(
            decision.decide(&me(), b"src/main.rs", Operation::Lookup),
            Verdict::Deny
        );
        assert_eq!(total(61_000), 1, "a lookup refused by an ask");
        // A caller whose user is not the one the kernel named.
        let mut stranger = me();
        stranger.uid = stranger.uid.wrapping_add(1);
        assert_eq!(
            decision.decide(&stranger, b"src/main.rs", Operation::Read),
            Verdict::Deny
        );
        assert_eq!(total(122_000), 1, "a caller of another user");
        // A path the policy cannot read.
        assert_eq!(
            decision.decide(&me(), b"a/../b", Operation::Read),
            Verdict::Deny
        );
        assert_eq!(total(183_000), 1, "a bad path");
    }

    #[test]
    fn denials_are_counted_for_the_log_by_hashes_and_never_as_one_entry_each() {
        let now = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let clock = Arc::clone(&now);
        let prompts = Arc::new(PromptState::with_clock(Box::new(move || {
            clock.load(std::sync::atomic::Ordering::SeqCst)
        })));
        let decision = PolicyDecision::with_prompts(Policy::default(), Arc::clone(&prompts))
            .expect("resolver");
        for _ in 0..1_000 {
            assert_eq!(
                decision.decide(&me(), b".env", Operation::Read),
                Verdict::Deny
            );
        }
        assert_eq!(
            prompts.take_summaries().len(),
            0,
            "the window is still open"
        );
        now.store(61_000, std::sync::atomic::Ordering::SeqCst);
        let summaries = prompts.take_summaries();
        // A request whose caller could not be read at that moment (the test process is read
        // while other tests start threads) is counted under no program: a second summary, and
        // never a lost count.
        assert!(
            !summaries.is_empty() && summaries.len() <= 2,
            "{}",
            summaries.len()
        );
        assert_eq!(summaries.iter().map(|s| s.count).sum::<u64>(), 1_000);
        for summary in &summaries {
            assert_eq!(summary.operation, 5);
            assert_eq!(
                summary.path,
                crypthix_policy::denylog::tagged_hash("path", b".env"),
                "a hash, never the path"
            );
        }
    }

    #[test]
    fn a_file_the_log_does_not_name_gives_the_defaults_and_a_notice_and_one_it_names_is_used() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!(
                "target/tmp-tests/policy-approved-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let owner = rustix::process::geteuid().as_raw();
        let file = dir.join("policy.toml");
        let text = "version = 1\n[[rule]]\npath = \"src/**\"\nallow = [\"/usr/bin/cat\"]\n";
        std::fs::write(&file, text).expect("write");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let prompts = || Arc::new(PromptState::new());
        // No file: the defaults, no notice.
        let missing = PolicyDecision::load_approved(&dir.join("none.toml"), owner, None, prompts())
            .expect("defaults");
        assert_eq!(missing.notice(), "");
        // A file the log says nothing about, or another hash: the defaults and the reason.
        for approved in [None, Some([9; 32])] {
            let refused = PolicyDecision::load_approved(&file, owner, approved, prompts())
                .expect("falls back");
            assert!(refused.notice().contains("not the policy the log records"));
            assert_eq!(refused.text(), (Vec::new(), [0; 32]));
            assert_eq!(
                refused.decide(&me(), b"src/a.rs", Operation::Read),
                Verdict::Ask,
                "the defaults ask"
            );
        }
        // The file the log names is used.
        let hash = rules::policy_hash(text.as_bytes());
        let used =
            PolicyDecision::load_approved(&file, owner, Some(hash), prompts()).expect("loads");
        assert_eq!(used.notice(), "");
        assert_eq!(used.text(), (text.as_bytes().to_vec(), hash));
        // A file anyone could write is refused outright, as before.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("mode");
        assert!(PolicyDecision::load_approved(&file, owner, Some(hash), prompts()).is_err());
        // A file the log names but that does not parse is refused too, not mounted around.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
        std::fs::write(&file, "version = 7\n").expect("write");
        let bad = rules::policy_hash(b"version = 7\n");
        assert!(PolicyDecision::load_approved(&file, owner, Some(bad), prompts()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

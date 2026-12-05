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

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crypthix_api::admin_channel::MAX_CHANGED;
use crypthix_fs::decision::{Caller, Decision, Operation, PathClass, Verdict};
use crypthix_log::{OP_SIGNAL_LOCKFILE, OP_SIGNAL_MANIFEST, OP_SIGNAL_STEERING};
use crypthix_policy::agent::FeedEntry;
use crypthix_policy::denylog::{Denial, tagged_hash};
use crypthix_policy::identity::{ProcessIdentity, ProgramId, Resolver};
use crypthix_policy::prompts::{MAX_TREE, Request as PromptRequest, Subject, TreeMember};
use crypthix_policy::rules::{
    self, NormalPath, Policy, PolicyError, Signal, Verdict as RuleVerdict, dependency_file,
};

use crate::prompts::PromptState;

/// The policy of one user's mount, with the resolver of its callers.
pub struct PolicyDecision {
    policy: RwLock<Policy>,
    resolver: Mutex<Resolver>,
    prompts: Arc<PromptState>,
    // The text in force and its hash (empty and all zero for the built-in defaults), and why a
    // file was not used, if it was not.
    text: Mutex<(Vec<u8>, [u8; 32])>,
    notice: Mutex<String>,
    cache: DeciderCache,
}

/// What the cache of answers did, for tests and for `status`.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct CacheStats {
    /// Answers taken from the cache.
    pub hits: u64,
    /// Answers the policy had to work out.
    pub misses: u64,
    /// Answers that were kept.
    pub entries: usize,
}

/// The file name of the program at `path`: what follows its last `/`.
fn exe_name(path: &[u8]) -> Vec<u8> {
    path.rsplit(|b| *b == b'/')
        .next()
        .unwrap_or_default()
        .to_vec()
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
        Ok(Self {
            policy: RwLock::new(policy),
            resolver: Mutex::new(resolver),
            prompts,
            text: Mutex::new((Vec::new(), [0; 32])),
            notice: Mutex::new(String::new()),
            cache: DeciderCache::default(),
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

    /// Whether `who` or one of its parents is in an agent's tree by the policy in force.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the policy, which is a bug.
    #[must_use]
    pub fn in_agent_tree(&self, who: &ProcessIdentity) -> bool {
        self.policy
            .read()
            .expect("the policy is not poisoned")
            .in_agent_tree(who)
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
        self.drop_answers();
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
        *self.policy.write().expect("the policy is not poisoned") = policy;
        self.drop_answers();
    }

    /// Bounds the cache of answers: how many it keeps and how long one is trusted.
    #[must_use]
    pub fn with_cache_limits(mut self, max_entries: usize, max_age: Duration) -> Self {
        self.cache.max_entries = max_entries;
        self.cache.max_age = max_age;
        self
    }

    /// What the cache of answers did.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the cache, which is a bug.
    #[must_use]
    pub fn cache_stats(&self) -> CacheStats {
        CacheStats {
            hits: self.cache.hits.load(Ordering::SeqCst),
            misses: self.cache.misses.load(Ordering::SeqCst),
            entries: self
                .cache
                .map
                .lock()
                .expect("the cache is not poisoned")
                .len(),
        }
    }

    /// Forgets every answer and every resolved caller: an approval, a revoke, an agent's scope,
    /// or the vault's lock state changed.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the cache or the resolver, which is a bug.
    pub fn invalidate(&self) {
        self.drop_answers();
        if let Ok(mut resolver) = self.resolver.lock() {
            resolver.invalidate();
        }
    }

    /// Drops every answer: the policy or what an answer depends on changed. An answer that was
    /// being worked out meanwhile is not kept ([`generation`](Self::generation)).
    fn drop_answers(&self) {
        self.cache.epoch.fetch_add(1, Ordering::SeqCst);
        self.cache
            .map
            .lock()
            .expect("the cache is not poisoned")
            .clear();
    }

    /// What every answer depends on besides the caller and the path: the policy and its text,
    /// and the agent scopes the launcher registered.
    fn generation(&self) -> (u64, u64) {
        (
            self.cache.epoch.load(Ordering::SeqCst),
            self.prompts.scopes.generation(),
        )
    }

    #[cfg(test)]
    fn set_test_hook(&self, hook: Box<dyn Fn(&Self) + Send + Sync>) {
        *self.cache.hook.lock().expect("hook") = Some(hook);
    }
}

/// What a request is answered for: the process by user, PID, start time and program, the
/// operation and the path. The answer is used only for an identity equal in every fact (its
/// executable by device, inode and hash, its launch, its agent evidence and its parents).
#[derive(PartialEq, Eq, Hash)]
struct Key {
    uid: u32,
    pid: u32,
    start_ticks: u64,
    program: ProgramId,
    op: u8,
    path: Vec<u8>,
}

/// What a hit does again, so that the feed, the notes, the signals and the deny counts are
/// those of a request that was worked out.
#[derive(Clone)]
struct Replay {
    agent: Option<String>,
    steering: bool,
    rule: RuleVerdict,
}

struct Entry {
    identity: Arc<ProcessIdentity>,
    replay: Replay,
    generation: (u64, u64),
    made: Instant,
}

/// The cache of answers: only `Allow` and `Deny` of the policy itself, never an `Ask` and never
/// a secret read a taint could turn into one.
struct DeciderCache {
    map: Mutex<HashMap<Key, Entry>>,
    /// Moves when the policy or its text changes or the cache is invalidated.
    epoch: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    max_entries: usize,
    max_age: Duration,
    #[cfg(test)]
    hook: Mutex<Option<Hook>>,
}

#[cfg(test)]
type Hook = Box<dyn Fn(&PolicyDecision) + Send + Sync>;

/// The most answers kept.
pub const CACHE_ENTRIES: usize = 4096;
/// The longest an answer is used.
pub const CACHE_AGE: Duration = Duration::from_secs(10);

impl Default for DeciderCache {
    fn default() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            epoch: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            max_entries: CACHE_ENTRIES,
            max_age: CACHE_AGE,
            #[cfg(test)]
            hook: Mutex::new(None),
        }
    }
}

impl DeciderCache {
    fn lookup(
        &self,
        key: &Key,
        identity: &Arc<ProcessIdentity>,
        generation: (u64, u64),
    ) -> Option<Replay> {
        let mut map = self.map.lock().expect("the cache is not poisoned");
        let entry = map.get(key)?;
        let good = entry.generation == generation
            && entry.made.elapsed() < self.max_age
            && (Arc::ptr_eq(&entry.identity, identity) || *entry.identity == **identity);
        if good {
            return Some(entry.replay.clone());
        }
        map.remove(key);
        None
    }

    fn insert(
        &self,
        key: Key,
        identity: &Arc<ProcessIdentity>,
        replay: Replay,
        generation: (u64, u64),
    ) {
        if self.max_entries == 0 {
            return;
        }
        let mut map = self.map.lock().expect("the cache is not poisoned");
        if map.len() >= self.max_entries {
            let age = self.max_age;
            map.retain(|_, e| e.generation == generation && e.made.elapsed() < age);
            if map.len() >= self.max_entries {
                map.clear();
            }
        }
        map.insert(
            key,
            Entry {
                identity: Arc::clone(identity),
                replay,
                generation,
                made: Instant::now(),
            },
        );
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
            Ok(mut resolver) => resolver.resolve_shared(caller.pid),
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
        self.judge_cached(&identity, caller, path, &normal, op, register)
    }

    /// As [`judge`](Self::judge), answered from the cache when the same program asked the same
    /// before and nothing the answer depends on changed since. A hit does again what the
    /// request did the first time, besides the policy's evaluation: the agent feed and notes,
    /// the signals and the deny count.
    fn judge_cached(
        &self,
        identity: &Arc<ProcessIdentity>,
        caller: &Caller,
        path: &[u8],
        normal: &NormalPath,
        op: rules::Operation,
        register: bool,
    ) -> Verdict {
        let generation = self.generation();
        let key = Key {
            uid: caller.uid,
            pid: identity.pid,
            start_ticks: identity.start_ticks,
            program: identity.program,
            op: operation_code(op),
            path: path.to_vec(),
        };
        if let Some(replay) = self.cache.lookup(&key, identity, generation) {
            self.cache.hits.fetch_add(1, Ordering::SeqCst);
            if let Some(name) = &replay.agent {
                self.note_agent(
                    name,
                    identity,
                    path,
                    normal,
                    op,
                    (replay.rule, replay.steering),
                );
            }
            return if replay.rule == RuleVerdict::Allow {
                Verdict::Allow
            } else {
                self.denied(identity, path, op);
                Verdict::Deny
            };
        }
        self.cache.misses.fetch_add(1, Ordering::SeqCst);
        let (verdict, replay) = self.judge_replay(identity, caller, path, normal, op, register);
        #[cfg(test)]
        if let Some(hook) = &*self.cache.hook.lock().expect("hook") {
            hook(self);
        }
        // An answer worked out while the policy or a scope changed is dropped, not kept.
        if let Some(replay) = replay
            && self.generation() == generation
        {
            self.cache.insert(key, identity, replay, generation);
        }
        verdict
    }

    /// The decision for a caller that is resolved: the policy's, with the agent tree's accesses
    /// fed and its writes noted (U1, M-24, M-6).
    #[cfg(test)]
    fn judge(
        &self,
        identity: &ProcessIdentity,
        caller: &Caller,
        path: &[u8],
        normal: &NormalPath,
        op: rules::Operation,
        register: bool,
    ) -> Verdict {
        self.judge_replay(identity, caller, path, normal, op, register)
            .0
    }

    /// As [`judge`](Self::judge), with what a repeat of the request would have to do again when
    /// the answer is one that may be kept (the policy's own `Allow` or `Deny`).
    fn judge_replay(
        &self,
        identity: &ProcessIdentity,
        caller: &Caller,
        path: &[u8],
        normal: &NormalPath,
        op: rules::Operation,
        register: bool,
    ) -> (Verdict, Option<Replay>) {
        // Only a launcher scope the installed command line registered lets a profile grant.
        let vouched;
        let identity = if identity.evidence.scopes.is_empty()
            && identity
                .ancestors
                .iter()
                .all(|a| a.evidence.scopes.is_empty())
        {
            identity
        } else {
            let mut copy = identity.clone();
            self.prompts.scopes.vouch_identity(&mut copy);
            vouched = copy;
            &vouched
        };
        let (mut verdict, agent, secret, steering) = {
            let policy = self.policy.read().expect("the policy is not poisoned");
            let evaluation = policy.evaluate(identity, normal, op);
            (
                evaluation.decision.verdict,
                evaluation.agent.map(|hit| hit.profile.name().to_owned()),
                policy.class_of(normal) == rules::PathClass::Secret,
                evaluation.decision.reason == rules::Reason::AgentSteering,
            )
        };
        let mut changed = Vec::new();
        let mut keep = true;
        if let Some(name) = &agent {
            self.note_agent(name, identity, path, normal, op, (verdict, steering));
        } else if secret
            && op == rules::Operation::Read
            && matches!(verdict, RuleVerdict::Allow | RuleVerdict::Ask)
        {
            // A secret read in a project that holds an agent's unreviewed changes is asked
            // about, whatever the rules say (M-24).
            // The answer depends on the taint, which an agent's writes change: not kept.
            keep = false;
            if let Some(list) = self.prompts.tainted_changes(normal) {
                verdict = RuleVerdict::Ask;
                changed = changed_line(&list);
            }
        }
        let replay =
            (keep && matches!(verdict, RuleVerdict::Allow | RuleVerdict::Deny)).then(|| Replay {
                agent: agent.clone(),
                steering,
                rule: verdict,
            });
        let answer = match verdict {
            RuleVerdict::Allow => Verdict::Allow,
            RuleVerdict::Ask => self.asked(identity, caller, path, op, register, changed),
            _ => {
                self.denied(identity, path, op);
                Verdict::Deny
            }
        };
        (answer, replay)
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
        (verdict, steering): (RuleVerdict, bool),
    ) {
        let allowed = verdict == RuleVerdict::Allow;
        let write = allowed && op == rules::Operation::Write;
        self.prompts.agent_access(
            name,
            FeedEntry {
                at: self.prompts.wall_seconds(),
                operation: operation_code(op),
                allowed,
                path: path.to_vec(),
                program: exe_name(&identity.exe_path),
            },
            write.then_some(normal),
        );
        if steering {
            // The agent tried to write its own configuration, a hook or a build script: a signal
            // of its own besides the denial (M-6, T-138).
            self.signal(identity, path, OP_SIGNAL_STEERING);
        }
        if !write {
            return;
        }
        let kind = match dependency_file(path) {
            Some(Signal::Lockfile) => OP_SIGNAL_LOCKFILE,
            Some(Signal::Manifest) => OP_SIGNAL_MANIFEST,
            _ => return,
        };
        self.signal(identity, path, kind);
    }

    /// Counts a guard signal of an agent tree's program, by hashes only.
    fn signal(&self, identity: &ProcessIdentity, path: &[u8], kind: u8) {
        self.prompts.deny(&Denial {
            program: *identity.program.hash.as_bytes(),
            path: tagged_hash("path", path),
            operation: kind,
            tree: &[],
        });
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

    /// A caller the policy takes for an agent tree that the launcher made (its control group,
    /// the proof that lets a profile grant), and one that is no agent: made by hand, since the
    /// test itself may run inside a coding agent.
    fn identity(path: &str, byte: u8, agent: bool) -> ProcessIdentity {
        let program = ProgramId::new(
            FileId::new(1, u64::from(byte)),
            ExeHash::from_bytes([byte; 32]),
        );
        let mut who = ProcessIdentity::new(program, path.as_bytes().to_vec());
        who.exe_protected = true;
        who.pid = 4000 + u32::from(byte);
        if agent {
            who.evidence.cgroup = Some(SCOPE.into());
            who.evidence.scopes = vec![crypthix_policy::identity::LauncherScope {
                path: SCOPE.into(),
                id: Some(5),
            }];
        }
        who
    }

    const SCOPE: &str = "/app.slice/crypthix-agent-claude-code-1a2b.scope";

    fn agents_on(text: &str) -> PolicyDecision {
        let decision =
            PolicyDecision::with_prompts(Policy::default(), Arc::new(PromptState::new()))
                .expect("resolver");
        decision
            .prompts
            .scopes
            .register(SCOPE, 5, (4001, 1))
            .expect("registers");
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

    fn wrapped(who: ProcessIdentity) -> Arc<ProcessIdentity> {
        Arc::new(who)
    }

    fn cached(
        d: &PolicyDecision,
        who: &Arc<ProcessIdentity>,
        path: &[u8],
        op: Operation,
    ) -> Verdict {
        let normal = NormalPath::parse(path).expect("path");
        d.judge_cached(
            who,
            &me(),
            path,
            &normal,
            operation(op).expect("known"),
            false,
        )
    }

    #[test]
    fn the_same_program_asking_the_same_twice_is_answered_from_the_cache() {
        let d = agents_on("version = 1\n");
        let agent = wrapped(identity("/usr/bin/cat", 1, true));
        assert_eq!(
            cached(&d, &agent, b"app/src/a.rs", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(d.cache_stats().hits, 0);
        assert_eq!(
            cached(&d, &agent, b"app/src/a.rs", Operation::Read),
            Verdict::Allow
        );
        let stats = d.cache_stats();
        assert_eq!((stats.hits, stats.misses, stats.entries), (1, 1, 1));
        // Another path, another operation or another program is a miss.
        let _ = cached(&d, &agent, b"app/src/b.rs", Operation::Read);
        let _ = cached(&d, &agent, b"app/src/a.rs", Operation::Write);
        let other = wrapped(identity("/usr/bin/cat", 2, true));
        let _ = cached(&d, &other, b"app/src/a.rs", Operation::Read);
        assert_eq!(d.cache_stats().hits, 1);
    }

    #[test]
    fn a_hit_feeds_and_counts_as_a_miss_does() {
        let d = agents_on("version = 1\n");
        let agent = wrapped(identity("/usr/bin/cat", 1, true));
        for _ in 0..3 {
            assert_eq!(
                cached(&d, &agent, b"app/src/a.rs", Operation::Read),
                Verdict::Allow
            );
            assert_eq!(
                cached(&d, &agent, b"app/.env", Operation::Read),
                Verdict::Deny
            );
        }
        assert_eq!(d.cache_stats().hits, 4);
        // Every access is in the feed, hit or not, with its answer.
        let feed = d.prompts.agent_feed("claude-code", 10);
        assert_eq!(feed.len(), 6);
        assert_eq!(feed.iter().filter(|e| e.allowed).count(), 3);
        // Every denial is counted for the log, hit or not.
        let denied: u64 = d
            .prompts
            .take_summaries_at(u64::MAX / 2)
            .iter()
            .map(|s| s.count)
            .sum();
        assert_eq!(denied, 3);
    }

    #[test]
    fn an_ask_is_never_cached() {
        let d = PolicyDecision::new(Policy::default()).expect("resolver");
        let plain = wrapped(identity("/usr/bin/cat", 2, false));
        for _ in 0..3 {
            assert_eq!(
                cached(&d, &plain, b"src/main.rs", Operation::Read),
                Verdict::Ask
            );
        }
        let stats = d.cache_stats();
        assert_eq!((stats.hits, stats.entries), (0, 0));
    }

    #[test]
    fn a_secret_read_that_a_taint_could_turn_into_an_ask_is_never_cached() {
        let d = agents_on(CAT_SECRET);
        let plain = wrapped(identity("/usr/bin/cat", 2, false));
        assert_eq!(
            cached(&d, &plain, b"app/.env", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(
            cached(&d, &plain, b"app/.env", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(d.cache_stats().hits, 0);
    }

    #[test]
    fn a_new_policy_a_new_text_and_an_invalidation_each_drop_the_answers() {
        let d = agents_on("version = 1\n");
        let plain = wrapped(identity("/usr/bin/cat", 2, false));
        let ask = |d: &PolicyDecision| cached(d, &plain, b"app/src/a.rs", Operation::Read);
        let allow_cat = "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/cat\"]\n";
        d.replace_policy(Policy::parse(allow_cat.as_bytes()).expect("policy"));
        assert_eq!(ask(&d), Verdict::Allow);
        assert_eq!(ask(&d), Verdict::Allow);
        assert_eq!(d.cache_stats().hits, 1);
        // The user takes the rule back: the next answer is the new policy's, at once.
        d.replace_policy(Policy::parse(b"version = 1\n").expect("policy"));
        assert_eq!(ask(&d), Verdict::Ask, "a stale Allow was served");
        d.replace_policy(Policy::parse(allow_cat.as_bytes()).expect("policy"));
        assert_eq!(ask(&d), Verdict::Allow);
        let before = d.cache_stats().misses;
        d.set_text(b"x".to_vec(), [1; 32]);
        assert_eq!(ask(&d), Verdict::Allow);
        assert_eq!(d.cache_stats().misses, before + 1, "set_text drops them");
        let _ = ask(&d);
        let before = d.cache_stats().misses;
        d.invalidate();
        assert_eq!(d.cache_stats().entries, 0);
        let _ = ask(&d);
        assert_eq!(d.cache_stats().misses, before + 1);
    }

    #[test]
    fn a_change_of_an_agents_scope_drops_the_answers() {
        let d = agents_on("version = 1\n");
        let agent = wrapped(identity("/usr/bin/cat", 1, true));
        assert_eq!(
            cached(&d, &agent, b"app/src/a.rs", Operation::Read),
            Verdict::Allow
        );
        // The scope is forgotten: the same caller is no longer vouched for, so its profile
        // grant is gone.
        d.prompts.scopes.prune(|_, _| false);
        assert_eq!(
            cached(&d, &agent, b"app/src/a.rs", Operation::Read),
            Verdict::Ask,
            "a stale Allow was served after the scope went"
        );
    }

    #[test]
    fn an_identity_that_differs_in_any_fact_is_not_answered_from_the_entry() {
        let d = agents_on("version = 1\n");
        let agent = identity("/usr/bin/cat", 1, true);
        let first = wrapped(agent.clone());
        assert_eq!(
            cached(&d, &first, b"app/src/a.rs", Operation::Read),
            Verdict::Allow
        );
        // The same process and program, now with a launch fact it did not have.
        let mut changed = agent;
        changed
            .launch
            .insert(crypthix_policy::identity::LaunchFlag::UnparsedArguments);
        let changed = wrapped(changed);
        let _ = cached(&d, &changed, b"app/src/a.rs", Operation::Read);
        assert_eq!(d.cache_stats().hits, 0);
        // The same process with another start time is another process (PID reuse).
        let mut reused = (*first).clone();
        reused.start_ticks += 1;
        let _ = cached(&d, &wrapped(reused), b"app/src/a.rs", Operation::Read);
        assert_eq!(d.cache_stats().hits, 0);
    }

    #[test]
    fn a_request_of_another_user_is_not_answered_from_the_entry() {
        let d = agents_on("version = 1\n");
        let agent = wrapped(identity("/usr/bin/cat", 1, true));
        let normal = NormalPath::parse(b"app/src/a.rs").expect("path");
        let ask = |uid| {
            let who = Caller { uid, ..me() };
            d.judge_cached(
                &agent,
                &who,
                b"app/src/a.rs",
                &normal,
                operation(Operation::Read).expect("known"),
                false,
            )
        };
        assert_eq!(ask(1000), Verdict::Allow);
        assert_eq!(ask(1000), Verdict::Allow);
        assert_eq!(d.cache_stats().hits, 1);
        let _ = ask(1001);
        assert_eq!(
            d.cache_stats().hits,
            1,
            "the user is part of what was asked"
        );
    }

    #[test]
    fn an_invalidation_also_drops_the_callers_the_resolver_kept() {
        let d = PolicyDecision::new(Policy::default()).expect("resolver");
        assert_eq!(d.decide(&me(), b".env", Operation::Read), Verdict::Deny);
        assert!(d.resolver.lock().expect("resolver").live_procs() > 0);
        d.invalidate();
        assert_eq!(d.resolver.lock().expect("resolver").live_procs(), 0);
        assert_eq!(d.cache_stats().entries, 0);
    }

    #[test]
    fn the_cache_is_bounded_in_size_and_in_age() {
        let d = agents_on("version = 1\n").with_cache_limits(4, std::time::Duration::from_secs(60));
        let agent = wrapped(identity("/usr/bin/cat", 1, true));
        for n in 0..20 {
            let path = format!("app/src/{n}.rs");
            let _ = cached(&d, &agent, path.as_bytes(), Operation::Read);
            assert!(d.cache_stats().entries <= 4, "{}", d.cache_stats().entries);
        }
        let d = agents_on("version = 1\n").with_cache_limits(4, std::time::Duration::ZERO);
        let _ = cached(&d, &agent, b"app/src/a.rs", Operation::Read);
        let _ = cached(&d, &agent, b"app/src/a.rs", Operation::Read);
        assert_eq!(d.cache_stats().hits, 0, "an entry past its age is not used");
    }

    #[test]
    fn an_answer_worked_out_under_an_older_policy_is_not_kept() {
        let allow_cat = "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/cat\"]\n";
        let d = agents_on(allow_cat);
        let plain = wrapped(identity("/usr/bin/cat", 2, false));
        // The rule is taken back while an answer is being worked out: the hook runs between
        // the generation read at the start and the insert at the end.
        let once = std::sync::atomic::AtomicBool::new(true);
        d.set_test_hook(Box::new(move |d| {
            if once.swap(false, std::sync::atomic::Ordering::SeqCst) {
                d.replace_policy(Policy::parse(b"version = 1\n").expect("policy"));
            }
        }));
        // The answer of the policy that was in force when the work began.
        assert_eq!(
            cached(&d, &plain, b"app/src/a.rs", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(d.cache_stats().entries, 0, "the late answer was kept");
        assert_eq!(
            cached(&d, &plain, b"app/src/a.rs", Operation::Read),
            Verdict::Ask,
            "a stale Allow was served"
        );
    }

    #[test]
    fn the_same_process_asking_through_the_resolver_is_answered_from_the_cache() {
        let d = PolicyDecision::new(Policy::default()).expect("resolver");
        for _ in 0..5 {
            assert_eq!(d.decide(&me(), b".env", Operation::Read), Verdict::Deny);
        }
        assert!(d.cache_stats().hits >= 3, "{:?}", d.cache_stats());
    }

    #[test]
    fn the_name_of_a_program_is_what_follows_the_last_slash() {
        assert_eq!(exe_name(b"/usr/bin/cat"), b"cat");
        assert_eq!(exe_name(b"cat"), b"cat");
        assert_eq!(exe_name(b"/usr/bin/"), b"");
        assert_eq!(exe_name(b""), b"");
    }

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
        assert_eq!(d.prompts.agent_names(), ["claude-code"]);
        let feed = d.prompts.agent_feed("claude-code", 10);
        assert_eq!(feed.len(), 3);
        assert_eq!(feed[0].path, b"app/src/a.rs");
        // The feed names the program of the tree that asked: `cat`, not its folder (A5, F22).
        assert!(feed.iter().all(|entry| entry.program == b"cat"));
        assert!(feed[0].allowed && !feed[1].allowed && feed[2].operation == 6);
        // A caller that is no agent is not in any feed.
        let plain = identity("/usr/bin/cat", 2, false);
        let _ = judge(&d, &plain, b"app/src/a.rs", Operation::Read);
        assert_eq!(d.prompts.agent_feed("claude-code", 10).len(), 3);
    }

    /// A decider without `CAP_DAC_READ_SEARCH` cannot read `environ` of another user's process:
    /// the resolver then marks the launch unreadable, and no grant of any rule applies to it
    /// (R-81: the demo's guest gives the capability, the shipped unit does not).
    #[test]
    fn a_caller_whose_environment_cannot_be_read_is_never_granted_by_a_rule() {
        use crypthix_policy::identity::LaunchFlag;
        let d = agents_on(
            "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/cat\"]\n\
             [[rule]]\npath = \"**/.env\"\nallow = [\"/usr/bin/cat\"]\n",
        );
        let mut blind = identity("/usr/bin/cat", 3, false);
        blind.launch.insert(LaunchFlag::EnvironmentUnreadable);
        for path in [&b"app/.env"[..], b"app/src/a.rs"] {
            let verdict = judge(&d, &blind, path, Operation::Read);
            assert_ne!(
                verdict,
                Verdict::Allow,
                "{}: an unreadable environment fails closed",
                String::from_utf8_lossy(path)
            );
        }
        assert_eq!(
            judge(&d, &blind, b"app/.env", Operation::Read),
            Verdict::Deny
        );
        // The same program with a readable launch is granted by the same rules.
        let seen = identity("/usr/bin/cat", 3, false);
        assert_eq!(
            judge(&d, &seen, b"app/.env", Operation::Read),
            Verdict::Allow
        );
    }

    #[test]
    fn a_scope_the_command_line_did_not_register_gets_no_code_grant_through_the_decider() {
        let d = agents_on("version = 1\n");
        let mut forged = identity("/usr/bin/cat", 1, true);
        forged.evidence.scopes[0].id = Some(6);
        assert_eq!(
            judge(&d, &forged, b"app/src/a.rs", Operation::Read),
            Verdict::Ask,
            "code is asked about, as for an unknown program"
        );
        assert_eq!(
            judge(&d, &forged, b"app/.env", Operation::Read),
            Verdict::Deny,
            "secrets stay closed to it"
        );
        // The right scope and inode, but a process that joined it: the launcher (4001) is not
        // among its parents, so it gets nothing either.
        let joined = identity("/usr/bin/cat", 2, true);
        assert_eq!(
            judge(&d, &joined, b"app/src/a.rs", Operation::Read),
            Verdict::Ask,
            "a process that wrote itself into the scope is not the launch"
        );
        let launched = identity("/usr/bin/cat", 1, true);
        assert_eq!(
            judge(&d, &launched, b"app/src/a.rs", Operation::Read),
            Verdict::Allow
        );
    }

    #[test]
    fn a_program_whose_parent_is_the_agents_executable_is_in_the_tree_and_judged_as_part_of_it() {
        use crypthix_policy::identity::Ancestor;
        let d = agents_on("version = 1\n");
        let mut child = identity("/usr/bin/cat", 5, false);
        let parent = identity("/home/u/.local/share/claude/versions/2.1.0", 6, false);
        child
            .ancestors
            .push(Ancestor::new(1, 1, parent.program, parent.exe_path));
        assert_eq!(
            judge(&d, &child, b"app/.env", Operation::Read),
            Verdict::Deny
        );
        // The executable's name is a claim any program can make: it closes, and grants nothing.
        assert_eq!(
            judge(&d, &child, b"app/src/a.rs", Operation::Read),
            Verdict::Ask
        );
        assert_eq!(d.prompts.agent_names(), ["claude-code"]);
        // The same program with another parent is no agent: the plain rules ask.
        let other = identity("/usr/bin/cat", 5, false);
        assert_eq!(
            judge(&d, &other, b"app/src/a.rs", Operation::Read),
            Verdict::Ask
        );
    }

    #[test]
    fn a_program_that_sets_the_agents_marker_is_closed_out_of_secrets_and_gains_no_code() {
        let d = agents_on(CAT_SECRET);
        let mut claim = identity("/usr/bin/cat", 7, false);
        claim.evidence.markers.push("CLAUDECODE");
        assert_eq!(
            judge(&d, &claim, b"app/.env", Operation::Read),
            Verdict::Deny
        );
        // The rule that names `cat` still decides ordinary paths: the claim adds nothing.
        let unknown = identity("/home/u/x/steal", 8, false);
        let mut spoof = unknown;
        spoof.evidence.markers.push("CLAUDECODE");
        assert_eq!(
            judge(&d, &spoof, b"app/src/a.rs", Operation::Read),
            Verdict::Ask
        );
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
        // Another project is not asked about, and neither is an ordinary read in this one.
        assert_eq!(
            judge(&d, &cat, b"other/src/a.rs", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(
            judge(&d, &cat, b"app/src/b.rs", Operation::Read),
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
        assert!(d.prompts.clear_taint_seen(d.prompts.agent_writes()));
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
        assert!(d.prompts.take_unsaved_taint().is_none());
        assert_eq!(
            judge(&d, &agent, b"app/src/a.rs", Operation::Write),
            Verdict::Allow
        );
        let set = d.prompts.take_unsaved_taint().expect("a new project");
        assert_eq!(set.projects.len(), 1);
        assert!(d.prompts.take_unsaved_taint().is_none(), "taken once");
        assert_eq!(
            judge(&d, &agent, b"app/src/b.rs", Operation::Write),
            Verdict::Allow
        );
        assert!(d.prompts.take_unsaved_taint().is_none(), "the same project");
        // A restart restores the set: the secret is asked about without a list.
        let again = agents_on(CAT_SECRET);
        again.prompts.restore_taint(&set);
        let cat = identity("/usr/bin/cat", 2, false);
        assert_eq!(
            judge(&again, &cat, b"app/.env", Operation::Read),
            Verdict::Ask
        );
        assert!(
            again.prompts.take_unsaved_taint().is_none(),
            "restoring is not news"
        );
    }

    #[test]
    fn a_refused_steering_write_of_an_agent_tree_is_a_signal_besides_the_denial() {
        let d = agents_on("version = 1\n");
        let agent = identity("/usr/bin/cat", 1, true);
        for path in [&b"app/CLAUDE.md"[..], b"app/.claude/settings.json"] {
            assert_eq!(judge(&d, &agent, path, Operation::Write), Verdict::Deny);
        }
        // A read of it is no signal; a plain program's refused write is no agent's signal.
        let _ = judge(&d, &agent, b"app/CLAUDE.md", Operation::Read);
        let plain = identity("/usr/bin/cat", 2, false);
        let _ = judge(&d, &plain, b"app/CLAUDE.md", Operation::Write);
        let mut ops: Vec<(u8, u64)> = d
            .prompts
            .take_summaries_at(u64::MAX / 2)
            .iter()
            .map(|s| (s.operation, s.count))
            .collect();
        ops.sort_unstable();
        // One summary for each path: two agent denials, one plain denial, two signals.
        assert_eq!(
            ops,
            [
                (6, 1),
                (6, 1),
                (6, 1),
                (OP_SIGNAL_STEERING, 1),
                (OP_SIGNAL_STEERING, 1)
            ]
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

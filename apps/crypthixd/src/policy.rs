//! The decision of the mount, from the per-program policy (A2, M-3, M-15, M-23).
//!
//! Every request of the kernel that names a path is decided here: the calling process is
//! resolved from the request's process ID (its executable by device, inode and content hash,
//! its launch, its namespaces), and the user's policy decides what that program may do with the
//! path. A caller that cannot be resolved (gone, changed while it was read, unreadable), a path
//! the policy cannot read and an operation it does not know are refused. `ask` is passed on as
//! it is, and the mount treats it as a refusal until prompts exist (A3).
//!
//! The policy is the user's `config/policy.toml` in the vault folder, loaded by
//! [`load_policy_file`], which refuses a file anyone but the daemon's user could have written.
//! With no file the built-in defaults apply: secret paths are denied and every other path is
//! asked about, so with no rule nothing is served.

use std::path::Path;
use std::sync::Mutex;

use crypthix_fs::decision::{Caller, Decision, Operation, PathClass, Verdict};
use crypthix_policy::identity::Resolver;
use crypthix_policy::rules::{
    self, NormalPath, Policy, PolicyError, Verdict as RuleVerdict, load_policy_file,
};

/// The policy of one user's mount, with the resolver of its callers.
pub struct PolicyDecision {
    policy: Policy,
    resolver: Mutex<Resolver>,
}

impl PolicyDecision {
    /// Decides by `policy`.
    ///
    /// # Errors
    ///
    /// A text when this process's own namespaces cannot be read, so no caller could be placed.
    pub fn new(policy: Policy) -> Result<Self, String> {
        let resolver =
            Resolver::new().map_err(|e| format!("the caller's identity cannot be read: {e}"))?;
        Ok(Self {
            policy,
            resolver: Mutex::new(resolver),
        })
    }

    /// Decides by the policy file at `file`, owned by `owner` (the daemon's user), or by the
    /// built-in defaults when there is no such file.
    ///
    /// # Errors
    ///
    /// A text when the file is there and refused (another owner, group or other permission bits,
    /// a link, a second name, a size over the limit, a syntax error): the mount is not made, it
    /// does not fall back to the defaults.
    pub fn load(file: &Path, owner: u32) -> Result<Self, String> {
        let policy = match std::fs::symlink_metadata(file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Policy::default(),
            _ => load_policy_file(file, owner).map_err(|e: PolicyError| {
                format!("the policy file is refused, so nothing is mounted: {e}")
            })?,
        };
        Self::new(policy)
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

impl Decision for PolicyDecision {
    fn decide(&self, caller: &Caller, path: &[u8], op: Operation) -> Verdict {
        let Some(op) = operation(op) else {
            return Verdict::Deny;
        };
        let identity = match self.resolver.lock() {
            Ok(mut resolver) => resolver.resolve(caller.pid),
            Err(_) => return Verdict::Deny,
        };
        // The process must still be the user the kernel named in the request (its file-system
        // user, the one the kernel checks against the mount).
        let Ok(identity) = identity else {
            return Verdict::Deny;
        };
        if identity.uids[3] != caller.uid {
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
        let Ok(path) = NormalPath::parse(path) else {
            return Verdict::Deny;
        };
        match self.policy.decide(&identity, &path, op).verdict {
            RuleVerdict::Allow => Verdict::Allow,
            RuleVerdict::Ask => Verdict::Ask,
            _ => Verdict::Deny,
        }
    }

    fn class_of(&self, path: &[u8]) -> PathClass {
        if path.is_empty() {
            return PathClass::Ordinary;
        }
        match NormalPath::parse(path).map(|p| self.policy.class_of(&p)) {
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

    #[test]
    fn a_policy_file_that_is_missing_gives_the_defaults_and_one_that_is_refused_mounts_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!(
                "target/tmp-tests/policy-load-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let owner = rustix::process::geteuid().as_raw();
        let file = dir.join("policy.toml");
        let missing = PolicyDecision::load(&file, owner).expect("defaults");
        assert_eq!(
            missing.decide(&me(), b".env", Operation::Read),
            Verdict::Deny
        );
        std::fs::write(&file, "version = 1\n").expect("write");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("mode");
        let refused = PolicyDecision::load(&file, owner).map(|_| ());
        assert!(refused.is_err_and(|why| why.contains("refused")));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
        assert!(PolicyDecision::load(&file, owner).is_ok());
        std::fs::write(&file, "version = 7\n").expect("write");
        assert!(PolicyDecision::load(&file, owner).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

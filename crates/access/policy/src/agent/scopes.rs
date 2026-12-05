//! The launcher scopes the daemon registered: a control group named like the ones
//! `crypthix agent run` makes proves an agent's tree only for denial. It grants the profile's
//! code access only when the scope was registered by the installed command line, by the
//! inode of its directory, which same-user code cannot make up for a scope it created itself.

use std::sync::Mutex;

use crate::agent::matcher::launcher_name;
use crate::identity::{AgentEvidence, LauncherScope};

/// The most scopes kept; the oldest is dropped for a new one.
pub const MAX_SCOPES: usize = 256;

/// Why a registration is refused.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScopeError {
    /// The path is not a plain control group path ending in a launcher scope.
    NotAScope,
}

/// The scopes registered for one user.
#[derive(Debug, Default)]
pub struct ScopeRegistry {
    entries: Mutex<Vec<(String, u64)>>,
}

/// Each launcher-named segment of `cgroup` with the identity `stat` gives for the path up to it.
pub fn launcher_scopes(cgroup: &str, stat: impl Fn(&str) -> Option<u64>) -> Vec<LauncherScope> {
    let mut path = String::new();
    let mut found = Vec::new();
    for segment in cgroup.split('/').filter(|s| !s.is_empty()) {
        path.push('/');
        path.push_str(segment);
        if launcher_name(segment).is_some() {
            found.push(LauncherScope {
                id: stat(&path),
                path: path.clone(),
            });
        }
    }
    found
}

/// Where the control group file system is mounted.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The inode of the directory of the control group `path` (a plain absolute path) under
/// [`CGROUP_ROOT`], or `None` when it is not plain or cannot be read.
#[must_use]
pub fn cgroup_dir_id(path: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;

    let rest = path.strip_prefix('/')?;
    if rest
        .split('/')
        .any(|s| s == ".." || s == "." || (s.is_empty() && !rest.is_empty()))
    {
        return None;
    }
    std::fs::symlink_metadata(format!("{CGROUP_ROOT}/{rest}"))
        .ok()
        .map(|meta| meta.ino())
}

/// Whether `path` is absolute and plain and ends in a launcher scope the command line makes.
fn is_scope_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let mut last = "";
    for segment in rest.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        last = segment;
    }
    last.strip_suffix(".scope").is_some() && launcher_name(last).is_some()
}

impl ScopeRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Vec<(String, u64)>> {
        self.entries.lock().expect("the scopes are not poisoned")
    }

    /// Registers the scope at `path` whose directory has inode `id`.
    ///
    /// # Errors
    ///
    /// [`ScopeError::NotAScope`] for a path that is not a plain launcher scope.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the registry, which is a bug.
    pub fn register(&self, path: &str, id: u64) -> Result<(), ScopeError> {
        if !is_scope_path(path) {
            return Err(ScopeError::NotAScope);
        }
        let mut entries = self.entries();
        entries.retain(|(p, _)| p != path);
        if entries.len() >= MAX_SCOPES {
            entries.remove(0);
        }
        entries.push((path.to_owned(), id));
        Ok(())
    }

    /// Sets `evidence.registered`: whether the outermost launcher scope, the one the matcher
    /// reads, is registered with the inode the resolver just read.
    pub fn vouch(&self, evidence: &mut AgentEvidence) {
        let entries = self.entries();
        evidence.registered = evidence.scopes.first().is_some_and(|scope| {
            scope
                .id
                .is_some_and(|id| entries.iter().any(|(p, i)| *p == scope.path && *i == id))
        });
    }

    /// Vouches for the scopes in the evidence of `who` and of each of its parents.
    pub fn vouch_identity(&self, who: &mut crate::identity::ProcessIdentity) {
        self.vouch(&mut who.evidence);
        for parent in &mut who.ancestors {
            self.vouch(&mut parent.evidence);
        }
    }

    /// Forgets every scope that `alive` says is gone or has another inode now.
    pub fn prune(&self, alive: impl Fn(&str, u64) -> bool) {
        self.entries().retain(|(path, id)| alive(path, *id));
    }

    /// How many scopes are registered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries().len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: &str =
        "/user.slice/user-1000.slice/user@1000.service/app.slice/crypthix-agent-codex-1a2b.scope";

    fn evidence(path: &str, id: Option<u64>) -> AgentEvidence {
        AgentEvidence {
            cgroup: Some(path.to_owned()),
            scopes: vec![LauncherScope {
                path: path.to_owned(),
                id,
            }],
            ..AgentEvidence::default()
        }
    }

    #[test]
    fn an_unregistered_scope_is_not_vouched_for() {
        let registry = ScopeRegistry::new();
        let mut seen = evidence(SCOPE, Some(7));
        registry.vouch(&mut seen);
        assert!(!seen.registered, "a scope anyone can make grants nothing");
    }

    #[test]
    fn a_registered_scope_is_vouched_for_by_path_and_inode() {
        let registry = ScopeRegistry::new();
        registry.register(SCOPE, 7).expect("registers");
        let mut seen = evidence(SCOPE, Some(7));
        registry.vouch(&mut seen);
        assert!(seen.registered);
        // The same name with another inode, no inode, or another path is another cgroup.
        for other in [
            evidence(SCOPE, Some(8)),
            evidence(SCOPE, None),
            evidence(&SCOPE.replace("1a2b", "1a2c"), Some(7)),
        ] {
            let mut other = other;
            registry.vouch(&mut other);
            assert!(!other.registered, "{:?}", other.scopes);
        }
    }

    #[test]
    fn only_the_outermost_launcher_scope_counts() {
        let registry = ScopeRegistry::new();
        let inner = format!("{SCOPE}/crypthix-agent-codex-99.scope");
        registry.register(&inner, 9).expect("registers");
        let mut seen = evidence(&inner, Some(9));
        seen.scopes.insert(
            0,
            LauncherScope {
                path: SCOPE.to_owned(),
                id: Some(7),
            },
        );
        registry.vouch(&mut seen);
        assert!(
            !seen.registered,
            "a forged outer scope is the one the matcher reads"
        );
    }

    #[test]
    fn a_path_that_is_not_a_plain_launcher_scope_is_refused() {
        let registry = ScopeRegistry::new();
        for bad in [
            "",
            "relative/crypthix-agent-codex-1.scope",
            "/a/../crypthix-agent-codex-1.scope",
            "/a//crypthix-agent-codex-1.scope",
            "/a/crypthix-agent-codex-1",
            "/a/other.scope",
            "/a/crypthix-agent-codex-1.scope/",
            "/",
        ] {
            assert_eq!(
                registry.register(bad, 1),
                Err(ScopeError::NotAScope),
                "{bad:?}"
            );
        }
        assert!(registry.is_empty());
    }

    #[test]
    fn a_scope_that_ended_is_forgotten_and_its_inode_is_not_trusted_again() {
        let registry = ScopeRegistry::new();
        registry.register(SCOPE, 7).expect("registers");
        registry.prune(|_, _| false);
        assert!(registry.is_empty());
        // A later cgroup with the same name and the reused inode is not the registered one.
        let mut seen = evidence(SCOPE, Some(7));
        registry.vouch(&mut seen);
        assert!(!seen.registered);
        // A scope that is alive and unchanged stays.
        registry.register(SCOPE, 7).expect("registers");
        registry.prune(|path, id| path == SCOPE && id == 7);
        assert_eq!(registry.len(), 1);
        registry.prune(|_, id| id != 7);
        assert!(registry.is_empty(), "another inode behind the path");
    }

    #[test]
    fn a_control_group_directory_has_an_inode_and_a_path_that_climbs_has_none() {
        if !std::path::Path::new(CGROUP_ROOT).is_dir() {
            return;
        }
        assert!(cgroup_dir_id("/").is_some_and(|id| id != 0));
        assert_eq!(cgroup_dir_id("/no-such-group"), None);
        assert_eq!(cgroup_dir_id("/../etc"), None);
        assert_eq!(cgroup_dir_id("relative"), None);
    }

    #[test]
    fn the_registry_is_bounded_and_drops_the_oldest() {
        let registry = ScopeRegistry::new();
        for n in 0..=MAX_SCOPES {
            let path = format!("/a/crypthix-agent-codex-{n:x}.scope");
            registry.register(&path, n as u64 + 1).expect("registers");
        }
        assert_eq!(registry.len(), MAX_SCOPES);
        let mut first = evidence("/a/crypthix-agent-codex-0.scope", Some(1));
        registry.vouch(&mut first);
        assert!(!first.registered, "the oldest went");
        let last = format!("/a/crypthix-agent-codex-{MAX_SCOPES:x}.scope");
        let mut newest = evidence(&last, Some(MAX_SCOPES as u64 + 1));
        registry.vouch(&mut newest);
        assert!(newest.registered);
        // Registering the same scope twice keeps one entry.
        registry
            .register(&last, MAX_SCOPES as u64 + 1)
            .expect("again");
        assert_eq!(registry.len(), MAX_SCOPES);
    }

    #[test]
    fn the_segments_of_a_cgroup_are_read_with_the_identity_of_their_directories() {
        let stat = |path: &str| (path == SCOPE).then_some(42_u64);
        let found = launcher_scopes(SCOPE, stat);
        assert_eq!(
            found,
            vec![LauncherScope {
                path: SCOPE.to_owned(),
                id: Some(42)
            }]
        );
        // A scope whose directory cannot be read has no identity, so it can never be registered.
        let nothing = launcher_scopes(SCOPE, |_| None);
        assert_eq!(nothing[0].id, None);
        // Other segments are not scopes, and a folder the fallback makes counts without `.scope`.
        assert_eq!(
            launcher_scopes("/user.slice/session-3.scope", stat).len(),
            0
        );
        let nested = format!("{SCOPE}/crypthix-agent-claude-code-5/leaf");
        let two = launcher_scopes(&nested, |_| Some(1));
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].path, SCOPE);
        assert!(two[1].path.ends_with("crypthix-agent-claude-code-5"));
        assert!(launcher_name("crypthix-agent-codex-1.scope").is_some());
    }
}

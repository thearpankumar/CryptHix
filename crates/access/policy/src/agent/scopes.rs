//! The launcher scopes the daemon registered: a control group named like the ones
//! `crypthix agent run` makes proves an agent's tree only for denial. It grants the profile's
//! code access only when the scope was registered by the installed command line, by the
//! inode of its directory, which same-user code cannot make up for a scope it created itself.

use std::sync::Mutex;

use crate::agent::matcher::launcher_name;
use crate::identity::{AgentEvidence, LauncherScope};

/// The most scopes kept; a new one past this is refused, so no repeat launch can push out a
/// running agent's registration (R-80).
pub const MAX_SCOPES: usize = 256;

/// Why a registration is refused.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScopeError {
    /// The path is not a plain control group path ending in a launcher scope.
    NotAScope,
    /// [`MAX_SCOPES`] live scopes are registered already.
    Full,
}

/// The process that registered a scope: its ID and start time. Only it and what it starts are
/// the launch the registration grants to, so a process that wrote its own ID into the scope's
/// `cgroup.procs` is not (R-80).
pub type Launcher = (u32, u64);

#[derive(Debug)]
struct Entry {
    path: String,
    id: u64,
    launcher: Launcher,
}

/// The scopes registered for one user.
#[derive(Debug, Default)]
pub struct ScopeRegistry {
    entries: Mutex<Vec<Entry>>,
    generation: std::sync::atomic::AtomicU64,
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

    fn entries(&self) -> std::sync::MutexGuard<'_, Vec<Entry>> {
        self.entries.lock().expect("the scopes are not poisoned")
    }

    /// Registers the scope at `path` whose directory has inode `id`, made by `launcher`.
    ///
    /// # Errors
    ///
    /// [`ScopeError::NotAScope`] for a path that is not a plain launcher scope, and
    /// [`ScopeError::Full`] when [`MAX_SCOPES`] other scopes are registered.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the registry, which is a bug.
    pub fn register(&self, path: &str, id: u64, launcher: Launcher) -> Result<(), ScopeError> {
        if !is_scope_path(path) {
            return Err(ScopeError::NotAScope);
        }
        let mut entries = self.entries();
        entries.retain(|e| e.path != path);
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if entries.len() >= MAX_SCOPES {
            return Err(ScopeError::Full);
        }
        entries.push(Entry {
            path: path.to_owned(),
            id,
            launcher,
        });
        Ok(())
    }

    /// Sets `evidence.registered`: whether the outermost launcher scope, the one the matcher
    /// reads, is registered with the inode the resolver just read, and `lineage` (the process
    /// and its parents, as ID and start time) holds the launcher that registered it.
    pub fn vouch(&self, evidence: &mut AgentEvidence, lineage: &[Launcher]) {
        let entries = self.entries();
        evidence.registered = evidence.scopes.first().is_some_and(|scope| {
            scope.id.is_some_and(|id| {
                entries
                    .iter()
                    .any(|e| e.path == scope.path && e.id == id && lineage.contains(&e.launcher))
            })
        });
    }

    /// Vouches for the scopes in the evidence of `who` and of each of its parents.
    pub fn vouch_identity(&self, who: &mut crate::identity::ProcessIdentity) {
        if who.evidence.scopes.is_empty()
            && who.ancestors.iter().all(|a| a.evidence.scopes.is_empty())
        {
            return;
        }
        let mut lineage: Vec<Launcher> = vec![(who.pid, who.start_ticks)];
        lineage.extend(who.ancestors.iter().map(|a| (a.pid, a.start_ticks)));
        self.vouch(&mut who.evidence, &lineage);
        for parent in &mut who.ancestors {
            self.vouch(&mut parent.evidence, &lineage);
        }
    }

    /// Forgets every scope that `alive` says is gone or has another inode now.
    pub fn prune(&self, alive: impl Fn(&str, u64) -> bool) {
        let mut entries = self.entries();
        let before = entries.len();
        entries.retain(|e| alive(&e.path, e.id));
        if entries.len() != before {
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// A number that changes whenever the set of scopes does (a scope registered or forgotten),
    /// so a decision made from the scopes can be told from one made before the change.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::SeqCst)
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
    #[test]
    fn the_generation_moves_when_a_scope_is_registered_or_forgotten() {
        let scopes = ScopeRegistry::new();
        let start = scopes.generation();
        let path = "/app.slice/crypthix-agent-claude-code-1a2b.scope";
        scopes.register(path, 5, (1, 1)).expect("registers");
        let registered = scopes.generation();
        assert_ne!(registered, start);
        scopes.prune(|_, _| true);
        assert_eq!(scopes.generation(), registered, "nothing was forgotten");
        scopes.prune(|_, _| false);
        assert_ne!(scopes.generation(), registered);
    }

    use super::*;

    const LAUNCHER: Launcher = (100, 5000);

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
        registry.vouch(&mut seen, &[LAUNCHER]);
        assert!(!seen.registered, "a scope anyone can make grants nothing");
    }

    #[test]
    fn a_registered_scope_is_vouched_for_by_path_and_inode() {
        let registry = ScopeRegistry::new();
        registry.register(SCOPE, 7, LAUNCHER).expect("registers");
        let mut seen = evidence(SCOPE, Some(7));
        registry.vouch(&mut seen, &[LAUNCHER]);
        assert!(seen.registered);
        // The same name with another inode, no inode, or another path is another cgroup.
        for other in [
            evidence(SCOPE, Some(8)),
            evidence(SCOPE, None),
            evidence(&SCOPE.replace("1a2b", "1a2c"), Some(7)),
        ] {
            let mut other = other;
            registry.vouch(&mut other, &[LAUNCHER]);
            assert!(!other.registered, "{:?}", other.scopes);
        }
    }

    #[test]
    fn only_the_outermost_launcher_scope_counts() {
        let registry = ScopeRegistry::new();
        let inner = format!("{SCOPE}/crypthix-agent-codex-99.scope");
        registry.register(&inner, 9, LAUNCHER).expect("registers");
        let mut seen = evidence(&inner, Some(9));
        seen.scopes.insert(
            0,
            LauncherScope {
                path: SCOPE.to_owned(),
                id: Some(7),
            },
        );
        registry.vouch(&mut seen, &[LAUNCHER]);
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
                registry.register(bad, 1, LAUNCHER),
                Err(ScopeError::NotAScope),
                "{bad:?}"
            );
        }
        assert!(registry.is_empty());
    }

    #[test]
    fn a_scope_that_ended_is_forgotten_and_its_inode_is_not_trusted_again() {
        let registry = ScopeRegistry::new();
        registry.register(SCOPE, 7, LAUNCHER).expect("registers");
        registry.prune(|_, _| false);
        assert!(registry.is_empty());
        // A later cgroup with the same name and the reused inode is not the registered one.
        let mut seen = evidence(SCOPE, Some(7));
        registry.vouch(&mut seen, &[LAUNCHER]);
        assert!(!seen.registered);
        // A scope that is alive and unchanged stays.
        registry.register(SCOPE, 7, LAUNCHER).expect("registers");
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
    fn the_registry_is_bounded_and_refuses_a_new_scope_instead_of_dropping_a_running_one() {
        let registry = ScopeRegistry::new();
        for n in 0..MAX_SCOPES {
            let path = format!("/a/crypthix-agent-codex-{n:x}.scope");
            registry
                .register(&path, n as u64 + 1, LAUNCHER)
                .expect("registers");
        }
        let extra = format!("/a/crypthix-agent-codex-{MAX_SCOPES:x}.scope");
        assert_eq!(
            registry.register(&extra, 9999, LAUNCHER),
            Err(ScopeError::Full)
        );
        assert_eq!(registry.len(), MAX_SCOPES);
        let mut first = evidence("/a/crypthix-agent-codex-0.scope", Some(1));
        registry.vouch(&mut first, &[LAUNCHER]);
        assert!(first.registered, "a running agent keeps its registration");
        // The same scope again replaces its entry and is not a new one.
        registry
            .register("/a/crypthix-agent-codex-0.scope", 1, LAUNCHER)
            .expect("again");
        assert_eq!(registry.len(), MAX_SCOPES);
        // An ended scope that is pruned makes room.
        registry.prune(|_, id| id != 2);
        registry.register(&extra, 9999, LAUNCHER).expect("room");
    }

    #[test]
    fn a_process_that_joined_the_scope_without_the_launcher_above_it_is_not_vouched_for() {
        let registry = ScopeRegistry::new();
        registry.register(SCOPE, 7, LAUNCHER).expect("registers");
        let mut joined = evidence(SCOPE, Some(7));
        // Same-user code wrote its own ID into the scope's cgroup.procs: no launcher above it, or
        // the launcher's ID with another start time (a reused ID).
        registry.vouch(&mut joined, &[(4242, 9)]);
        assert!(!joined.registered);
        registry.vouch(&mut joined, &[(LAUNCHER.0, LAUNCHER.1 + 1)]);
        assert!(!joined.registered);
        registry.vouch(&mut joined, &[(4242, 9), LAUNCHER]);
        assert!(
            joined.registered,
            "a descendant of the launcher is in the launch"
        );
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

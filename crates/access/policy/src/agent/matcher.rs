//! Telling an agent's tree from other processes (M-4).

use crate::agent::AgentProfile;
use crate::identity::{AgentEvidence, Ancestry, ProcessIdentity};

/// What made a process an agent.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proof {
    /// A cgroup that `crypthix agent run` made and the daemon registered.
    Cgroup,
    /// A cgroup named like one `crypthix agent run` makes that nobody registered: anyone can make
    /// one, so it only closes paths.
    Scope,
    /// The executable's name or path.
    Exe,
    /// The executable's content hash.
    Hash,
    /// A script among an interpreter's arguments.
    Script,
    /// An environment marker.
    Marker,
    /// Part of the tree could not be read, or the chain was cut at the resolver's depth, so an
    /// agent above it cannot be ruled out.
    Unreadable,
}

/// A match: the profile, what proved it and how far up the match was found.
#[derive(Clone, Copy, Debug)]
pub struct AgentHit<'a> {
    /// The profile that matched.
    pub profile: &'a AgentProfile,
    /// What proved it.
    pub proof: Proof,
    /// 0 when the caller itself matched, n when its n-th parent did.
    pub depth: usize,
}

impl AgentHit<'_> {
    /// Whether the proof may let the profile's `allow` list grant: a launcher cgroup or a pinned
    /// hash. A name, a path, a variable or a script among the arguments is something any program
    /// can claim for itself, so those only close paths (M-85).
    #[must_use]
    pub fn grants(&self) -> bool {
        matches!(self.proof, Proof::Cgroup | Proof::Hash)
    }
}

/// The scope or folder prefix of a cgroup `crypthix agent run` makes.
const CGROUP_PREFIX: &str = "crypthix-agent-";

/// The name a launcher cgroup segment carries (`crypthix-agent-<name>-<id>.scope` or the same
/// without `.scope`), or `Some("")` when it has none, or `None` when the segment is not ours.
pub(crate) fn launcher_name(segment: &str) -> Option<&str> {
    let rest = segment.strip_prefix(CGROUP_PREFIX)?;
    let rest = rest.strip_suffix(".scope").unwrap_or(rest);
    Some(rest.rsplit_once('-').map_or("", |(name, _id)| name))
}

fn lower_eq(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Whether the components of `path` hold the run `want` (already lower case), in a row.
fn holds_run(path: &[u8], want: &[Vec<u8>]) -> bool {
    let have: Vec<&[u8]> = path
        .split(|byte| *byte == b'/')
        .filter(|p| !p.is_empty())
        .collect();
    !want.is_empty()
        && have.windows(want.len()).any(|window| {
            window
                .iter()
                .zip(want)
                .all(|(part, wanted)| lower_eq(part, wanted))
        })
}

struct Seen<'a> {
    exe_path: &'a [u8],
    hash: &'a crate::identity::ExeHash,
    evidence: &'a AgentEvidence,
}

fn proof_of(profile: &AgentProfile, seen: &Seen<'_>) -> Option<Proof> {
    let base = seen
        .exe_path
        .rsplit(|byte| *byte == b'/')
        .next()
        .unwrap_or_default();
    if profile.hashes.contains(seen.hash) {
        Some(Proof::Hash)
    } else if profile.names.iter().any(|name| lower_eq(name, base))
        || profile
            .exe_parts
            .iter()
            .any(|run| holds_run(seen.exe_path, run))
    {
        Some(Proof::Exe)
    } else if seen
        .evidence
        .script_args
        .iter()
        .any(|arg| profile.script_parts.iter().any(|run| holds_run(arg, run)))
    {
        Some(Proof::Script)
    } else if seen
        .evidence
        .markers
        .iter()
        .any(|m| profile.markers.contains(m))
    {
        Some(Proof::Marker)
    } else {
        None
    }
}

/// The first match of `caller` or its parents against `profiles`, with `generic` for a cgroup of
/// ours that no profile names or an unreadable tree. Each source of evidence is judged alone: one
/// that cannot be read is no evidence either way, so it never cancels another that can (M-4,
/// fail closed).
pub(crate) fn find<'a>(
    profiles: &'a [AgentProfile],
    generic: &'a AgentProfile,
    caller: &ProcessIdentity,
) -> Option<AgentHit<'a>> {
    // A policy always holds the built-in profiles; none is a policy made for a test that runs
    // inside a coding agent (`test-support`), which sees plain rules.
    if profiles.is_empty() {
        return None;
    }
    let mut seen: Vec<Seen<'_>> = vec![Seen {
        exe_path: &caller.exe_path,
        hash: &caller.program.hash,
        evidence: &caller.evidence,
    }];
    seen.extend(caller.ancestors.iter().map(|a| Seen {
        exe_path: &a.exe_path,
        hash: &a.program.hash,
        evidence: &a.evidence,
    }));
    for (depth, process) in seen.iter().enumerate() {
        if let Some(cgroup) = &process.evidence.cgroup
            && let Some(name) = cgroup.split('/').find_map(launcher_name)
        {
            let profile = profiles.iter().find(|p| p.name == name).unwrap_or(generic);
            // Only a scope the daemon registered grants; one anybody can make only closes.
            let proof = if process.evidence.registered {
                Proof::Cgroup
            } else {
                Proof::Scope
            };
            return Some(AgentHit {
                profile,
                proof,
                depth,
            });
        }
        if let Some(hit) = profiles
            .iter()
            .find_map(|profile| proof_of(profile, process).map(|proof| (profile, proof)))
        {
            return Some(AgentHit {
                profile: hit.0,
                proof: hit.1,
                depth,
            });
        }
    }
    // Part of the tree is unknown: the chain was cut at the resolver's depth, a parent could not
    // be read, or a control group could not. The agent may be above the cut or hidden in what
    // could not be read, so doubt closes: the caller is a generic agent, which denies secrets
    // and steering writes and grants nothing (R4, M-85).
    let unknown =
        caller.ancestry != Ancestry::Complete || seen.iter().any(|p| p.evidence.cgroup_unreadable);
    unknown.then_some(AgentHit {
        profile: generic,
        proof: Proof::Unreadable,
        depth: seen.len().saturating_sub(1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::builtin_profiles;
    use crate::identity::{Ancestor, Ancestry, ExeHash, LaunchFlags, Placement, ProgramId};
    use crate::rules::program_ref::test_support::identity;

    const SCOPE: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/crypthix-agent-claude-code-1a2b.scope";

    fn parent(path: &str, byte: u8) -> Ancestor {
        let base = identity(path, byte);
        Ancestor {
            pid: u32::from(byte),
            start_ticks: 1,
            program: base.program,
            exe_path: base.exe_path,
            launch: LaunchFlags::none(),
            placement: Placement::Host,
            evidence: crate::identity::AgentEvidence::default(),
        }
    }

    fn found(caller: &ProcessIdentity) -> Option<(String, Proof, usize)> {
        let profiles = builtin_profiles();
        let generic = AgentProfile::empty("agent");
        find(&profiles, &generic, caller)
            .map(|hit| (hit.profile.name().to_owned(), hit.proof, hit.depth))
    }

    #[test]
    fn every_name_a_profile_may_have_is_read_back_from_the_launchers_scope() {
        use crate::agent::{MAX_AGENT_NAME, is_agent_name};
        for name in [
            "claude-code",
            "my_bot",
            "bot-1a2b",
            &"z".repeat(MAX_AGENT_NAME),
        ] {
            assert!(is_agent_name(name), "{name}");
            let scope = format!("crypthix-agent-{name}-9f.scope");
            assert_eq!(launcher_name(&scope), Some(name), "{scope}");
        }
        assert!(!is_agent_name(&"z".repeat(MAX_AGENT_NAME + 1)));
        assert!(!is_agent_name("-x") && !is_agent_name("") && !is_agent_name("A"));
    }

    #[test]
    fn an_agent_by_its_own_executable() {
        let mut caller = identity("/home/u/.local/share/claude/versions/2.1.0", 1);
        assert_eq!(found(&caller), Some(("claude-code".into(), Proof::Exe, 0)));
        caller.exe_path = b"/usr/bin/CLAUDE".to_vec();
        assert_eq!(found(&caller), Some(("claude-code".into(), Proof::Exe, 0)));
        caller.exe_path = b"/home/u/.local/share/cursor-agent/versions/9/node".to_vec();
        assert_eq!(found(&caller), Some(("cursor".into(), Proof::Exe, 0)));
        caller.exe_path = b"/opt/node_modules/@openai/codex/vendor/x/codex".to_vec();
        assert_eq!(found(&caller), Some(("codex".into(), Proof::Exe, 0)));
    }

    #[test]
    fn a_program_the_agent_starts_is_matched_through_any_ancestor() {
        let mut cat = identity("/usr/bin/cat", 1);
        cat.ancestors = vec![
            parent("/usr/bin/bash", 2),
            parent("/usr/bin/bash", 3),
            parent("/usr/lib/claude/versions/1", 4),
            parent("/usr/lib/systemd/systemd", 5),
        ];
        assert_eq!(found(&cat), Some(("claude-code".into(), Proof::Exe, 3)));
        cat.ancestors.truncate(2);
        assert_eq!(found(&cat), None, "no agent above");
    }

    #[test]
    fn an_agent_run_by_node_is_matched_by_its_script_in_any_ancestor() {
        let mut node = parent("/usr/bin/node", 7);
        node.evidence.script_args = vec![
            b"/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js".to_vec(),
            b"--resume".to_vec(),
        ];
        let mut python = identity("/usr/bin/python3", 1);
        python.ancestors = vec![parent("/usr/bin/sh", 2), node.clone()];
        assert_eq!(
            found(&python),
            Some(("claude-code".into(), Proof::Script, 2))
        );
        // Another script under node is not an agent.
        node.evidence.script_args = vec![b"/home/u/app/server.js".to_vec()];
        python.ancestors = vec![node];
        assert_eq!(found(&python), None);
        // A package of a similar name is not the agent's.
        let mut other = parent("/usr/bin/node", 8);
        other.evidence.script_args =
            vec![b"/x/node_modules/@anthropic-ai/claude-codex/cli.js".to_vec()];
        python.ancestors = vec![other];
        assert_eq!(found(&python), None);
    }

    #[test]
    fn a_scope_nobody_registered_is_an_agent_that_grants_nothing() {
        let mut cat = identity("/usr/bin/cat", 1);
        cat.evidence.cgroup = Some(SCOPE.to_owned());
        assert_eq!(found(&cat), Some(("claude-code".into(), Proof::Scope, 0)));
        let profiles = builtin_profiles();
        let generic = AgentProfile::empty("agent");
        let hit = find(&profiles, &generic, &cat).expect("matches");
        assert!(!hit.grants(), "a forged scope grants nothing");
        cat.evidence.registered = true;
        let hit = find(&profiles, &generic, &cat).expect("matches");
        assert!(hit.grants());
        // The registration of a parent's scope belongs to that parent's evidence only.
        let mut child = identity("/usr/bin/cat", 1);
        let mut up = parent("/usr/bin/bash", 2);
        up.evidence.cgroup = Some(SCOPE.to_owned());
        child.ancestors = vec![up];
        assert_eq!(found(&child), Some(("claude-code".into(), Proof::Scope, 1)));
        child.ancestors[0].evidence.registered = true;
        assert_eq!(
            found(&child),
            Some(("claude-code".into(), Proof::Cgroup, 1))
        );
    }

    #[test]
    fn the_cgroup_of_the_launcher_marks_the_caller_and_names_the_profile() {
        let mut cat = identity("/usr/bin/cat", 1);
        cat.evidence.registered = true;
        cat.evidence.cgroup = Some(SCOPE.to_owned());
        assert_eq!(found(&cat), Some(("claude-code".into(), Proof::Cgroup, 0)));
        // The cgroup of a parent counts as well.
        let mut deep = identity("/usr/bin/cat", 1);
        let mut up = parent("/usr/bin/bash", 2);
        up.evidence.cgroup = Some("/a/crypthix-agent-codex-77.scope/x".to_owned());
        up.evidence.registered = true;
        deep.ancestors = vec![up];
        assert_eq!(found(&deep), Some(("codex".into(), Proof::Cgroup, 1)));
        // An unknown name is an agent without a profile of its own.
        cat.evidence.cgroup = Some("/a/crypthix-agent-mybot-9.scope".to_owned());
        assert_eq!(found(&cat), Some(("agent".into(), Proof::Cgroup, 0)));
        // The cgroup API fallback makes a folder, not a scope.
        cat.evidence.cgroup = Some("/user.slice/crypthix-agent-cursor-5".to_owned());
        assert_eq!(found(&cat), Some(("cursor".into(), Proof::Cgroup, 0)));
    }

    #[test]
    fn look_alike_cgroups_and_paths_are_not_agents() {
        for cgroup in [
            "/a/crypthix-agentx-1.scope",
            "/a/my-crypthix-agent-1.scope",
            "/a/crypthix-agent",
            "/a/crypthix.agent-1.scope",
            "/user.slice",
        ] {
            let mut cat = identity("/usr/bin/cat", 1);
            cat.evidence.cgroup = Some(cgroup.to_owned());
            assert_eq!(found(&cat), None, "{cgroup}");
        }
        for exe in [
            "/usr/bin/claudette",
            "/usr/bin/codex2",
            "/home/u/claude/notes.txt",
        ] {
            assert_eq!(found(&identity(exe, 1)), None, "{exe}");
        }
    }

    #[test]
    fn a_marker_proves_an_agent_when_nothing_else_is_readable() {
        let mut cat = identity("/usr/bin/cat", 1);
        cat.evidence.cgroup_unreadable = true;
        cat.ancestry = Ancestry::Unreadable;
        cat.evidence.markers = vec!["CLAUDECODE"];
        assert_eq!(found(&cat), Some(("claude-code".into(), Proof::Marker, 0)));
        // A marker on a parent counts too (an exec with a cleaned environment).
        let mut child = identity("/usr/bin/cat", 1);
        let mut up = parent("/usr/bin/sh", 2);
        up.evidence.markers = vec!["CODEX_SANDBOX_NETWORK_DISABLED"];
        child.ancestors = vec![up];
        assert_eq!(found(&child), Some(("codex".into(), Proof::Marker, 1)));
    }

    #[test]
    fn evidence_that_cannot_be_read_never_cancels_evidence_that_can() {
        let mut caller = identity("/usr/bin/claude", 1);
        caller.evidence.cgroup_unreadable = true;
        caller.evidence.cmdline_unreadable = true;
        caller.ancestry = Ancestry::TooDeep;
        assert_eq!(found(&caller), Some(("claude-code".into(), Proof::Exe, 0)));
    }

    #[test]
    fn a_tree_that_cannot_be_read_to_its_top_is_a_generic_agent_that_grants_nothing() {
        // A chain cut at the resolver's depth hides what is above it (R-65).
        let mut deep = identity("/usr/bin/cat", 1);
        deep.ancestry = Ancestry::TooDeep;
        assert_eq!(found(&deep), Some(("agent".into(), Proof::Unreadable, 0)));
        // So does a parent that could not be inspected, and a control group that could not be read.
        let mut cut = identity("/usr/bin/cat", 1);
        cut.ancestors = vec![parent("/usr/bin/sh", 2)];
        cut.ancestry = Ancestry::Unreadable;
        assert_eq!(found(&cut), Some(("agent".into(), Proof::Unreadable, 1)));
        let mut no_group = identity("/usr/bin/cat", 1);
        no_group.evidence.cgroup_unreadable = true;
        assert_eq!(found(&no_group).map(|hit| hit.1), Some(Proof::Unreadable));
        let mut up = parent("/usr/bin/sh", 2);
        up.evidence.cgroup_unreadable = true;
        let mut child = identity("/usr/bin/cat", 1);
        child.ancestors = vec![up];
        assert_eq!(found(&child).map(|hit| hit.1), Some(Proof::Unreadable));
        // A tree read to its top, with an interpreter whose script is hidden, is not doubt.
        let mut node = identity("/usr/bin/node", 1);
        node.evidence.cmdline_unreadable = true;
        assert_eq!(found(&node), None);
        // Positive evidence wins over doubt, and doubt never grants.
        let generic = AgentProfile::empty("agent");
        let hit = AgentHit {
            profile: &generic,
            proof: Proof::Unreadable,
            depth: 0,
        };
        assert!(!hit.grants());
    }

    #[test]
    fn a_pinned_hash_matches_whatever_the_file_is_called() {
        let mut profile = AgentProfile::empty("mine");
        profile.hashes.push(ExeHash::from_bytes([9; 32]));
        let caller = identity("/home/u/renamed", 9);
        assert_eq!(
            caller.program,
            ProgramId {
                file: caller.program.file,
                hash: ExeHash::from_bytes([9; 32])
            }
        );
        let generic = AgentProfile::empty("agent");
        let profiles = [profile];
        let hit = find(&profiles, &generic, &caller).expect("matches");
        assert_eq!((hit.profile.name(), hit.proof), ("mine", Proof::Hash));
        assert!(find(&profiles, &generic, &identity("/home/u/renamed", 8)).is_none());
    }
}

//! The built-in profiles: Claude Code, Cursor and Codex (U1).
//!
//! The names and paths are those of the agents' own installers and packages (the native
//! `~/.local/share/claude/versions/<v>`, the npm packages `@anthropic-ai/claude-code` and
//! `@openai/codex`, Cursor's `~/.local/share/cursor-agent/versions/<v>`), plus the environment
//! variables they export to commands. A renamed or copied executable is not matched by these
//! (R-65); the cgroup of `crypthix agent run` and the hash of a user profile are the ways round.

use crate::agent::AgentProfile;

/// The paths a built-in profile gives its tree: every ordinary path, so that the programs an
/// agent starts (`cat`, `python`, `git`) work on code without a prompt for each. Secret paths,
/// steering files and the policy's `deny_under_agents` rules stay refused whatever this says.
const CODE: [&str; 1] = ["**"];

/// The built-in profiles, always present in a policy; a user profile cannot take their names.
pub(crate) fn builtin_profiles() -> Vec<AgentProfile> {
    vec![
        AgentProfile::built_in(
            "claude-code",
            &["claude"],
            &["claude/versions", "@anthropic-ai/claude-code"],
            &["@anthropic-ai/claude-code"],
            &["CLAUDECODE"],
            &CODE,
        ),
        AgentProfile::built_in(
            "cursor",
            &["cursor", "cursor-agent"],
            &["cursor-agent"],
            &["cursor-agent"],
            &[],
            &CODE,
        ),
        AgentProfile::built_in(
            "codex",
            &["codex"],
            &["@openai/codex"],
            &["@openai/codex"],
            &["CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED"],
            &CODE,
        ),
    ]
}

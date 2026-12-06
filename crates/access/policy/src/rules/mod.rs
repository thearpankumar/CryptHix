//! The per-program policy engine (A2): rules by program and path.

mod agent_add;
mod always_rule;
mod change;
mod class;
mod decide;
mod decision;
mod defaults;
mod leak;
mod mcp;
mod normal_path;
mod path_error;
mod pattern;
mod pattern_index;
pub(crate) mod policy;
mod policy_error;
#[cfg(target_os = "linux")]
mod policy_file;
mod presets;
pub(crate) mod program_ref;
mod revoke;
mod signal;

pub use agent_add::{AgentAddError, add_agent_profiles};
pub use always_rule::{AlwaysError, add_always_rule};
pub use change::{ChangeKind, classify_change};
pub use class::PathClass;
pub use decide::Evaluation;
pub use decision::{Decision, Operation, Reason, Verdict};
pub use leak::{
    BadShadow, MAX_SHADOW_EXTRAS, MAX_SHADOW_PATTERN, SHADOW_LIST_VERSION, SHADOW_PATTERNS,
    ShadowSet,
};
pub use normal_path::{MAX_SEGMENTS, NormalPath};
pub use path_error::PathError;
pub use pattern::{MAX_PATTERN_LEN, MAX_PATTERN_SEGMENTS, Pattern};
pub use pattern_index::PatternIndex;
pub use policy::{
    MAX_MCP_PROFILES, MAX_POLICY_BYTES, MAX_PROGRAMS, MAX_PROGRAMS_PER_LIST, MAX_RULES, Policy,
};
pub use policy_error::PolicyError;
#[cfg(target_os = "linux")]
pub use policy_file::{load_approved_policy, load_policy_file, policy_hash, read_policy_file};
pub use program_ref::{
    MAX_PROGRAM_PATH, ProgramKind, ProgramRef, SYSTEM_PREFIXES, UnknownKind, launch_is_untrusted,
    launch_is_untrusted_for_secrets, launch_is_untrusted_for_steering,
};
pub(crate) use program_ref::{program_stem, search_dir_is_protected};
pub use revoke::{
    RevokeError, StandingRule, Withdrawn, revoke_rule, standing_rules, withdraw_program,
};
pub use signal::{Signal, dependency_file};

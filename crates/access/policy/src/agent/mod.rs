//! Agent profiles (U1, M-4): which processes are an AI coding agent's tree, and what the tree
//! may reach.

mod builtin;
mod matcher;
mod profile;

pub(crate) use builtin::builtin_profiles;
pub(crate) use matcher::find;
pub use matcher::{AgentHit, Proof};
pub use profile::{AgentProfile, MAX_AGENT_MATCHES, MAX_AGENT_PROFILES, RawAgent};

//! Agent profiles (U1, M-4): which processes are an AI coding agent's tree, and what the tree
//! may reach.

mod builtin;
mod feed;
mod matcher;
mod profile;

pub(crate) use builtin::builtin_profiles;
pub use feed::{
    Feed, FeedEntry, MAX_FEED_AGENTS, MAX_FEED_ENTRIES, MAX_FEED_PATH, MAX_FEED_PROGRAM,
};
pub(crate) use matcher::find;
pub use matcher::{AgentHit, Proof};
pub use profile::{
    AgentProfile, MAX_AGENT_MATCHES, MAX_AGENT_NAME, MAX_AGENT_PROFILES, RawAgent, is_agent_name,
};

//! Program identity, access rules, agent profiles and prompts.
//!
//! [`identity`] resolves who is calling (M-2, M-3, M-17, M-20); the policy engine decides what
//! that caller may do with a path (A2). The built-in secret-path presets, the `[[mcp]]` profiles
//! and the withdrawal of secret grants under lifecycle scripts and an unsafe `PATH` belong to
//! [`rules`] (U2, M-65 to M-67).

pub mod agent;
pub mod denylog;
pub mod identity;
pub mod prompts;
pub mod rules;
pub mod taint;

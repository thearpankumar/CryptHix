//! Program identity, access rules, agent profiles and prompts.
//!
//! [`identity`] resolves who is calling (M-2, M-3, M-17, M-20); the policy engine decides what
//! that caller may do with a path (A2).

pub mod identity;
pub mod rules;

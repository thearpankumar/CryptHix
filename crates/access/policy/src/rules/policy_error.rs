//! Why a policy was refused.

use std::error::Error;
use std::fmt;

/// A policy text or file that was refused. The text of an error is fixed and never quotes the
/// file; `rule` is the zero-based index of the rule, program or list at fault.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PolicyError {
    /// The text is longer than the limit.
    TooLarge,
    /// The text is not UTF-8.
    Encoding,
    /// The text is not valid TOML.
    Syntax,
    /// A key is unknown, missing or of the wrong type.
    Schema,
    /// `version` is not 1.
    Version,
    /// More rules, programs or program lists than the limits allow.
    TooMany,
    /// A rule's pattern is not valid.
    Pattern {
        /// The rule.
        rule: u32,
    },
    /// A rule's project is not a valid path.
    Project {
        /// The rule.
        rule: u32,
    },
    /// A program reference is not valid, or names a file in a place a user can write.
    Program {
        /// The rule or program entry.
        rule: u32,
    },
    /// A program pinned by hash is not declared with its kind.
    Undeclared {
        /// The rule.
        rule: u32,
    },
    /// An MCP profile has no usable name or secret (T-72).
    Mcp {
        /// The profile.
        rule: u32,
    },
    /// A secret of an MCP profile has a wildcard, a class, a brace or an escape in it: a profile
    /// names its secrets in full and never matches them (T-72).
    McpGlob {
        /// The profile.
        rule: u32,
    },
    /// An `[[agent]]` profile has no usable name, matches nothing, takes a built-in name or has
    /// an entry that is not valid (U1).
    Agent {
        /// The profile.
        rule: u32,
    },
    /// The file is not owned by the daemon, is writable by others, is a link, or is in a
    /// directory others can write (M-7).
    Untrusted,
    /// The file could not be read.
    Unreadable,
    /// The file's hash is not the one the log names as approved (M-7).
    NotApproved,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::TooLarge => f.write_str("policy too large"),
            PolicyError::Encoding => f.write_str("policy is not UTF-8"),
            PolicyError::Syntax => f.write_str("policy syntax error"),
            PolicyError::Schema => f.write_str("policy key unknown, missing or of the wrong type"),
            PolicyError::Version => f.write_str("policy version not supported"),
            PolicyError::TooMany => f.write_str("policy has too many entries"),
            PolicyError::Pattern { rule } => write!(f, "invalid pattern in rule {rule}"),
            PolicyError::Project { rule } => write!(f, "invalid project in rule {rule}"),
            PolicyError::Program { rule } => write!(f, "invalid program in entry {rule}"),
            PolicyError::Undeclared { rule } => write!(f, "undeclared hash program in rule {rule}"),
            PolicyError::Mcp { rule } => write!(f, "invalid MCP profile {rule}"),
            PolicyError::McpGlob { rule } => {
                write!(f, "wildcard in a secret of MCP profile {rule}")
            }
            PolicyError::Agent { rule } => write!(f, "invalid agent profile {rule}"),
            PolicyError::Untrusted => f.write_str("policy file is not owned by the daemon"),
            PolicyError::Unreadable => f.write_str("policy file cannot be read"),
            PolicyError::NotApproved => f.write_str(
                "policy file is not the policy the log records as approved: it was changed outside \
                 the API, so the built-in defaults apply",
            ),
        }
    }
}

impl Error for PolicyError {}

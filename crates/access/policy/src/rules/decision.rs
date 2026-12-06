//! What the policy answers.

use crate::rules::PathClass;

/// What the caller wants to do with a path. Lookups, listings and attributes are decided like
/// reads, so a program that may not read a secret does not even learn that it exists (M-23).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Operation {
    /// Resolving a name in its directory.
    Lookup,
    /// Listing a directory.
    ListDir,
    /// Reading attributes.
    GetAttr,
    /// Reading an extended attribute.
    GetXattr,
    /// Opening or reading content.
    Read,
    /// Creating, writing, truncating, renaming, deleting or changing attributes.
    Write,
}

impl Operation {
    /// Whether the operation reads no content.
    #[must_use]
    pub const fn is_metadata(self) -> bool {
        matches!(
            self,
            Operation::Lookup | Operation::ListDir | Operation::GetAttr | Operation::GetXattr
        )
    }
}

/// The answer.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Verdict {
    /// Serve it.
    Allow,
    /// Refuse it.
    Deny,
    /// No rule decides: the user is asked (A3, not part of this crate yet).
    Ask,
}

/// Why, as a fixed code that carries no path. The order is only a fixed tie-break between
/// rules of one rank and one verdict.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Reason {
    /// A rule names the program and allows it.
    RuleAllow,
    /// A rule names the program and denies it.
    RuleDeny,
    /// A rule says to ask.
    RuleAsk,
    /// Secret path, and no rule allows the program (the default).
    DefaultSecret,
    /// Not a secret path, and no rule names the program (the default).
    UnknownProgram,
    /// The caller is in a namespace other than the daemon's (M-3, OQ-3).
    ForeignNamespace,
    /// The caller was launched in a way that makes it untrusted (M-17).
    UntrustedLaunch,
    /// A rule names the program by a path, and the file the caller runs is one a user could have
    /// replaced (M-3, T-04).
    UnprotectedProgram,
    /// A steering file may be written only by a program approved for it (M-6).
    SteeringFile,
    /// A steering file is written by a program approved for it.
    SteeringApproved,
    /// An editor or a browser is not given secrets by default (M-26).
    EditorSecret,
    /// An interpreter is given a secret only in its project, from an interactive launch (M-25).
    InterpreterGrant,
    /// The caller is in an agent's tree and the path is secret: no grant of its own applies
    /// (M-4).
    AgentSecret,
    /// The caller is in an agent's tree and the write could put a steering file in place (M-6).
    AgentSteering,
    /// A rule or an agent profile names the path as closed to agent trees (`deny_under_agents`,
    /// a profile's `deny`).
    AgentDenied,
    /// An agent profile gives its tree the path (code the agent works on).
    AgentCode,
    /// A rule asks for fs-verity or an IMA signature on the program's file and the file has
    /// none (O5, M-3).
    UnverifiedBinary,
}

/// A decision: the verdict, the reason and the class of the path, which the filesystem needs to
/// store a new file.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Decision {
    /// What to do.
    pub verdict: Verdict,
    /// Why.
    pub reason: Reason,
    /// The path's class.
    pub class: PathClass,
    /// The operation decided.
    pub operation: Operation,
}

impl Decision {
    /// Whether a refusal should look like a missing file (`ENOENT`) rather than a refused one
    /// (`EACCES`): a refused lookup, listing or attribute read of a secret path must not tell
    /// that the path exists (M-23, T-65).
    #[must_use]
    pub fn hides_existence(&self) -> bool {
        self.verdict == Verdict::Deny
            && self.class == PathClass::Secret
            && self.operation.is_metadata()
    }
}

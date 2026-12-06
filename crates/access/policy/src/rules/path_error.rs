//! Why a path or a pattern was refused.

use std::error::Error;
use std::fmt;

/// A path or a pattern that breaks a rule. The text never carries the path (it may name a
/// secret).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PathError {
    /// The path is empty.
    Empty,
    /// The path starts with `/` or `~`: policy paths are relative to the vault.
    Absolute,
    /// A component is empty (`a//b`, a trailing `/`).
    EmptyComponent,
    /// A component is `.`.
    Dot,
    /// A component is `..`.
    DotDot,
    /// The path holds a NUL byte.
    Nul,
    /// The path holds another control character.
    Control,
    /// The path or a component is longer than the format allows (FS-71).
    TooLong,
    /// The path has more components than the policy allows.
    TooDeep,
    /// The storage layer refuses the path for a reason the checks above do not name (FS-71).
    Storage,
    /// A pattern uses a feature this policy does not have: `[`, `]`, `{`, `}`, `\`, or `**`
    /// inside a component.
    Unsupported,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PathError::Empty => "empty path",
            PathError::Absolute => "absolute path",
            PathError::EmptyComponent => "empty path component",
            PathError::Dot => "`.` component",
            PathError::DotDot => "`..` component",
            PathError::Nul => "NUL in path",
            PathError::Control => "control character in path",
            PathError::TooLong => "path too long",
            PathError::TooDeep => "path too deep",
            PathError::Storage => "path refused by the storage layer",
            PathError::Unsupported => "unsupported pattern syntax",
        })
    }
}

impl Error for PathError {}

//! The errors a command ends with. Their texts name the failed check and never hold a secret,
//! a key, a passphrase, a share, a plaintext or a path (style guide: never log secrets).

use std::fmt;

/// How an operation failed. The command line maps each kind to an exit code.
#[derive(Debug)]
#[non_exhaustive]
pub enum VaultError {
    /// The request was wrong (exit 2 on the command line).
    Usage(String),
    /// The command could not do its work (exit 1).
    Failed(String),
    /// A check found damage or a refused root in the vault (exit 3).
    Damage(String),
    /// The write landed (its root is in the store) but what must follow it failed: the device
    /// state could not move, or the root that landed did not read back as one that was written.
    /// Whatever holds the opened vault is behind its store and must open it again, which
    /// catches the state up (exit 1).
    Behind(String),
    /// The path names no file, link or directory the command can use (exit 1).
    NotFound(String),
    /// The vault's rules refuse the change, for example a parent that is a file or a directory
    /// that is not empty (FS-96, `Path`); nothing was written (exit 1).
    Refused(String),
}

impl VaultError {
    /// The process exit code.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            VaultError::Failed(_)
            | VaultError::Behind(_)
            | VaultError::NotFound(_)
            | VaultError::Refused(_) => 1,
            VaultError::Usage(_) => 2,
            VaultError::Damage(_) => 3,
        }
    }

    /// A failure from an error whose `Debug` names the check that failed (the error enums of the
    /// engine hold no secret by construction).
    pub fn failed(context: &str, error: &dyn fmt::Debug) -> Self {
        VaultError::Failed(format!("{context}: {error:?}"))
    }

    /// Damage found by a check, with the exact error.
    pub fn damage(context: &str, error: &dyn fmt::Debug) -> Self {
        VaultError::Damage(format!("{context}: {error:?}"))
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Usage(text)
            | VaultError::Failed(text)
            | VaultError::Damage(text)
            | VaultError::Behind(text)
            | VaultError::NotFound(text)
            | VaultError::Refused(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for VaultError {}

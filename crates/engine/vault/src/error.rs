//! The errors a command ends with. Their texts name the failed check and never hold a secret,
//! a key, a passphrase, a share, a plaintext or a path (style guide: never log secrets).

use std::fmt;

/// How an operation failed.
#[derive(Debug)]
pub enum VaultError {
    /// The command line was wrong (exit 2).
    Usage(String),
    /// The command could not do its work (exit 1).
    Failed(String),
    /// A check found damage or a refused root in the vault (exit 3).
    Damage(String),
}

impl VaultError {
    /// The process exit code.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            VaultError::Failed(_) => 1,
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
            VaultError::Usage(text) | VaultError::Failed(text) | VaultError::Damage(text) => {
                f.write_str(text)
            }
        }
    }
}

impl std::error::Error for VaultError {}

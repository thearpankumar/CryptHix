//! What the daemon does before it touches a key (R-26, R-28, T-31, OQ-18).
//!
//! In this order: no core dump and no ptrace attach, then the secret-memory pool at the minimum
//! the maintainer decided (the Secret level: `memfd_secret`), which a later `init` cannot
//! change. Nothing in the daemon lowers that minimum and no setting exists for it. A system that
//! cannot give it is a startup error that says why and what to do.

use crypthix_crypto::secure_mem::{self, Fallback, Level, MemError, Status};

/// The protection level the daemon requires of its key memory (OQ-18, decided 2026-12-04).
pub const MINIMUM: Level = Level::Secret;

/// Why the daemon cannot start.
#[derive(Debug)]
pub struct StartError(pub String);

/// The text of a startup failure of the protected memory.
#[must_use]
pub fn explain_memory_failure(
    error: MemError,
    reason: Option<Fallback>,
    memlock: Option<u64>,
) -> String {
    let limit = memlock.map_or_else(
        || "unknown".to_owned(),
        |bytes| {
            if bytes == u64::MAX {
                "unlimited".to_owned()
            } else {
                format!("{bytes} bytes")
            }
        },
    );
    match (error, reason) {
        (MemError::BelowMinimum { .. }, Some(Fallback::SecretUnavailable)) => String::from(
            "this kernel does not provide protected key memory (memfd_secret): before Linux 6.5 \
             it is off unless the kernel is started with secretmem.enable=y. CryptHix requires \
             it and there is no setting that lowers this. Use a kernel with secretmem enabled \
             (Linux 6.5 or later, or add secretmem.enable=y to the kernel command line).",
        ),
        (MemError::BelowMinimum { .. }, Some(Fallback::LockLimit)) => format!(
            "RLIMIT_MEMLOCK is {limit}, too low for protected key memory. The service unit sets \
             LimitMEMLOCK=; raise it there (systemctl edit crypthixd) and start again. There is \
             no setting that lowers the protection."
        ),
        (MemError::BelowMinimum { got, want }, _) => format!(
            "protected key memory is {got}, below the required {want} (RLIMIT_MEMLOCK is {limit}). \
             There is no setting that lowers the protection: use a kernel with memfd_secret \
             (secretmem) enabled and a high enough LimitMEMLOCK=."
        ),
        (MemError::AlreadyInitialised, _) => {
            "protected memory was already set up before the daemon asked for its minimum; this is \
             a bug"
                .to_owned()
        }
        (other, _) => format!(
            "the kernel refused the protected key memory ({other}); RLIMIT_MEMLOCK is {limit}. \
             There is no setting that lowers the protection."
        ),
    }
}

/// Sets the process up: hardening first, then protected memory at [`MINIMUM`].
///
/// # Errors
///
/// [`StartError`] with a plain reason.
pub fn begin() -> Result<Status, StartError> {
    crypthix_hardening::process::harden().map_err(StartError)?;
    let config = secure_mem::Config::default().with_minimum(MINIMUM);
    secure_mem::init(config).map_err(|error| {
        let status = secure_mem::status();
        let limit = rustix::process::getrlimit(rustix::process::Resource::Memlock).current;
        StartError(explain_memory_failure(error, status.reason, limit))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The only test of this binary that sets up protected memory: the pool is per process.
    #[test]
    fn begin_requires_the_secret_level_and_a_later_init_fails() {
        match begin() {
            Ok(status) => {
                assert_eq!(status.minimum, Level::Secret);
                assert_eq!(status.key_level, Some(Level::Secret));
                let later = secure_mem::init(secure_mem::Config::default());
                assert!(
                    matches!(later, Err(MemError::AlreadyInitialised)),
                    "{later:?}"
                );
                let dump = crypthix_hardening::process::dump_state().expect("reads");
                assert!(!dump.dumpable && dump.core_limit == Some(0));
            }
            Err(error)
                if std::env::var_os("CRYPTHIX_REQUIRE_SECRETMEM").is_some_and(|v| v == "1") =>
            {
                panic!("this system must have secret memory: {}", error.0)
            }
            Err(error) => {
                // Said on standard error, never silently (style guide, Testing).
                let _ = std::io::Write::write_all(
                    &mut std::io::stderr(),
                    format!(
                        "skipped: this system cannot give secret memory: {}\n",
                        error.0
                    )
                    .as_bytes(),
                );
            }
        }
    }

    #[test]
    fn the_minimum_is_the_secret_level() {
        assert_eq!(MINIMUM, Level::Secret);
    }

    #[test]
    fn a_kernel_without_memfd_secret_is_explained_with_what_to_do() {
        let text = explain_memory_failure(
            MemError::BelowMinimum {
                got: Level::Locked,
                want: Level::Secret,
            },
            Some(Fallback::SecretUnavailable),
            Some(1 << 30),
        );
        assert!(text.contains("memfd_secret"), "{text}");
        assert!(text.contains("secretmem"), "{text}");
        assert!(text.contains("no setting"), "{text}");
    }

    #[test]
    fn a_memlock_limit_too_low_is_explained_with_the_limit_and_the_unit_setting() {
        let text = explain_memory_failure(
            MemError::BelowMinimum {
                got: Level::DumpExcluded,
                want: Level::Secret,
            },
            Some(Fallback::LockLimit),
            Some(65536),
        );
        assert!(text.contains("RLIMIT_MEMLOCK"), "{text}");
        assert!(text.contains("65536"), "{text}");
        assert!(text.contains("LimitMEMLOCK"), "{text}");
    }

    #[test]
    fn any_other_failure_names_the_error_and_never_continues() {
        let text = explain_memory_failure(MemError::MapFailed, None, None);
        assert!(text.contains("refused"), "{text}");
        let text = explain_memory_failure(MemError::AlreadyInitialised, None, None);
        assert!(text.contains("already"), "{text}");
    }
}

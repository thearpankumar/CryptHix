//! The signals of the vision's section 5.7 and what each is worth.

use crate::score::ALERT_THRESHOLD;

/// A guard signal, S1 to S8 of the vision and the steering and dependency signals of M-6.
///
/// The set is closed for this build; the weights are data of [`Signal::points`], so a tuning
/// item changes numbers and not code paths.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Signal {
    /// S1: a canary or honey-key file was read.
    CanaryRead,
    /// S1: a canary was renamed, overwritten or deleted.
    CanaryChanged,
    /// S1: a honey key's bytes were seen where only a copy could put them.
    HoneyKeyUsed,
    /// S2: mass reads by one program (scored by a later part).
    MassReads,
    /// S3: high-entropy rewrites or renames (scored by a later part).
    EntropyRewrite,
    /// S4: repeated denials.
    RepeatedDenials,
    /// S5: a retired key or a revoked token was used.
    RetiredKeyUsed,
    /// S6: BPF-LSM saw a shard opened or a `ptrace` attempt.
    LsmViolation,
    /// S7: a protection-weakening command without user presence.
    UnauthenticatedAdmin,
    /// S8: a backend served stale or tampered data.
    BackendTampered,
    /// M-6: a refused write to a steering file.
    SteeringWrite,
    /// M-6: a write to a lockfile.
    LockfileWrite,
    /// M-6: a write to a dependency manifest.
    ManifestWrite,
    /// A7: a program made far more writes in a minute than is normal for it.
    MassWrites,
    /// A7, S3: a program renamed far more files in a minute than is normal for it.
    MassRenames,
    /// A7: a program removed far more files in a minute than is normal for it.
    MassDeletes,
    /// A7, S3: files whose first bytes changed from a known format to high-entropy data.
    MagicChange,
    /// O6: a program's processes started far more processes and programs in a minute than is
    /// normal (context from the kernel's telemetry, never an alert of the vault's own).
    MassSpawns,
}

impl Signal {
    /// Every signal.
    pub const ALL: [Self; 18] = [
        Self::CanaryRead,
        Self::CanaryChanged,
        Self::HoneyKeyUsed,
        Self::MassReads,
        Self::EntropyRewrite,
        Self::RepeatedDenials,
        Self::RetiredKeyUsed,
        Self::LsmViolation,
        Self::UnauthenticatedAdmin,
        Self::BackendTampered,
        Self::SteeringWrite,
        Self::LockfileWrite,
        Self::ManifestWrite,
        Self::MassWrites,
        Self::MassRenames,
        Self::MassDeletes,
        Self::MagicChange,
        Self::MassSpawns,
    ];

    /// The points the signal adds to a program's score. A signal the vision says has almost no
    /// false positives is worth the whole alert threshold at once.
    #[must_use]
    pub const fn points(self) -> u32 {
        match self {
            Self::CanaryRead
            | Self::CanaryChanged
            | Self::HoneyKeyUsed
            | Self::LsmViolation
            | Self::UnauthenticatedAdmin
            | Self::BackendTampered => 2 * ALERT_THRESHOLD,
            Self::RetiredKeyUsed => 60,
            Self::SteeringWrite => 40,
            Self::MagicChange => 50,
            Self::MassRenames | Self::MassDeletes => 25,
            Self::EntropyRewrite => 30,
            Self::MassReads => 20,
            Self::LockfileWrite | Self::ManifestWrite => 15,
            Self::RepeatedDenials | Self::MassWrites | Self::MassSpawns => 10,
        }
    }

    /// Whether the vision sends this signal straight to level 3 (S1, S6, S7, S8). Nothing acts on
    /// it in this item; the response playbook reads it.
    #[must_use]
    pub const fn immediate(self) -> bool {
        matches!(
            self,
            Self::CanaryRead
                | Self::CanaryChanged
                | Self::HoneyKeyUsed
                | Self::LsmViolation
                | Self::UnauthenticatedAdmin
                | Self::BackendTampered
        )
    }

    /// Whether this is a behaviour signal of A7, the only kind that learning mode marks (W7,
    /// M-117): the signals of the agent guard (M-6 and the denials), a retired key, a canary and
    /// the rest alert at once and are never marked.
    #[must_use]
    pub const fn behaviour(self) -> bool {
        matches!(
            self,
            Self::MassReads
                | Self::EntropyRewrite
                | Self::MassWrites
                | Self::MassRenames
                | Self::MassDeletes
                | Self::MagicChange
                | Self::MassSpawns
        )
    }

    /// The operation code an alert about this signal is counted under in the log. The counts of
    /// U1 keep 7, 8 and 9; an alert that those signals made cross the score is 19, so the two
    /// are not one summary twice.
    #[must_use]
    pub const fn alert_code(self) -> u8 {
        match self {
            Self::CanaryRead => 10,
            Self::CanaryChanged => 11,
            Self::HoneyKeyUsed => 12,
            Self::MassReads => 13,
            Self::EntropyRewrite => 14,
            Self::MassWrites => 15,
            Self::MassRenames => 16,
            Self::MassDeletes => 17,
            Self::MagicChange => 18,
            Self::SteeringWrite | Self::LockfileWrite | Self::ManifestWrite => 19,
            _ => 20,
        }
    }

    /// Whether a program's exception (A16) lowers this signal's weight: the behaviour signals of
    /// a noisy but legitimate tool. A canary, a honey key, a violation, an unauthenticated
    /// command, a tampered backend and an agent's own signals are never excused.
    #[must_use]
    pub const fn excusable(self) -> bool {
        matches!(
            self,
            Self::MassReads
                | Self::EntropyRewrite
                | Self::MassWrites
                | Self::MassRenames
                | Self::MassDeletes
                | Self::MagicChange
                | Self::MassSpawns
                | Self::RepeatedDenials
        )
    }

    /// The operation code of the log summary that counts the signal, or `None` for a signal that
    /// a summary does not carry yet.
    #[must_use]
    pub const fn code(self) -> Option<u8> {
        match self {
            Self::LockfileWrite => Some(7),
            Self::ManifestWrite => Some(8),
            Self::SteeringWrite => Some(9),
            Self::CanaryRead => Some(10),
            Self::CanaryChanged => Some(11),
            Self::HoneyKeyUsed => Some(12),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_signals_with_almost_no_false_positives_alert_at_once() {
        for signal in [
            Signal::CanaryRead,
            Signal::CanaryChanged,
            Signal::HoneyKeyUsed,
            Signal::LsmViolation,
            Signal::UnauthenticatedAdmin,
            Signal::BackendTampered,
        ] {
            assert!(signal.immediate(), "{signal:?}");
            assert!(signal.points() >= ALERT_THRESHOLD, "{signal:?}");
        }
    }

    #[test]
    fn behaviour_signals_alone_do_not_alert_at_once() {
        for signal in [
            Signal::MassReads,
            Signal::EntropyRewrite,
            Signal::RepeatedDenials,
            Signal::LockfileWrite,
            Signal::ManifestWrite,
            Signal::MassWrites,
            Signal::MassRenames,
            Signal::MassDeletes,
            Signal::MagicChange,
            Signal::MassSpawns,
        ] {
            assert!(!signal.immediate(), "{signal:?}");
            assert!(
                signal.points() > 0 && signal.points() < ALERT_THRESHOLD,
                "{signal:?}"
            );
        }
    }

    #[test]
    fn the_codes_agree_with_the_log_and_are_unique() {
        assert_eq!(Signal::SteeringWrite.code(), Some(9));
        assert_eq!(Signal::LockfileWrite.code(), Some(7));
        assert_eq!(Signal::ManifestWrite.code(), Some(8));
        assert_eq!(Signal::CanaryRead.code(), Some(10));
        assert_eq!(Signal::CanaryChanged.code(), Some(11));
        assert_eq!(Signal::HoneyKeyUsed.code(), Some(12));
        let mut seen: Vec<u8> = Signal::ALL.iter().filter_map(|s| s.code()).collect();
        let n = seen.len();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), n);
    }

    #[test]
    fn an_exception_never_reaches_a_canary_or_an_agents_own_signal() {
        for signal in Signal::ALL {
            let never = signal.immediate()
                || matches!(
                    signal,
                    Signal::SteeringWrite
                        | Signal::LockfileWrite
                        | Signal::ManifestWrite
                        | Signal::RetiredKeyUsed
                );
            assert_eq!(signal.excusable(), !never, "{signal:?}");
        }
    }

    #[test]
    fn an_alert_has_a_code_of_its_own_that_the_counts_of_u1_do_not_share() {
        assert_eq!(Signal::MassReads.alert_code(), 13);
        assert_eq!(Signal::EntropyRewrite.alert_code(), 14);
        assert_eq!(Signal::MassWrites.alert_code(), 15);
        assert_eq!(Signal::MassRenames.alert_code(), 16);
        assert_eq!(Signal::MassDeletes.alert_code(), 17);
        assert_eq!(Signal::MagicChange.alert_code(), 18);
        assert_eq!(Signal::MassSpawns.alert_code(), 20, "any other");
        for signal in [
            Signal::SteeringWrite,
            Signal::LockfileWrite,
            Signal::ManifestWrite,
        ] {
            assert_eq!(
                signal.alert_code(),
                19,
                "{signal:?}: not the count's own 7, 8, 9"
            );
        }
        assert_eq!(Signal::CanaryRead.alert_code(), 10);
        assert_eq!(Signal::RepeatedDenials.alert_code(), 20);
    }
}

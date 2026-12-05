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
}

impl Signal {
    /// Every signal.
    pub const ALL: [Self; 13] = [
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
            Self::EntropyRewrite => 30,
            Self::MassReads => 20,
            Self::LockfileWrite | Self::ManifestWrite => 15,
            Self::RepeatedDenials => 10,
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
}

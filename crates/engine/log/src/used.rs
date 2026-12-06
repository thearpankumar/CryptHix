//! The two storage quotas of the log (M-31).

use crate::kind::Class;

/// The most bytes of ordinary entries one log holds (about 900,000 entries of a few hundred
/// bytes). A full quota refuses the next ordinary entry (`Limit`), and never an approval or a
/// policy change.
pub const ORDINARY_QUOTA: u64 = 256 * 1024 * 1024;

/// The most bytes of approvals and policy changes: a quota of their own, so a flood of ordinary
/// entries cannot push them out (M-31).
pub const PROTECTED_QUOTA: u64 = 16 * 1024 * 1024;

/// The bytes of entries a log holds before an entry, by class. Every entry carries it, so a
/// writer needs only the last entry to know what is left, and a verifier checks every step.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Used {
    /// Bytes of ordinary entries.
    pub ordinary: u64,
    /// Bytes of protected entries.
    pub protected: u64,
}

impl Used {
    /// What is used after one more entry of `len` bytes, or `None` if that passes the quota of
    /// the entry's class (or overflows).
    #[must_use]
    pub fn plus(self, class: Class, len: u64) -> Option<Self> {
        let (slot, quota) = match class {
            Class::Ordinary => (self.ordinary, ORDINARY_QUOTA),
            Class::Protected => (self.protected, PROTECTED_QUOTA),
        };
        let total = slot.checked_add(len).filter(|total| *total <= quota)?;
        Some(match class {
            Class::Ordinary => Self {
                ordinary: total,
                ..self
            },
            Class::Protected => Self {
                protected: total,
                ..self
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_that_would_pass_its_quota_is_refused_and_the_other_class_is_unaffected() {
        let full = Used {
            ordinary: ORDINARY_QUOTA,
            protected: 0,
        };
        assert_eq!(full.plus(Class::Ordinary, 1), None);
        assert_eq!(
            full.plus(Class::Protected, 300),
            Some(Used {
                ordinary: ORDINARY_QUOTA,
                protected: 300
            })
        );
        let exact = Used {
            ordinary: ORDINARY_QUOTA - 300,
            protected: 7,
        };
        assert_eq!(
            exact.plus(Class::Ordinary, 300),
            Some(Used {
                ordinary: ORDINARY_QUOTA,
                protected: 7
            })
        );
        assert_eq!(exact.plus(Class::Ordinary, 301), None);
        let protected_full = Used {
            ordinary: 5,
            protected: PROTECTED_QUOTA,
        };
        assert_eq!(protected_full.plus(Class::Protected, 1), None);
        assert_eq!(
            protected_full.plus(Class::Ordinary, 1).map(|u| u.ordinary),
            Some(6)
        );
        let wrap = Used {
            ordinary: u64::MAX,
            protected: 0,
        };
        assert_eq!(wrap.plus(Class::Ordinary, 1), None, "no overflow");
    }
}

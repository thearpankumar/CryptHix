//! The hardening mode the daemon reports (M-13, M-15, threat model 3.2).
//!
//! Full needs two things to be true together: BPF-LSM is active (`bpf` is in the kernel's LSM
//! list) and the root helper is attached with its BPF guard loaded. The helper is an
//! authenticated peer of the daemon, so the only way to get an [`AttachedHelper`] is through the
//! code that authenticates one. That code belongs to the BPF-LSM item and does not exist yet:
//! nothing here probes for a file, a socket or a process that could stand in for it, so the daemon
//! of this item is Degraded whatever the kernel's LSM list says, and says why.

/// The mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// BPF-LSM active and the root helper attached with its guard loaded.
    Full,
    /// Anything less.
    Degraded,
}

/// A root helper that attached, authenticated, and reported its BPF guard loaded.
#[derive(Debug)]
pub struct AttachedHelper(());

/// What the mode is decided from.
#[derive(Debug)]
pub struct Evidence {
    /// Whether `bpf` is in the active LSM list.
    pub bpf_lsm_active: bool,
    /// The attached helper, if one authenticated.
    pub helper: Option<AttachedHelper>,
}

/// The mode and, for Degraded, what is missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The mode.
    pub mode: Mode,
    /// A sentence for `status`.
    pub why: String,
}

/// Decides the mode.
#[must_use]
pub fn determine(evidence: &Evidence) -> Report {
    match (evidence.bpf_lsm_active, &evidence.helper) {
        (true, Some(AttachedHelper(()))) => Report {
            mode: Mode::Full,
            why: "BPF-LSM is active and the root helper is attached".to_owned(),
        },
        (bpf, helper) => {
            let mut missing = Vec::new();
            if !bpf {
                missing.push("BPF-LSM is not active");
            }
            if helper.is_none() {
                missing.push("no root helper is attached with its BPF guard loaded");
            }
            Report {
                mode: Mode::Degraded,
                why: missing.join("; "),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_needs_bpf_lsm_and_an_attached_helper_together() {
        let full = determine(&Evidence {
            bpf_lsm_active: true,
            helper: Some(AttachedHelper(())),
        });
        assert_eq!(full.mode, Mode::Full);
        let no_bpf = determine(&Evidence {
            bpf_lsm_active: false,
            helper: Some(AttachedHelper(())),
        });
        assert_eq!(no_bpf.mode, Mode::Degraded);
        assert!(no_bpf.why.contains("BPF-LSM"), "{}", no_bpf.why);
        let no_helper = determine(&Evidence {
            bpf_lsm_active: true,
            helper: None,
        });
        assert_eq!(no_helper.mode, Mode::Degraded);
        assert!(no_helper.why.contains("root helper"), "{}", no_helper.why);
        let neither = determine(&Evidence {
            bpf_lsm_active: false,
            helper: None,
        });
        assert_eq!(neither.mode, Mode::Degraded);
        assert!(neither.why.contains("BPF-LSM") && neither.why.contains("root helper"));
    }

    #[test]
    fn no_helper_can_be_made_outside_the_code_that_authenticates_one() {
        // The field is private: this module's own tests are the only code that can name it.
        let source = include_str!("mode.rs");
        let product = source.split("#[cfg(test)]").next().expect("source");
        let public_constructors = product
            .lines()
            .filter(|l| l.contains("pub fn") && l.contains("-> AttachedHelper"))
            .count();
        assert_eq!(public_constructors, 0);
    }
}

//! The hardening mode the daemon reports (M-13, M-15, threat model 3.2).
//!
//! Full needs BPF-LSM active and the root helper attached with its BPF guard loaded. Neither the
//! helper nor the guard exists yet (A1 and O4 build them), so this daemon is Degraded whatever
//! the kernel's LSM list says, and says why. There is no Full here: a value nothing can reach
//! would be a stand-in, and nothing probes for a file, a socket or a process that could pass for
//! the helper. The BPF-LSM item adds the variant together with the code that authenticates a
//! helper.

/// The mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mode {
    /// No root helper is attached with its guard loaded.
    Degraded,
}

impl Mode {
    /// The text `status` shows.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Degraded => "degraded",
        }
    }
}

/// What the mode is decided from.
#[derive(Debug)]
pub struct Evidence {
    /// Whether `bpf` is in the active LSM list.
    pub bpf_lsm_active: bool,
    /// What the processes' sandboxes lack (Landlock missing or partial), one sentence each
    /// (O2): the mode says so and never runs weaker in silence.
    pub sandbox_gaps: Vec<String>,
}

/// The mode and what is missing.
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
    let mut missing: Vec<String> = Vec::new();
    if !evidence.bpf_lsm_active {
        missing.push("BPF-LSM is not active".to_owned());
    }
    missing.push("no root helper is attached with its BPF guard loaded".to_owned());
    missing.extend(evidence.sandbox_gaps.iter().cloned());
    Report {
        mode: Mode::Degraded,
        why: missing.join("; "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mode_is_degraded_whatever_the_kernel_shows_and_says_why() {
        let with_bpf = determine(&Evidence {
            bpf_lsm_active: true,
            sandbox_gaps: Vec::new(),
        });
        assert_eq!(with_bpf.mode, Mode::Degraded);
        assert!(with_bpf.why.contains("root helper"), "{}", with_bpf.why);
        assert!(!with_bpf.why.contains("BPF-LSM is not active"));
        let without = determine(&Evidence {
            bpf_lsm_active: false,
            sandbox_gaps: Vec::new(),
        });
        assert_eq!(without.mode, Mode::Degraded);
        assert!(without.why.contains("BPF-LSM") && without.why.contains("root helper"));
    }

    #[test]
    fn a_sandbox_gap_is_named_in_the_reason_and_none_adds_nothing() {
        let gaps = vec!["Landlock is unavailable for the decider".to_owned()];
        let report = determine(&Evidence {
            bpf_lsm_active: true,
            sandbox_gaps: gaps,
        });
        assert_eq!(report.mode, Mode::Degraded);
        assert!(
            report
                .why
                .contains("Landlock is unavailable for the decider"),
            "{}",
            report.why
        );
        let clean = determine(&Evidence {
            bpf_lsm_active: true,
            sandbox_gaps: Vec::new(),
        });
        assert!(!clean.why.contains("Landlock"), "{}", clean.why);
    }
}

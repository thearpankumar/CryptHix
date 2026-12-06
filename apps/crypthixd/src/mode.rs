//! The hardening mode the daemon reports (M-13, M-15, threat model 3.2).
//!
//! Full needs BPF-LSM active and the root helper attached with its BPF guard whole (O4). The
//! daemon never calls `bpf()`: the helper writes its heartbeat verdict to a status file in its
//! own root-only folder, and the daemon believes it only if root owns the file and it is fresh.

use crypthix_hardening::bpf::status;

/// The mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mode {
    /// BPF-LSM is active, the root helper's guard is whole and the sandboxes are complete.
    Full,
    /// Something of that is missing; the reason says what.
    Degraded,
}

impl Mode {
    /// The text `status` shows.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Full => "full",
            Mode::Degraded => "degraded",
        }
    }
}

/// What the helper's heartbeat file says (O4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardView {
    /// The guard is whole and the file is fresh.
    Whole,
    /// It is not, or nothing vouches that it is: the reason.
    Down(String),
}

/// Reads the helper's status file (see `crypthix_hardening::bpf::status`: through one descriptor,
/// root's own, fresh).
#[must_use]
pub fn read_status(path: &std::path::Path) -> GuardView {
    match status::read(path) {
        Ok(()) => GuardView::Whole,
        Err(why) => GuardView::Down(why),
    }
}

/// What the mode is decided from.
#[derive(Debug)]
pub struct Evidence {
    /// Whether `bpf` is in the active LSM list.
    pub bpf_lsm_active: bool,
    /// What the helper's heartbeat shows.
    pub guard: GuardView,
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

/// Decides the mode: Full only with all of BPF-LSM, a whole guard and complete sandboxes.
#[must_use]
pub fn determine(evidence: &Evidence) -> Report {
    let mut missing: Vec<String> = Vec::new();
    if !evidence.bpf_lsm_active {
        missing.push("BPF-LSM is not active".to_owned());
    }
    if let GuardView::Down(why) = &evidence.guard {
        missing.push(why.clone());
    }
    missing.extend(evidence.sandbox_gaps.iter().cloned());
    if missing.is_empty() {
        return Report {
            mode: Mode::Full,
            why: "BPF-LSM is active and the helper's guard is whole".to_owned(),
        };
    }
    Report {
        mode: Mode::Degraded,
        why: missing.join("; "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(bpf: bool, guard: GuardView, gaps: &[&str]) -> Evidence {
        Evidence {
            bpf_lsm_active: bpf,
            guard,
            sandbox_gaps: gaps.iter().map(|g| (*g).to_owned()).collect(),
        }
    }

    #[test]
    fn full_needs_the_lsm_a_whole_guard_and_no_sandbox_gap() {
        assert_eq!(
            determine(&evidence(true, GuardView::Whole, &[])).mode,
            Mode::Full
        );
        let no_lsm = determine(&evidence(false, GuardView::Whole, &[]));
        assert_eq!(no_lsm.mode, Mode::Degraded);
        assert!(no_lsm.why.contains("BPF-LSM is not active"));
        let down = determine(&evidence(
            true,
            GuardView::Down("a pin is gone".into()),
            &[],
        ));
        assert_eq!(down.mode, Mode::Degraded);
        assert!(down.why.contains("a pin is gone"), "{}", down.why);
        let gap = determine(&evidence(
            true,
            GuardView::Whole,
            &["Landlock is unavailable"],
        ));
        assert_eq!(gap.mode, Mode::Degraded);
        assert!(gap.why.contains("Landlock"), "{}", gap.why);
    }

    #[test]
    fn a_missing_status_file_is_a_missing_helper() {
        let view = read_status(std::path::Path::new("/nonexistent/guard.status"));
        assert!(matches!(view, GuardView::Down(w) if w.contains("no root helper")));
    }
}

//! The hardening mode the daemon reports (M-13, M-15, threat model 3.2).
//!
//! Full needs BPF-LSM active and the root helper attached with its BPF guard whole (O4). The
//! daemon never calls `bpf()`: the helper writes its heartbeat verdict to a status file in its
//! own root-only folder, and the daemon believes it only if root owns the file and it is fresh.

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

/// How old the helper's status line may be before it is not believed: the helper writes each
/// second, the heartbeat itself allows 5 s.
pub const STATUS_MAX_AGE_SECS: u64 = 10;

/// Reads a status line (`<unix seconds> full` or `<unix seconds> degraded <why>`).
#[must_use]
pub fn parse_status(text: &str, now_secs: u64) -> GuardView {
    let Some((stamp, rest)) = text.trim_end().split_once(' ') else {
        return GuardView::Down("the helper's guard status is not understood".to_owned());
    };
    let Ok(stamp) = stamp.parse::<u64>() else {
        return GuardView::Down("the helper's guard status is not understood".to_owned());
    };
    if stamp > now_secs.saturating_add(2) || now_secs.saturating_sub(stamp) > STATUS_MAX_AGE_SECS {
        return GuardView::Down("the helper's guard status is stale".to_owned());
    }
    match rest.strip_prefix("degraded ") {
        _ if rest == "full" => GuardView::Whole,
        Some(why) => GuardView::Down(format!("the BPF guard is degraded: {why}")),
        None => GuardView::Down("the helper's guard status is not understood".to_owned()),
    }
}

/// Reads the helper's status file. It counts only if it is a regular file (no link) that root
/// owns and nobody else can write: what the helper, and nothing else, wrote.
#[must_use]
pub fn read_status(path: &std::path::Path) -> GuardView {
    use std::os::unix::fs::MetadataExt;
    let down = |why: &str| GuardView::Down(why.to_owned());
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return down("no root helper is attached with its BPF guard loaded");
    };
    if !meta.file_type().is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return down("the helper's guard status file is not root's own");
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return down("the helper's guard status cannot be read");
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    parse_status(&text, now)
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
    fn a_status_line_counts_only_when_fresh_and_well_formed() {
        assert_eq!(parse_status("1000 full\n", 1003), GuardView::Whole);
        assert!(
            matches!(parse_status("1000 full", 1011), GuardView::Down(w) if w.contains("stale"))
        );
        assert!(
            matches!(parse_status("2000 full", 1000), GuardView::Down(w) if w.contains("stale"))
        );
        assert!(matches!(
            parse_status("1000 degraded a pin is gone", 1000),
            GuardView::Down(w) if w.contains("a pin is gone")
        ));
        for bad in ["", "full", "x full", "1000 maybe", "1000 degraded"] {
            assert!(
                matches!(parse_status(bad, 1000), GuardView::Down(_)),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_missing_status_file_is_a_missing_helper() {
        let view = read_status(std::path::Path::new("/nonexistent/guard.status"));
        assert!(matches!(view, GuardView::Down(w) if w.contains("no root helper")));
    }
}

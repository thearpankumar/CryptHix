//! The heartbeat (M-28, T-73): what the daemon makes of the helper's answer, and when it leaves
//! Full mode. A guard that is gone must show, never block: leaving Full changes what `status`
//! says and writes one alert, and nothing else.

/// How old a stamp may be and still count as fresh, in nanoseconds.
pub const MAX_AGE_NS: u64 = 5_000_000_000;
/// How many good observations in a row bring the daemon back to Full.
pub const RECOVER_AFTER: u32 = 2;

/// What one look at the guard found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    /// The helper's monotonic clock now.
    pub now_ns: u64,
    /// The stamp the helper writes each tick; `None` when it could not be read.
    pub helper_ns: Option<u64>,
    /// The stamp a program writes when the helper's probe passes the hook; `None` as above.
    pub guard_ns: Option<u64>,
    /// The programs whose link is gone or does not name the program that was loaded.
    pub detached: Vec<String>,
}

/// Why the guard is not whole.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// The helper did not answer: it is not running, or not the one that was expected.
    HelperGone,
    /// A stamp could not be read.
    NoHeartbeat,
    /// The helper's own stamp is old: it is stuck.
    HelperStale,
    /// The programs did not see the probe: they are detached or not running.
    GuardStale,
    /// A link is gone.
    Detached(Vec<String>),
}

impl Reason {
    /// A sentence for `status`.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::HelperGone => "the root helper does not answer".to_owned(),
            Self::NoHeartbeat => "the guard's heartbeat cannot be read".to_owned(),
            Self::HelperStale => "the root helper's heartbeat is old".to_owned(),
            Self::GuardStale => {
                "the BPF programs did not see the helper's probe: they are detached or not running"
                    .to_owned()
            }
            Self::Detached(names) => format!("BPF link gone: {}", names.join(", ")),
        }
    }
}

/// Judges one observation.
#[must_use]
pub fn judge(observation: &Observation) -> Option<Reason> {
    let (Some(helper), Some(guard)) = (observation.helper_ns, observation.guard_ns) else {
        return Some(Reason::NoHeartbeat);
    };
    if !observation.detached.is_empty() {
        return Some(Reason::Detached(observation.detached.clone()));
    }
    if !fresh(observation.now_ns, helper) {
        return Some(Reason::HelperStale);
    }
    if !fresh(observation.now_ns, guard) {
        return Some(Reason::GuardStale);
    }
    None
}

/// A stamp is fresh when it is not older than [`MAX_AGE_NS`] and not from the future by more
/// than a millisecond (two reads of two clocks are not the same instant, a lie is not skew).
fn fresh(now: u64, stamp: u64) -> bool {
    const SKEW_NS: u64 = 1_000_000;
    if stamp > now {
        return stamp - now <= SKEW_NS;
    }
    now - stamp <= MAX_AGE_NS
}

/// What changed since the last look.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Change {
    /// Nothing worth a line.
    Same,
    /// The guard was whole and is not: write the alert once.
    Lost(Reason),
    /// The guard is whole again.
    Back,
}

/// The state behind the mode.
#[derive(Clone, Debug, Default)]
pub struct Monitor {
    full: bool,
    good_run: u32,
    reason: Option<Reason>,
}

impl Monitor {
    /// Starts out not Full: nothing was seen yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the guard is whole.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Why it is not, while it is not.
    #[must_use]
    pub fn reason(&self) -> Option<&Reason> {
        self.reason.as_ref()
    }

    /// Takes the result of one look, `None` for a helper that did not answer. The answer is the
    /// one-time alert of a loss: dropping it drops the alert.
    #[must_use]
    pub fn observe(&mut self, seen: Option<&Observation>) -> Change {
        let reason = match seen {
            None => Some(Reason::HelperGone),
            Some(observation) => judge(observation),
        };
        let Some(reason) = reason else {
            self.good_run = self.good_run.saturating_add(1);
            if !self.full && self.good_run >= RECOVER_AFTER {
                self.full = true;
                self.reason = None;
                return Change::Back;
            }
            return Change::Same;
        };
        self.good_run = 0;
        let was_full = self.full;
        self.full = false;
        self.reason = Some(reason.clone());
        if was_full {
            Change::Lost(reason)
        } else {
            Change::Same
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good(now: u64) -> Observation {
        Observation {
            now_ns: now,
            helper_ns: Some(now - 1_000_000),
            guard_ns: Some(now - 2_000_000),
            detached: Vec::new(),
        }
    }

    const T: u64 = 100_000_000_000;

    #[test]
    fn fresh_stamps_and_every_link_are_whole() {
        assert_eq!(judge(&good(T)), None);
    }

    #[test]
    fn a_stamp_is_fresh_up_to_the_limit_and_stale_one_nanosecond_after() {
        let mut o = good(T);
        o.guard_ns = Some(T - MAX_AGE_NS);
        assert_eq!(judge(&o), None);
        o.guard_ns = Some(T - MAX_AGE_NS - 1);
        assert_eq!(judge(&o), Some(Reason::GuardStale));
        let mut o = good(T);
        o.helper_ns = Some(T - MAX_AGE_NS - 1);
        assert_eq!(judge(&o), Some(Reason::HelperStale));
    }

    #[test]
    fn a_stamp_from_the_future_is_not_fresh() {
        // A clock that was set back, or a forged stamp, must not stay fresh for ever.
        let mut o = good(T);
        o.guard_ns = Some(T + 1_000_000_000);
        assert_eq!(judge(&o), Some(Reason::GuardStale));
        o.guard_ns = Some(u64::MAX);
        assert_eq!(judge(&o), Some(Reason::GuardStale));
        let mut o = good(T);
        o.helper_ns = Some(T + 1_000_000_000);
        assert_eq!(judge(&o), Some(Reason::HelperStale));
        // A little skew between two reads is not a lie.
        let mut o = good(T);
        o.guard_ns = Some(T + 1_000);
        assert_eq!(judge(&o), None);
    }

    #[test]
    fn a_missing_stamp_or_a_missing_link_is_named() {
        let mut o = good(T);
        o.guard_ns = None;
        assert_eq!(judge(&o), Some(Reason::NoHeartbeat));
        let mut o = good(T);
        o.helper_ns = None;
        assert_eq!(judge(&o), Some(Reason::NoHeartbeat));
        let mut o = good(T);
        o.detached = vec!["guard_file_open".to_owned()];
        assert_eq!(
            judge(&o),
            Some(Reason::Detached(vec!["guard_file_open".to_owned()]))
        );
        // Small clocks: no underflow.
        assert_eq!(
            judge(&Observation {
                now_ns: 0,
                helper_ns: Some(0),
                guard_ns: Some(0),
                detached: Vec::new()
            }),
            None
        );
    }

    #[test]
    fn every_reason_has_its_own_sentence() {
        let all = [
            Reason::HelperGone,
            Reason::NoHeartbeat,
            Reason::HelperStale,
            Reason::GuardStale,
            Reason::Detached(vec!["guard_sb_umount".to_owned()]),
        ];
        let texts: Vec<String> = all.iter().map(Reason::text).collect();
        for (i, a) in texts.iter().enumerate() {
            assert_ne!(a, "");
            for b in &texts[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert!(texts[4].contains("guard_sb_umount"));
    }

    #[test]
    fn the_mode_starts_degraded_becomes_full_after_two_good_looks_and_alerts_once_when_lost() {
        let mut m = Monitor::new();
        assert!(!m.is_full());
        assert_eq!(m.observe(Some(&good(T))), Change::Same);
        assert!(!m.is_full(), "one good look is not enough");
        assert_eq!(m.observe(Some(&good(T + 1))), Change::Back);
        assert!(m.is_full());
        assert_eq!(m.observe(Some(&good(T + 2))), Change::Same);
        // The helper stops answering: one alert, then silence while it stays gone.
        assert_eq!(m.observe(None), Change::Lost(Reason::HelperGone));
        assert!(!m.is_full());
        assert_eq!(m.reason(), Some(&Reason::HelperGone));
        assert_eq!(m.observe(None), Change::Same);
        assert_eq!(m.observe(None), Change::Same);
        // A different reason while degraded is not a new alert.
        let mut o = good(T);
        o.guard_ns = None;
        assert_eq!(m.observe(Some(&o)), Change::Same);
        assert_eq!(m.reason(), Some(&Reason::NoHeartbeat));
        // Back: a bad look in the middle of the recovery restarts it.
        assert_eq!(m.observe(Some(&good(T + 3))), Change::Same);
        assert_eq!(m.observe(None), Change::Same);
        assert_eq!(m.observe(Some(&good(T + 4))), Change::Same);
        assert!(!m.is_full());
        assert_eq!(m.observe(Some(&good(T + 5))), Change::Back);
        assert!(m.is_full() && m.reason().is_none());
    }

    #[test]
    fn a_stale_guard_after_full_is_lost_with_its_reason() {
        let mut m = Monitor::new();
        let _ = m.observe(Some(&good(T)));
        let _ = m.observe(Some(&good(T)));
        let mut o = good(T);
        o.guard_ns = Some(1);
        assert_eq!(m.observe(Some(&o)), Change::Lost(Reason::GuardStale));
    }
}

//! An alert and the rate bound on writing them (M-31, T-75).

use std::collections::HashMap;

use crate::score::{Crossing, Subject};

/// The most alerts one vault writes in a burst.
pub const BURST: u32 = 8;
/// Seconds between one more alert being allowed once the burst is used.
pub const REFILL_SECONDS: u64 = 60;
/// Seconds in which one program raises one alert at most.
pub const COOLDOWN_SECONDS: u64 = 300;
/// The most programs whose cool-down the limiter remembers.
const MAX_PROGRAMS: usize = 4096;

/// What the guard tells the log and the user.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Alert {
    /// The score that crossed.
    pub crossing: Crossing,
    /// Unix seconds.
    pub at: u64,
    /// How many alerts the limiter held back since the last one it let through.
    pub suppressed: u64,
    /// Whether learning mode was on and the signal is a behaviour one: such an alert is an alert
    /// and nothing more, whatever the response playbook does later (W7).
    pub learning: bool,
}

impl Alert {
    /// Whether the response playbook may escalate on this alert: not one raised in learning mode.
    #[must_use]
    pub const fn escalates(&self) -> bool {
        !self.learning
    }
}

/// A token bucket for a vault and a cool-down for each program: a flood of signals, from one
/// program or many, writes a bounded number of alerts and counts the rest.
#[derive(Default, Debug)]
pub struct AlertLimiter {
    tokens: u32,
    refilled: u64,
    started: bool,
    last: HashMap<Subject, u64>,
    suppressed: u64,
}

impl AlertLimiter {
    /// A limiter with a full burst.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Lets `crossing` through as an alert, or counts it as held back.
    pub fn admit(&mut self, crossing: Crossing, learning: bool, now: u64) -> Option<Alert> {
        self.refill(now);
        let quiet = self
            .last
            .get(&crossing.subject)
            .is_none_or(|at| now >= at.saturating_add(COOLDOWN_SECONDS));
        if !quiet || self.tokens == 0 {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        self.tokens -= 1;
        if self.last.len() >= MAX_PROGRAMS {
            self.last
                .retain(|_, at| now < at.saturating_add(COOLDOWN_SECONDS));
        }
        if self.last.len() < MAX_PROGRAMS {
            self.last.insert(crossing.subject, now);
        }
        Some(Alert {
            crossing,
            at: now,
            suppressed: std::mem::take(&mut self.suppressed),
            learning: learning && !crossing.immediate,
        })
    }

    fn refill(&mut self, now: u64) {
        if !self.started {
            self.started = true;
            self.tokens = BURST;
            self.refilled = now;
        }
        // A clock that went back adds nothing and moves nothing.
        let gained = now.saturating_sub(self.refilled) / REFILL_SECONDS;
        if gained > 0 {
            let gained = u32::try_from(gained).unwrap_or(BURST);
            self.tokens = self.tokens.saturating_add(gained).min(BURST);
            self.refilled += u64::from(gained.min(BURST)) * REFILL_SECONDS;
            if self.tokens == BURST {
                self.refilled = now;
            }
        }
    }

    /// How many alerts were held back and not yet reported by an alert.
    #[must_use]
    pub const fn suppressed(&self) -> u64 {
        self.suppressed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::score::Scoreboard;
    use crate::signal::Signal;

    fn crossing(n: u8) -> Crossing {
        let subject = Subject {
            program: [n; 32],
            device: 1,
            inode: u64::from(n),
            start_ticks: 1,
            tree: None,
        };
        Scoreboard::new()
            .add(subject, Signal::CanaryRead, 0)
            .expect("alert")
    }

    #[test]
    fn exactly_the_most_programs_are_remembered_and_one_more_is_not() {
        let mut limiter = AlertLimiter::new();
        let at = |n: u64| Crossing {
            subject: Subject {
                program: [1; 32],
                device: 1,
                inode: n,
                start_ticks: 1,
                tree: None,
            },
            ..crossing(1)
        };
        // A new minute for each, so the bucket always has a token and only the memory is tested.
        for n in 0..MAX_PROGRAMS as u64 {
            assert!(limiter.admit(at(n), false, n * REFILL_SECONDS).is_some());
        }
        assert_eq!(limiter.last.len(), MAX_PROGRAMS, "exactly the limit");
        let when = MAX_PROGRAMS as u64 * REFILL_SECONDS;
        assert!(
            limiter
                .admit(at(MAX_PROGRAMS as u64), false, when)
                .is_some()
        );
        assert!(
            limiter.last.len() <= MAX_PROGRAMS,
            "one more does not grow the memory"
        );
    }

    #[test]
    fn a_burst_is_let_through_and_the_rest_counted() {
        let mut limiter = AlertLimiter::new();
        let mut written = 0;
        for n in 0..=100_u8 {
            if limiter.admit(crossing(n), false, 1000).is_some() {
                written += 1;
            }
        }
        assert_eq!(
            written, BURST,
            "a flood of programs writes a bounded number"
        );
        assert_eq!(limiter.suppressed(), 101 - u64::from(BURST));
    }

    #[test]
    fn the_next_alert_reports_how_many_were_held_back() {
        let mut limiter = AlertLimiter::new();
        for n in 0..20_u8 {
            limiter.admit(crossing(n), false, 1000);
        }
        let later = limiter
            .admit(crossing(200), false, 1000 + REFILL_SECONDS)
            .expect("refilled");
        assert_eq!(later.suppressed, 12);
        assert_eq!(limiter.suppressed(), 0);
    }

    #[test]
    fn one_program_raises_one_alert_per_cooldown() {
        let mut limiter = AlertLimiter::new();
        assert!(limiter.admit(crossing(1), false, 1000).is_some());
        assert!(
            limiter
                .admit(crossing(1), false, 1000 + COOLDOWN_SECONDS - 1)
                .is_none()
        );
        assert!(
            limiter
                .admit(crossing(1), false, 1000 + COOLDOWN_SECONDS)
                .is_some()
        );
    }

    #[test]
    fn a_clock_that_goes_back_neither_floods_nor_blocks_for_ever() {
        let mut limiter = AlertLimiter::new();
        assert!(limiter.admit(crossing(1), false, 10_000).is_some());
        assert!(
            limiter.admit(crossing(2), false, 5).is_some(),
            "another program, spare tokens"
        );
        assert!(
            limiter
                .admit(crossing(1), false, 10_000 + COOLDOWN_SECONDS)
                .is_some()
        );
    }
}

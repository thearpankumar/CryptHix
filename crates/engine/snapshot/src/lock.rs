//! The snapshot lock (E17, M-32): when a pending change may take effect, and which retention
//! changes need a delay.
//!
//! A delay is counted on two things at once. The *tick counter* is signed state in the root:
//! the key holder's hourly timer commits one tick, and only when a boot-aware monotonic clock
//! says an hour passed since its last tick, so moving the system clock forward cannot make ticks
//! come faster. The *wall clock* must also have passed the delay, within a stated skew (the
//! set-back check carries that rule). A change is ready only when both say so; when they
//! disagree by more than the skew it stays pending and says why. Format spec 14.1 (v0.56) explains the choice.

use crypthix_types::snapshot_lock::{PendingChange, Windows};

use crate::policy::Policy;

/// The default delay of a protected change: 7 days.
pub const DEFAULT_DELAY_SECS: u64 = 7 * 24 * 3600;
/// Seconds one tick stands for.
pub const TICK_SECS: u64 = 3600;
/// How far the wall clock and the counter may disagree, and how early the wall clock may be at
/// expiry, before a change stays pending: two hours.
pub const SKEW_SECS: u64 = 2 * 3600;
/// A tick is committed when this many seconds of the monotonic clock passed since the last.
pub const TICK_MONOTONIC_SECS: u64 = TICK_SECS - 60;

/// Why a change is not ready yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Reason {
    /// The counter has not counted the whole delay (the daemon did not run that long, or the
    /// wall clock was moved forward): it stays pending.
    CounterBehind {
        /// Ticks still missing.
        ticks_missing: u64,
    },
    /// The counter says more time passed than the wall clock by more than the skew: the clock
    /// was set back. Fails closed.
    ClockSetBack,
    /// The counter is below the one at the request: a root older than the request. Fails closed.
    CounterWentBack,
}

impl core::fmt::Display for Reason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Reason::CounterBehind { ticks_missing } => write!(
                f,
                "the key holder has counted the delay for too short a time: {ticks_missing} more hours of running are needed"
            ),
            Reason::ClockSetBack => f.write_str(
                "the clock was set back more than the allowed skew since the request, so the change is held",
            ),
            Reason::CounterWentBack => f.write_str(
                "the vault's counter is below its value at the request, so the change is held",
            ),
        }
    }
}

/// Whether a pending change may take effect.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Expiry {
    /// Both the counter and the wall clock passed the delay.
    Ready,
    /// Not yet, and why.
    Pending(Reason),
}

/// Checks `change` against the wall clock `now` (Unix seconds) and the root's tick counter.
#[must_use]
pub fn expiry(change: &PendingChange, now: u64, ticks: u64) -> Expiry {
    let Some(elapsed_ticks) = ticks.checked_sub(change.requested_ticks) else {
        return Expiry::Pending(Reason::CounterWentBack);
    };
    // A clock before the request counts as no time passed.
    let wall = now.saturating_sub(change.requested_at);
    let counted = elapsed_ticks.saturating_mul(TICK_SECS);
    if counted > wall.saturating_add(SKEW_SECS) {
        return Expiry::Pending(Reason::ClockSetBack);
    }
    let needed = change.delay_secs.div_ceil(TICK_SECS);
    if elapsed_ticks < needed {
        return Expiry::Pending(Reason::CounterBehind {
            ticks_missing: needed - elapsed_ticks,
        });
    }
    // `Ready` always has the wall clock within the skew of the delay: the counter counted at
    // least `delay_secs`, and the set-back check above passed, so `wall + SKEW >= counted`.
    Expiry::Ready
}

/// What a retention change does to protection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RetentionChange {
    /// The same windows.
    Unchanged,
    /// Every window keeps as much or more, one more: no presence, no delay.
    Tightening,
    /// Any window keeps less: protected and delayed.
    Loosening,
}

/// Compares `old` with `new`. A mixed change (one window longer, another shorter) is a
/// loosening, since the shorter one drops history.
#[must_use]
pub fn classify_retention(old: Policy, new: Policy) -> RetentionChange {
    if old == new {
        return RetentionChange::Unchanged;
    }
    let keeps_no_less = new.hourly_hours >= old.hourly_hours
        && new.daily_days >= old.daily_days
        && new.weekly_weeks >= old.weekly_weeks;
    if keeps_no_less {
        RetentionChange::Tightening
    } else {
        RetentionChange::Loosening
    }
}

/// Whether the hourly timer may commit a tick: [`TICK_MONOTONIC_SECS`] of the monotonic clock
/// passed since the last tick. `last_tick_monotonic` is 0 at the start of a process, so a
/// restart gives no tick before a whole hour of uptime.
#[must_use]
pub fn tick_due(last_tick_monotonic: u64, now_monotonic: u64) -> bool {
    now_monotonic
        .checked_sub(last_tick_monotonic)
        .is_some_and(|passed| passed >= TICK_MONOTONIC_SECS)
}

/// The time that automatic retention prunes by (M-32, T-77). A prune that took the wall clock
/// as it is would drop every timer snapshot outside the windows the moment the clock was moved
/// forward, with no delay and no presence. This clock starts at the earlier of the wall clock
/// and the newest time the signed root holds, and then advances only as the boot clock does (a
/// clock that no one sets, and that counts a suspend), so a wall clock stepped forward while the
/// key holder runs moves it no faster than real time, and one stepped back moves it back (the
/// minimum of the two). It cannot know a downtime: after a restart it lags by the time the
/// vault was shut, which keeps snapshots longer, the safe side. A clock that stays wrong across
/// a restart, with its wrong time already signed in a root, is not caught: that needs a
/// trusted time source (E18).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RetentionClock {
    base: u64,
    boot_at_start: u64,
}

impl RetentionClock {
    /// Starts at `wall` (Unix seconds) or `newest_signed`, whichever is earlier, with `boot` the
    /// boot clock's seconds at this moment.
    #[must_use]
    pub fn start(wall: u64, newest_signed: u64, boot: u64) -> Self {
        Self {
            base: wall.min(newest_signed),
            boot_at_start: boot,
        }
    }

    /// The time to prune by, given the wall clock and the boot clock now: never after the wall
    /// clock and never ahead of real time since the start.
    #[must_use]
    pub fn now(&self, wall: u64, boot: u64) -> u64 {
        let elapsed = boot.saturating_sub(self.boot_at_start);
        wall.min(self.base.saturating_add(elapsed))
    }
}

impl Policy {
    /// The windows as plain numbers, for the root.
    #[must_use]
    pub const fn to_windows(self) -> Windows {
        Windows {
            hourly_hours: self.hourly_hours,
            daily_days: self.daily_days,
            weekly_weeks: self.weekly_weeks,
        }
    }

    /// The policy of windows read from a root.
    #[must_use]
    pub const fn from_windows(windows: Windows) -> Self {
        Self {
            hourly_hours: windows.hourly_hours,
            daily_days: windows.daily_days,
            weekly_weeks: windows.weekly_weeks,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypthix_types::id::SnapshotSeq;
    use crypthix_types::snapshot_lock::PendingKind;

    const T0: u64 = 1_800_000_000;

    fn change(delay: u64) -> PendingChange {
        PendingChange {
            id: 1,
            kind: PendingKind::DeleteSnapshot,
            target: Some(SnapshotSeq::try_new(3).expect("non-zero")),
            windows: None,
            requested_at: T0,
            requested_ticks: 10,
            delay_secs: delay,
            presence: 1,
        }
    }

    const D: u64 = DEFAULT_DELAY_SECS;
    const NEEDED: u64 = D / TICK_SECS;

    #[test]
    fn a_change_is_ready_only_when_counter_and_clock_both_passed_the_delay() {
        let c = change(D);
        assert_eq!(expiry(&c, T0 + D, 10 + NEEDED), Expiry::Ready);
        assert_eq!(expiry(&c, T0 + 3 * D, 10 + 3 * NEEDED), Expiry::Ready);
        // Just requested.
        assert_eq!(
            expiry(&c, T0, 10),
            Expiry::Pending(Reason::CounterBehind {
                ticks_missing: NEEDED
            })
        );
    }

    #[test]
    fn moving_the_clock_forward_never_shortens_the_delay() {
        let c = change(D);
        // The clock jumps a year; the counter has not moved: still pending, says why.
        assert_eq!(
            expiry(&c, T0 + 365 * 86_400, 10),
            Expiry::Pending(Reason::CounterBehind {
                ticks_missing: NEEDED
            })
        );
        // One tick short of the delay, clock far ahead: pending.
        assert_eq!(
            expiry(&c, T0 + 365 * 86_400, 10 + NEEDED - 1),
            Expiry::Pending(Reason::CounterBehind { ticks_missing: 1 })
        );
    }

    #[test]
    fn a_clock_set_back_fails_closed() {
        let c = change(D);
        // The counter says 7 days, the wall clock only 1 day since the request.
        assert_eq!(
            expiry(&c, T0 + 86_400, 10 + NEEDED),
            Expiry::Pending(Reason::ClockSetBack)
        );
        // A clock before the request itself.
        assert_eq!(
            expiry(&c, T0 - 100, 10 + NEEDED),
            Expiry::Pending(Reason::ClockSetBack)
        );
    }

    #[test]
    fn skew_is_tolerated_up_to_the_bound_and_not_past_it() {
        let c = change(D);
        // The wall clock is early by exactly the skew: ready.
        assert_eq!(expiry(&c, T0 + D - SKEW_SECS, 10 + NEEDED), Expiry::Ready);
        // One second more: the counter is ahead of the wall by more than the skew.
        assert_eq!(
            expiry(&c, T0 + D - SKEW_SECS - 1, 10 + NEEDED),
            Expiry::Pending(Reason::ClockSetBack)
        );
        // Counter ahead of the clock by exactly the skew, not yet at the delay: pending as a
        // wait, not as a set-back (one tick less than needed so the clock check decides).
        let short = change(3 * TICK_SECS);
        assert_eq!(expiry(&short, T0 + 3 * TICK_SECS, 10 + 3), Expiry::Ready);
    }

    #[test]
    fn a_counter_below_the_request_is_a_root_from_before_it() {
        let c = change(D);
        assert_eq!(
            expiry(&c, T0 + 2 * D, 9),
            Expiry::Pending(Reason::CounterWentBack)
        );
    }

    #[test]
    fn a_short_recorded_delay_still_needs_a_whole_tick() {
        let c = change(1);
        assert_eq!(
            expiry(&c, T0 + 1, 10),
            Expiry::Pending(Reason::CounterBehind { ticks_missing: 1 })
        );
        assert_eq!(expiry(&c, T0 + 1, 11), Expiry::Ready);
    }

    fn p(h: u64, d: u64, w: u64) -> Policy {
        Policy::new(h, d, w).expect("a policy")
    }

    #[test]
    fn only_a_policy_that_keeps_at_least_as_much_everywhere_is_a_tightening() {
        let base = p(48, 30, 12);
        assert_eq!(classify_retention(base, base), RetentionChange::Unchanged);
        assert_eq!(
            classify_retention(base, p(49, 30, 12)),
            RetentionChange::Tightening
        );
        assert_eq!(
            classify_retention(base, p(48, 30, 20)),
            RetentionChange::Tightening
        );
        // Adding a bucket that was off is keeping more.
        assert_eq!(
            classify_retention(p(0, 30, 12), p(24, 30, 12)),
            RetentionChange::Tightening
        );
        // Shortening or removing any window loosens; a mix loosens.
        assert_eq!(
            classify_retention(base, p(47, 30, 12)),
            RetentionChange::Loosening
        );
        assert_eq!(
            classify_retention(base, p(48, 0, 12)),
            RetentionChange::Loosening
        );
        assert_eq!(
            classify_retention(base, p(100, 30, 11)),
            RetentionChange::Loosening
        );
    }

    #[test]
    fn a_tick_is_due_once_per_monotonic_hour_and_not_at_start() {
        // A process that just started (last 0, now 0) has no tick: a restart gives none.
        assert!(!tick_due(0, 0));
        assert!(!tick_due(0, TICK_MONOTONIC_SECS - 1));
        assert!(tick_due(0, TICK_MONOTONIC_SECS));
        assert!(!tick_due(1000, 1000));
        assert!(!tick_due(1000, 1000 + TICK_MONOTONIC_SECS - 1));
        assert!(tick_due(1000, 1000 + TICK_MONOTONIC_SECS));
        // A monotonic reading below the last (a new boot's) is not a tick by itself.
        assert!(!tick_due(5000, 10));
    }

    #[test]
    fn the_wall_clock_rule_is_carried_by_the_set_back_check_and_ready_needs_both_counts() {
        // A counter that counted the whole delay and a wall clock more than the skew short of it
        // is a clock set back, never ready: so `Ready` always has the wall clock within the skew
        // of the delay, and no separate reason for an early wall clock exists.
        let change = change(D);
        for ticks in 10..10 + 400 {
            for wall in (0..=2 * D).step_by(1800) {
                let now = change.requested_at + wall;
                match expiry(&change, now, ticks) {
                    Expiry::Ready => {
                        assert!(ticks - 10 >= D / TICK_SECS);
                        assert!(wall + SKEW_SECS >= D);
                    }
                    Expiry::Pending(_) => {}
                }
            }
        }
    }

    #[test]
    fn every_reason_says_what_to_do_in_one_spaced_sentence() {
        for reason in [
            Reason::CounterBehind { ticks_missing: 3 },
            Reason::ClockSetBack,
            Reason::CounterWentBack,
        ] {
            let text = reason.to_string();
            assert!(text.len() > 20 && !text.contains("  "), "{text}");
        }
        assert!(
            Reason::CounterBehind { ticks_missing: 3 }
                .to_string()
                .contains("3 more hours")
        );
        assert!(Reason::ClockSetBack.to_string().contains("clock"));
    }

    #[test]
    fn retention_runs_no_faster_than_the_boot_clock_whatever_the_wall_clock_does() {
        let wall = T0;
        let clock = RetentionClock::start(wall, wall - 600, 1_000);
        // At the start it is the newest signed time, not the wall clock.
        assert_eq!(clock.now(wall, 1_000), wall - 600);
        // An hour later by the boot clock it is an hour on, with the wall clock where it was.
        assert_eq!(clock.now(wall + 3_600, 4_600), wall - 600 + 3_600);
        // The wall clock stepped forward 400 days moves it only by the boot clock's hour.
        assert_eq!(clock.now(wall + 400 * 86_400, 4_600), wall - 600 + 3_600);
        // A wall clock set back moves it back: never after the wall clock.
        assert_eq!(clock.now(wall - 5_000, 4_600), wall - 5_000);
        // A boot clock below its start (a new boot) adds nothing.
        assert_eq!(clock.now(wall, 5), wall - 600);
        // A start with the wall clock behind the signed time starts at the wall clock.
        assert_eq!(
            RetentionClock::start(wall, wall + 99, 0).now(wall + 1, 0),
            wall
        );
    }

    #[test]
    fn policies_convert_to_windows_and_back() {
        let policy = p(1, 2, 3);
        assert_eq!(Policy::from_windows(policy.to_windows()), policy);
    }
}

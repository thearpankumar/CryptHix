//! The retention policy: which snapshots stay (E11).
//!
//! The buckets are natural periods of the Unix clock, as restic's `forget` uses them: a snapshot
//! stays if it is the newest of its hour, day or week and the period is inside the policy's
//! window. A pinned snapshot (one a freeze made) stays whatever the clock says, and a snapshot
//! dated after `now` is never pruned and never wins a bucket, since its date is a claim of the
//! signer's clock (AS-8) and must not push out one that is real.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crypthix_types::id::SnapshotSeq;

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
/// The Unix epoch is a Thursday: three days put a week's first day on a Monday.
const WEEK_OFFSET_DAYS: u64 = 3;

/// How long each kind of snapshot is kept. All three windows at zero is refused: a policy that
/// prunes everything is a mistake, never a setting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Policy {
    /// Keep the newest snapshot of each hour for this many hours.
    pub hourly_hours: u64,
    /// Keep the newest snapshot of each day for this many days.
    pub daily_days: u64,
    /// Keep the newest snapshot of each week for this many weeks.
    pub weekly_weeks: u64,
}

/// Why a policy is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PolicyError;

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a retention policy must keep something: all three windows are zero")
    }
}

impl std::error::Error for PolicyError {}

impl Policy {
    /// The default: hourly for 48 hours, daily for 30 days, weekly for 12 weeks.
    pub const DEFAULT: Self = Self {
        hourly_hours: 48,
        daily_days: 30,
        weekly_weeks: 12,
    };

    /// A policy with these windows.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] if all three are zero.
    pub const fn new(
        hourly_hours: u64,
        daily_days: u64,
        weekly_weeks: u64,
    ) -> Result<Self, PolicyError> {
        if hourly_hours == 0 && daily_days == 0 && weekly_weeks == 0 {
            return Err(PolicyError);
        }
        Ok(Self {
            hourly_hours,
            daily_days,
            weekly_weeks,
        })
    }
}

/// The most pinned snapshots retention keeps: the newest ones. Older pins are pruned, so pins
/// (which age never prunes) cannot fill the set of 4,096 and stop the hourly snapshot (T-49).
pub const MAX_PINNED: u64 = 256;

/// A snapshot as retention sees it.
type Item = (SnapshotSeq, u64, bool);

/// The snapshots to prune at `now`: every one that is not pinned, not dated after `now` and not
/// the newest of an hour, day or week that the policy still keeps, and every pin beyond the
/// newest [`MAX_PINNED`]. `snapshots` are
/// `(sequence number, created_at, pinned)`; their order does not matter. Equal times are
/// decided by the higher sequence number, so the answer never depends on the input order.
#[must_use]
pub fn plan_prune(
    snapshots: &[(SnapshotSeq, u64, bool)],
    now: u64,
    policy: Policy,
) -> Vec<SnapshotSeq> {
    let past: Vec<Item> = snapshots
        .iter()
        .copied()
        .filter(|(_, created, _)| *created <= now)
        .collect();
    let mut keep: BTreeSet<SnapshotSeq> = BTreeSet::new();
    let rules: [(u64, u64); 3] = [
        (HOUR, policy.hourly_hours),
        (DAY, policy.daily_days),
        (7 * DAY, policy.weekly_weeks),
    ];
    for (period, count) in rules {
        keep.extend(newest_per_bucket(&past, now, period, count));
    }
    // The newest pins stay; a pin dated after `now` is left alone like any future-dated one.
    let mut pins: Vec<(u64, SnapshotSeq)> = past
        .iter()
        .filter(|(_, _, pinned)| *pinned)
        .map(|(seq, created, _)| (*created, *seq))
        .collect();
    pins.sort_unstable_by(|a, b| b.cmp(a));
    let old_pins: BTreeSet<SnapshotSeq> = pins
        .iter()
        .skip(usize::try_from(MAX_PINNED).unwrap_or(usize::MAX))
        .map(|(_, seq)| *seq)
        .collect();
    snapshots
        .iter()
        .filter(|(seq, created, pinned)| {
            *created <= now
                && if *pinned {
                    old_pins.contains(seq)
                } else {
                    !keep.contains(seq)
                }
        })
        .map(|(seq, _, _)| *seq)
        .collect()
}

/// The bucket of `time` for a period: weeks are Monday-based.
fn bucket(time: u64, period: u64) -> u64 {
    if period == 7 * DAY {
        (time / DAY + WEEK_OFFSET_DAYS) / 7
    } else {
        time / period
    }
}

/// The newest snapshot of each of the last `count` buckets that ends at `now`'s.
fn newest_per_bucket(past: &[Item], now: u64, period: u64, count: u64) -> Vec<SnapshotSeq> {
    if count == 0 {
        return Vec::new();
    }
    let current = bucket(now, period);
    let oldest_kept = current.saturating_sub(count - 1);
    let mut best: BTreeMap<u64, (u64, SnapshotSeq)> = BTreeMap::new();
    for (seq, created, _) in past {
        let at = bucket(*created, period);
        if at < oldest_kept {
            continue;
        }
        let candidate = (*created, *seq);
        best.entry(at)
            .and_modify(|held| *held = (*held).max(candidate))
            .or_insert(candidate);
    }
    best.into_values().map(|(_, seq)| seq).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq(n: u64) -> SnapshotSeq {
        SnapshotSeq::try_new(n).expect("non-zero")
    }

    /// 2026-12-07 00:00:00 UTC, a Monday.
    const NOW: u64 = 1_796_601_600;

    fn at(hours_ago: u64) -> u64 {
        NOW - hours_ago * HOUR
    }

    fn pruned(list: &[(u64, u64, bool)], now: u64, policy: Policy) -> Vec<u64> {
        let items: Vec<_> = list.iter().map(|(s, t, p)| (seq(*s), *t, *p)).collect();
        let mut out: Vec<u64> = plan_prune(&items, now, policy)
            .iter()
            .map(|s| s.get())
            .collect();
        out.sort_unstable();
        out
    }

    #[test]
    fn an_empty_policy_is_refused_and_the_default_is_the_documented_one() {
        assert_eq!(Policy::new(0, 0, 0), Err(PolicyError));
        assert!(Policy::new(0, 0, 1).is_ok());
        assert_eq!(
            Policy::DEFAULT,
            Policy::new(48, 30, 12).expect("a policy"),
            "48 hours, 30 days, 12 weeks"
        );
    }

    #[test]
    fn the_newest_of_each_hour_stays_for_forty_eight_hours() {
        // `NOW` is on an hour. Snapshot 2 starts the hour that began 6 hours ago and 3 and 4 lie
        // inside it, so 4 (the newest) stays; 1 is 60 hours old, past the window.
        let list = [
            (1, at(60), false),
            (2, at(6), false),
            (3, at(5) - 100, false),
            (4, at(5) - 50, false),
            (5, at(1), false),
        ];
        let hourly_only = Policy::new(48, 0, 0).expect("a policy");
        assert_eq!(pruned(&list, NOW, hourly_only), vec![1, 2, 3]);
    }

    #[test]
    fn day_and_week_buckets_keep_what_the_hourly_rule_let_go() {
        // One snapshot per day for 40 days, at noon.
        let list: Vec<(u64, u64, bool)> = (0..40)
            .map(|day| (day + 1, NOW - day * DAY - 12 * HOUR, false))
            .collect();
        let kept_by = |policy: Policy| 40 - pruned(&list, NOW, policy).len();
        // `NOW` is midnight, so today's bucket is empty and 30 buckets hold 29 snapshots.
        assert_eq!(kept_by(Policy::new(0, 30, 0).expect("a policy")), 29);
        // Weeks: 12 weekly buckets hold the newest of each week; the 30-day window overlaps.
        let all = kept_by(Policy::DEFAULT);
        assert!((29..40).contains(&all), "{all}");
        let weekly = kept_by(Policy::new(0, 0, 12).expect("a policy"));
        assert!((5..=6).contains(&weekly), "{weekly}");
    }

    #[test]
    fn a_pinned_snapshot_is_never_pruned_and_a_future_one_never_wins() {
        let ancient = (1, at(24 * 400), true);
        let future = (2, NOW + 10 * DAY, false);
        let real = (3, at(3), false);
        let old = (4, at(24 * 400), false);
        let policy = Policy::new(1, 0, 0).expect("a policy");
        // Pinned stays, the future-dated one is left alone, the real one is the newest of its
        // hour only if it falls in the window (3 hours ago is outside a 1-hour window), the
        // ancient unpinned one goes.
        assert_eq!(
            pruned(&[ancient, future, real, old], NOW, policy),
            vec![3, 4]
        );
        // A future-dated snapshot does not take the place of a real one in the same bucket.
        let near_future = (5, NOW + 5, false);
        let in_hour = (6, NOW - 5, false);
        let two_hours = Policy::new(2, 0, 0).expect("a policy");
        assert_eq!(
            pruned(&[near_future, in_hour], NOW, two_hours),
            Vec::<u64>::new()
        );
    }

    #[test]
    fn pins_beyond_the_newest_cap_are_pruned_so_they_cannot_fill_the_set() {
        // T-49: a pinned snapshot is never pruned by age, but a flood of pins must not fill the
        // 4,096 places: the oldest pins past the cap go, the newest `MAX_PINNED` stay.
        let list: Vec<(u64, u64, bool)> = (1..=MAX_PINNED + 3)
            .map(|n| (n, NOW - 1000 + n, true))
            .collect();
        assert_eq!(pruned(&list, NOW, Policy::DEFAULT), vec![1, 2, 3]);
        let few: Vec<(u64, u64, bool)> =
            (1..=MAX_PINNED).map(|n| (n, at(24 * 400), true)).collect();
        assert!(
            pruned(&few, NOW, Policy::DEFAULT).is_empty(),
            "the cap itself stays"
        );
    }

    #[test]
    fn the_answer_does_not_depend_on_the_order_or_on_equal_times() {
        let a = [(1, at(2), false), (2, at(2), false), (3, at(2), false)];
        let b = [a[2], a[0], a[1]];
        let policy = Policy::new(48, 0, 0).expect("a policy");
        assert_eq!(pruned(&a, NOW, policy), vec![1, 2]);
        assert_eq!(pruned(&b, NOW, policy), vec![1, 2]);
    }

    #[test]
    fn weeks_start_on_monday() {
        // The Monday 00:00 and the Sunday before it are in different weeks.
        let monday = NOW;
        let sunday = NOW - 1;
        assert_ne!(bucket(monday, 7 * DAY), bucket(sunday, 7 * DAY));
        assert_eq!(
            bucket(monday, 7 * DAY),
            bucket(monday + 6 * DAY + 23 * HOUR, 7 * DAY)
        );
    }
}

//! The retention policy: which snapshots stay (E11).
//!
//! The buckets are natural periods of the Unix clock, as restic's `forget` uses them: a snapshot
//! stays if it is the newest of its hour, day or week and the period is inside the policy's
//! window. Only the key holder's timer fills them. A pinned snapshot (one a freeze made) stays
//! whatever the clock says, a snapshot made by hand is kept by count in a bucket of its own, and
//! a snapshot dated after `now` is never pruned and never wins a bucket, since its date is a claim of the
//! signer's clock (AS-8) and must not push out one that is real.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crypthix_types::id::SnapshotSeq;
use crypthix_types::registry::SnapshotOrigin;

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
#[non_exhaustive]
pub enum PolicyError {
    /// All three windows are zero.
    Empty,
    /// A window is longer than the most a policy takes ([`MAX_HOURLY_HOURS`],
    /// [`MAX_DAILY_DAYS`], [`MAX_WEEKLY_WEEKS`]).
    TooLong,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Empty => {
                f.write_str("a retention policy must keep something: all three windows are zero")
            }
            PolicyError::TooLong => write!(
                f,
                "a retention window is too long: at most {MAX_HOURLY_HOURS} hours, {MAX_DAILY_DAYS} days and {MAX_WEEKLY_WEEKS} weeks"
            ),
        }
    }
}

impl std::error::Error for PolicyError {}

/// The longest hourly window a policy takes: one year of hours. Windows that keep more are
/// refused, since a window with no end stops pruning of timer snapshots and fills the set
/// (T-49), and keeping more than a year takes a change of this limit.
pub const MAX_HOURLY_HOURS: u64 = 24 * 365;
/// The longest daily window: ten years of days.
pub const MAX_DAILY_DAYS: u64 = 3_650;
/// The longest weekly window: ten years of weeks.
pub const MAX_WEEKLY_WEEKS: u64 = 520;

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
    /// [`PolicyError`] if all three are zero or a window is past its maximum.
    pub const fn new(
        hourly_hours: u64,
        daily_days: u64,
        weekly_weeks: u64,
    ) -> Result<Self, PolicyError> {
        if hourly_hours == 0 && daily_days == 0 && weekly_weeks == 0 {
            return Err(PolicyError::Empty);
        }
        if hourly_hours > MAX_HOURLY_HOURS
            || daily_days > MAX_DAILY_DAYS
            || weekly_weeks > MAX_WEEKLY_WEEKS
        {
            return Err(PolicyError::TooLong);
        }
        Ok(Self {
            hourly_hours,
            daily_days,
            weekly_weeks,
        })
    }
}

/// The most pinned snapshots a vault holds. A pin is never pruned, so the cap is what keeps pins
/// from filling the set of 4,096 and stopping the hourly snapshot (T-49): a create of a 65th pin
/// is refused with a clear error, and removing a pin is E17's protected action.
pub const MAX_PINNED: u64 = 64;

/// The most snapshots made by hand that retention keeps: the newest, by count, whatever their age,
/// outside the hourly, daily and weekly buckets that only the timer fills.
pub const MAX_HAND: u64 = 20;

/// A snapshot as retention sees it.
type Item = (SnapshotSeq, u64, SnapshotOrigin);

/// The snapshots to prune at `now`: a snapshot of the timer that is not the newest of an hour,
/// day or week that the policy still keeps, and a snapshot made by hand beyond the newest
/// [`MAX_HAND`]. A pin is never pruned, and a snapshot dated after `now` is left alone.
/// `snapshots` are `(sequence number, created_at, origin)`; their order does not matter. Equal
/// times are decided by the higher sequence number, so the answer never depends on the input
/// order.
#[must_use]
pub fn plan_prune(
    snapshots: &[(SnapshotSeq, u64, SnapshotOrigin)],
    now: u64,
    policy: Policy,
) -> Vec<SnapshotSeq> {
    let timer: Vec<Item> = snapshots
        .iter()
        .copied()
        .filter(|(_, created, origin)| *created <= now && *origin == SnapshotOrigin::Timer)
        .collect();
    let mut keep: BTreeSet<SnapshotSeq> = BTreeSet::new();
    let rules: [(u64, u64); 3] = [
        (HOUR, policy.hourly_hours),
        (DAY, policy.daily_days),
        (7 * DAY, policy.weekly_weeks),
    ];
    for (period, count) in rules {
        keep.extend(newest_per_bucket(&timer, now, period, count));
    }
    // The newest hand-made ones stay, by count; they never count in a time bucket.
    let mut hand: Vec<(u64, SnapshotSeq)> = snapshots
        .iter()
        .filter(|(_, created, origin)| *created <= now && *origin == SnapshotOrigin::Hand)
        .map(|(seq, created, _)| (*created, *seq))
        .collect();
    hand.sort_unstable_by(|a, b| b.cmp(a));
    let old_hand: BTreeSet<SnapshotSeq> = hand
        .iter()
        .skip(usize::try_from(MAX_HAND).unwrap_or(usize::MAX))
        .map(|(_, seq)| *seq)
        .collect();
    snapshots
        .iter()
        .filter(|(seq, created, origin)| {
            *created <= now
                && match origin {
                    SnapshotOrigin::Timer => !keep.contains(seq),
                    SnapshotOrigin::Hand => old_hand.contains(seq),
                    _ => false,
                }
        })
        .map(|(seq, _, _)| *seq)
        .collect()
}

/// As [`plan_prune`], but a snapshot in `held` is never pruned (E17: a snapshot tied to an open
/// incident cannot be deleted, not even by retention).
#[must_use]
pub fn plan_prune_except(
    snapshots: &[(SnapshotSeq, u64, SnapshotOrigin)],
    now: u64,
    policy: Policy,
    held: &[SnapshotSeq],
) -> Vec<SnapshotSeq> {
    let mut gone = plan_prune(snapshots, now, policy);
    gone.retain(|seq| !held.contains(seq));
    gone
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
        let items: Vec<_> = list
            .iter()
            .map(|(s, t, pin)| {
                let origin = if *pin {
                    SnapshotOrigin::Pin
                } else {
                    SnapshotOrigin::Timer
                };
                (seq(*s), *t, origin)
            })
            .collect();
        let mut out: Vec<u64> = plan_prune(&items, now, policy)
            .iter()
            .map(|s| s.get())
            .collect();
        out.sort_unstable();
        out
    }

    #[test]
    fn an_empty_policy_is_refused_and_the_default_is_the_documented_one() {
        assert_eq!(Policy::new(0, 0, 0), Err(PolicyError::Empty));
        assert!(Policy::new(0, 0, 1).is_ok());
        // Each window at its maximum is taken and one more is refused.
        assert!(Policy::new(MAX_HOURLY_HOURS, MAX_DAILY_DAYS, MAX_WEEKLY_WEEKS).is_ok());
        for (h, d, w) in [
            (MAX_HOURLY_HOURS + 1, 0, 1),
            (0, MAX_DAILY_DAYS + 1, 0),
            (0, 0, MAX_WEEKLY_WEEKS + 1),
            (u64::MAX, u64::MAX, u64::MAX),
        ] {
            assert_eq!(Policy::new(h, d, w), Err(PolicyError::TooLong));
        }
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
    fn a_pin_is_never_pruned_however_many_there_are() {
        // T-49: pins are capped when they are made (`MAX_PINNED`, refused by the vault), and
        // retention never removes one: a flood of newer pins must not evict an older clean pin.
        let list: Vec<(u64, u64, bool)> = (1..=MAX_PINNED + 3)
            .map(|n| (n, NOW - 1000 + n, true))
            .collect();
        assert_eq!(pruned(&list, NOW, Policy::DEFAULT), Vec::<u64>::new());
    }

    #[test]
    fn hand_made_snapshots_are_kept_by_count_outside_the_buckets() {
        let hand = |n: u64, when: u64| (seq(n), when, SnapshotOrigin::Hand);
        let timer = |n: u64, when: u64| (seq(n), when, SnapshotOrigin::Timer);
        let gone = |list: &[Item]| {
            let mut out: Vec<u64> = plan_prune(list, NOW, Policy::DEFAULT)
                .iter()
                .map(|s| s.get())
                .collect();
            out.sort_unstable();
            out
        };
        // A flood of 30 hand-made snapshots in the last hour and a timer snapshot of the same
        // hour: the timer one stays whatever the flood does (p2: a create never evicts one that
        // retention keeps), and the oldest 10 hand-made ones go.
        let mut list: Vec<Item> = (1..=30).map(|n| hand(n, NOW - 100 + n)).collect();
        list.push(timer(31, NOW - 200));
        assert_eq!(gone(&list), (1..=10).collect::<Vec<u64>>());
        // Exactly the cap stays, however old.
        let exact: Vec<Item> = (1..=MAX_HAND).map(|n| hand(n, at(24 * 400))).collect();
        assert_eq!(gone(&exact), Vec::<u64>::new());
        // Hand-made ones never count in a bucket: the timer snapshot is not the newest of its
        // hour when a hand-made one is newer, and still stays.
        let both = [timer(1, NOW - 3000), hand(2, NOW - 10)];
        assert_eq!(gone(&both), Vec::<u64>::new());
        // A hand-made snapshot dated after `now` is left alone and does not count.
        let mut future: Vec<Item> = (1..=MAX_HAND).map(|n| hand(n, NOW - 100 + n)).collect();
        future.push(hand(99, NOW + 10 * DAY));
        assert_eq!(gone(&future), Vec::<u64>::new());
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
    fn a_held_snapshot_is_never_pruned() {
        let old = (seq(1), at(24 * 400), SnapshotOrigin::Timer);
        let old_hand: Vec<Item> = (2..=MAX_HAND + 3)
            .map(|n| (seq(n), NOW - 100 + n, SnapshotOrigin::Hand))
            .collect();
        let mut all = vec![old];
        all.extend(old_hand);
        let free = plan_prune_except(&all, NOW, Policy::DEFAULT, &[]);
        assert!(free.contains(&seq(1)) && free.contains(&seq(2)));
        let held = plan_prune_except(&all, NOW, Policy::DEFAULT, &[seq(1), seq(2)]);
        assert!(!held.contains(&seq(1)) && !held.contains(&seq(2)));
        assert_eq!(held.len(), free.len() - 2);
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

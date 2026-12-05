//! Per-program scores with decay and the alert threshold (T-23, T-75).

use std::collections::HashMap;

use crate::signal::Signal;

/// The score at which a program raises an alert.
pub const ALERT_THRESHOLD: u32 = 100;
/// The seconds in which a score halves.
pub const HALF_LIFE: u64 = 600;
/// The most programs one scoreboard tracks.
pub const MAX_SUBJECTS: usize = 4096;

/// The most a score can hold, so a long run of signals cannot wrap it.
const MAX_SCORE: u32 = 1_000_000;

/// `score` after `elapsed` seconds: halved for each half-life and, within one, reduced in a
/// straight line to the next half.
fn decay(score: u32, elapsed: u64) -> u32 {
    let halvings = elapsed / HALF_LIFE;
    if halvings >= 32 {
        return 0;
    }
    let whole = score >> halvings;
    let rest = u64::from(whole) * (elapsed % HALF_LIFE) / (2 * HALF_LIFE);
    whole - u32::try_from(rest).unwrap_or(0)
}

/// A program as the guard names it: by its executable's file and content, never by name, and
/// the tree it runs in when one is known (U1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Subject {
    /// Hash of the executable's content.
    pub program: [u8; 32],
    /// Device of the executable's file.
    pub device: u64,
    /// Inode of the executable's file.
    pub inode: u64,
    /// The process's start time in clock ticks since boot.
    pub start_ticks: u64,
    /// Hash that names an agent tree, if the program is part of one.
    pub tree: Option<[u8; 32]>,
}

/// A score that reached the threshold.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Crossing {
    /// Who.
    pub subject: Subject,
    /// What pushed it over.
    pub signal: Signal,
    /// The decayed score after the signal.
    pub score: u32,
    /// Whether the signal is one the vision sends straight to level 3.
    pub immediate: bool,
}

/// The scores of one vault's programs.
#[derive(Default, Debug)]
pub struct Scoreboard {
    scores: HashMap<Subject, (u32, u64)>,
}

impl Scoreboard {
    /// An empty board.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `signal` for `subject` at `now` (Unix seconds) and says whether the score is at the
    /// threshold. Every call at or over the threshold returns a crossing: the alert limiter
    /// decides what is written.
    pub fn add(&mut self, subject: Subject, signal: Signal, now: u64) -> Option<Crossing> {
        self.add_weighted(subject, signal, 100, now)
    }

    /// As [`add`](Self::add) with `percent` of the signal's points: 200 for a count over a hard
    /// ceiling, a quarter for a program with an exception (A7, A16).
    pub fn add_weighted(
        &mut self,
        subject: Subject,
        signal: Signal,
        percent: u32,
        now: u64,
    ) -> Option<Crossing> {
        let points = signal.points().saturating_mul(percent) / 100;
        let held = self.scores.get(&subject).copied();
        let new = held.map_or(points, |(score, at)| {
            decay(score, now.saturating_sub(at))
                .saturating_add(points)
                .min(MAX_SCORE)
        });
        if held.is_none() && self.scores.len() >= MAX_SUBJECTS && !self.make_room(new, now) {
            // Every tracked program scores higher: the newcomer is not tracked, but its own
            // signal still counts against the threshold.
            return Self::crossing(subject, signal, new);
        }
        // A clock that went back keeps the later time, so a score is never decayed twice.
        let at = held.map_or(now, |(_, at)| at.max(now));
        self.scores.insert(subject, (new, at));
        Self::crossing(subject, signal, new)
    }

    fn crossing(subject: Subject, signal: Signal, score: u32) -> Option<Crossing> {
        (score >= ALERT_THRESHOLD).then_some(Crossing {
            subject,
            signal,
            score,
            immediate: signal.immediate(),
        })
    }

    /// Drops the lowest score if it is not above `new`; says whether there is room now.
    fn make_room(&mut self, new: u32, now: u64) -> bool {
        let lowest = self
            .scores
            .iter()
            .map(|(who, (score, at))| (decay(*score, now.saturating_sub(*at)), *who))
            .min_by_key(|(score, _)| *score);
        match lowest {
            Some((score, who)) if score <= new => {
                self.scores.remove(&who);
                true
            }
            _ => false,
        }
    }

    /// The decayed score of `subject` at `now`.
    #[must_use]
    pub fn score(&self, subject: &Subject, now: u64) -> u32 {
        self.scores
            .get(subject)
            .map_or(0, |(score, at)| decay(*score, now.saturating_sub(*at)))
    }

    /// How many programs are tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.scores.len()
    }

    /// Whether no program is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scores.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who(n: u8) -> Subject {
        Subject {
            program: [n; 32],
            device: 1,
            inode: u64::from(n),
            start_ticks: 5,
            tree: None,
        }
    }

    #[test]
    fn a_canary_read_alerts_at_once_and_marks_the_program() {
        let mut board = Scoreboard::new();
        let hit = board.add(who(1), Signal::CanaryRead, 1000).expect("alert");
        assert!(hit.immediate && hit.score >= ALERT_THRESHOLD && hit.subject == who(1));
        assert_eq!(
            board.score(&who(2), 1000),
            0,
            "another program is untouched"
        );
    }

    #[test]
    fn small_signals_add_up_to_the_threshold() {
        let mut board = Scoreboard::new();
        let mut at = None;
        for i in 0..40 {
            if board.add(who(1), Signal::RepeatedDenials, 1000).is_some() {
                at = Some(i);
                break;
            }
        }
        let at = at.expect("they add up");
        assert!(at > 0, "one denial is no alert");
    }

    #[test]
    fn a_score_halves_in_the_half_life_and_decays_to_nothing() {
        let mut board = Scoreboard::new();
        board.add(who(1), Signal::CanaryRead, 0);
        let full = board.score(&who(1), 0);
        assert!(full >= ALERT_THRESHOLD);
        assert_eq!(board.score(&who(1), HALF_LIFE), full / 2);
        assert_eq!(board.score(&who(1), 2 * HALF_LIFE), full / 4);
        assert_eq!(board.score(&who(1), 70 * HALF_LIFE), 0);
        // Within a half-life the score falls in a straight line to the next half: a quarter of
        // the way down is a quarter of the drop, so the score never waits for the half-life.
        assert_eq!(board.score(&who(1), HALF_LIFE / 2), full - full / 4);
        assert_eq!(board.score(&who(1), 0), full, "reading does not change it");
    }

    #[test]
    fn a_clock_that_goes_back_does_not_raise_or_wrap_a_score() {
        let mut board = Scoreboard::new();
        board.add(who(1), Signal::CanaryRead, 5000);
        let full = board.score(&who(1), 5000);
        assert_eq!(
            board.score(&who(1), 10),
            full,
            "no decay for a time before the last signal"
        );
        board.add(who(1), Signal::RepeatedDenials, 10);
        assert!(board.score(&who(1), 10) >= full);
    }

    #[test]
    fn the_score_saturates_and_the_board_is_bounded() {
        let mut board = Scoreboard::new();
        for _ in 0..100_000 {
            board.add(who(1), Signal::CanaryRead, 0);
        }
        assert!(board.score(&who(1), 0) < u32::MAX);
        for n in 0..=255_u8 {
            for i in 0..20_u64 {
                board.add(Subject { inode: i, ..who(n) }, Signal::RepeatedDenials, 0);
            }
        }
        assert!(board.len() <= MAX_SUBJECTS);
        assert!(
            board.score(&who(1), 0) >= ALERT_THRESHOLD,
            "a flood of small new identities never evicts a program that tripped a canary"
        );
    }

    fn numbered(n: u64) -> Subject {
        Subject { inode: n, ..who(1) }
    }

    #[test]
    fn exactly_the_most_subjects_are_tracked_and_one_more_replaces_the_lowest_only_if_not_above() {
        let mut board = Scoreboard::new();
        for n in 0..MAX_SUBJECTS as u64 {
            board.add(numbered(n), Signal::RepeatedDenials, 0);
        }
        assert_eq!(board.len(), MAX_SUBJECTS, "exactly the limit");
        // One above, with a score no lower than the lowest: it takes a place, the count holds.
        board.add(numbered(1_000_000), Signal::RepeatedDenials, 0);
        assert_eq!(board.len(), MAX_SUBJECTS);
        assert!(
            board.score(&numbered(1_000_000), 0) > 0,
            "the newcomer is tracked"
        );
        // Fill the board with canary readers, then add a small signal: it is lower than every
        // tracked score, so it is not tracked, though its own signal still counts.
        let mut full = Scoreboard::new();
        for n in 0..MAX_SUBJECTS as u64 {
            full.add(numbered(n), Signal::CanaryRead, 0);
        }
        assert_eq!(full.len(), MAX_SUBJECTS);
        let crossing = full.add(numbered(2_000_000), Signal::RepeatedDenials, 0);
        assert_eq!(full.len(), MAX_SUBJECTS, "the board does not grow");
        assert_eq!(full.score(&numbered(2_000_000), 0), 0, "not tracked");
        assert!(crossing.is_none(), "one small signal alone is no alert");
        assert!(
            full.score(&numbered(0), 0) >= ALERT_THRESHOLD,
            "nobody was evicted"
        );
        // A canary read by a newcomer still alerts, and may take the place of an equal score.
        assert!(
            full.add(numbered(3_000_000), Signal::CanaryRead, 0)
                .is_some(),
            "the newcomer's own signal counts"
        );
    }

    #[test]
    fn a_program_is_told_by_file_and_start_not_by_content_alone() {
        let mut board = Scoreboard::new();
        board.add(who(1), Signal::CanaryRead, 0);
        let copy = Subject {
            inode: 99,
            ..who(1)
        };
        assert_eq!(
            board.score(&copy, 0),
            0,
            "a copy of the binary is another identity"
        );
    }

    #[test]
    fn a_weight_scales_the_points_and_a_crossing_names_the_signal() {
        let mut board = Scoreboard::new();
        board.add_weighted(who(1), Signal::MassRenames, 200, 0);
        assert_eq!(board.score(&who(1), 0), 50);
        board.add_weighted(who(2), Signal::MassRenames, 25, 0);
        assert_eq!(board.score(&who(2), 0), 6);
        board.add_weighted(who(3), Signal::MassRenames, 0, 0);
        assert_eq!(board.score(&who(3), 0), 0);
    }
}

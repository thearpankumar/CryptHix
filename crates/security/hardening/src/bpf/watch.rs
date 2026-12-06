//! The daemon's watch on the guard (M-28, M-13): a change from Full to Degraded is told once, and
//! the telling is rate bound. The watch never decides anything about service: it says that the
//! guard was lost, and the mode reads Degraded because the evidence says so, at every `status`.

/// Seconds between two alerts at least, so a guard that flaps writes few entries (M-30, T-75).
pub const MIN_GAP_SECS: u64 = 60;

/// What the helper vouched for at one look.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Look {
    /// The guard is whole.
    Whole,
    /// It is not, or nothing vouches that it is.
    NotWhole,
}

/// What the watch found: the guard was whole and is not now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Lost {
    /// The watch's own time (see [`Watch::observe`]) when the loss was told.
    pub at: u64,
}

/// The state of the watch.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Watch {
    was_whole: bool,
    last: Option<u64>,
    pending: bool,
}

impl Watch {
    /// A watch that has seen nothing: a guard that was never whole is not a guard that was lost.
    #[must_use]
    pub const fn new() -> Self {
        Self::resumed(false)
    }

    /// A watch that starts knowing whether the guard has been whole before (for example earlier
    /// in the life of the daemon): if it has, a first look that finds it not whole is a loss to
    /// tell, so a vault opened while the guard is down does not hide it.
    #[must_use]
    pub const fn resumed(was_whole: bool) -> Self {
        Self {
            was_whole,
            last: None,
            pending: false,
        }
    }

    /// One look at the guard at `now`, in seconds of a clock that never goes back (the gap
    /// between two alerts is measured on it, so setting the wall clock back silences nothing):
    /// `look` is what the helper vouches for. Returns the loss to tell, if there is one: only on the change from whole to not
    /// whole, at most once in [`MIN_GAP_SECS`]; a loss inside the gap is held and told when the
    /// gap is over, if the guard is still not whole.
    pub fn observe(&mut self, look: Look, now: u64) -> Option<Lost> {
        let whole = look == Look::Whole;
        let was = std::mem::replace(&mut self.was_whole, whole);
        if whole {
            self.pending = false;
            return None;
        }
        self.pending |= was;
        let open = self
            .last
            .is_none_or(|last| now >= last.saturating_add(MIN_GAP_SECS));
        if !self.pending || !open {
            return None;
        }
        self.pending = false;
        self.last = Some(now);
        Some(Lost { at: now })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guard_that_was_never_whole_is_not_a_loss() {
        let mut watch = Watch::new();
        for t in 0..5 {
            assert_eq!(watch.observe(Look::NotWhole, 1000 + t), None);
        }
    }

    #[test]
    fn the_change_from_whole_to_not_whole_is_told_once() {
        let mut watch = Watch::new();
        assert_eq!(watch.observe(Look::Whole, 1000), None);
        assert_eq!(watch.observe(Look::Whole, 1001), None);
        assert_eq!(watch.observe(Look::NotWhole, 1002), Some(Lost { at: 1002 }));
        for t in 3..50 {
            assert_eq!(
                watch.observe(Look::NotWhole, 1000 + t),
                None,
                "told once, not each look"
            );
        }
    }

    #[test]
    fn a_flapping_guard_is_told_at_most_once_in_the_gap_and_the_held_loss_comes_later() {
        let mut watch = Watch::new();
        watch.observe(Look::Whole, 1000);
        assert!(watch.observe(Look::NotWhole, 1001).is_some());
        assert_eq!(watch.observe(Look::Whole, 1002), None);
        assert_eq!(
            watch.observe(Look::NotWhole, 1003),
            None,
            "inside the gap: held"
        );
        assert_eq!(watch.observe(Look::NotWhole, 1001 + MIN_GAP_SECS - 1), None);
        assert_eq!(
            watch.observe(Look::NotWhole, 1001 + MIN_GAP_SECS),
            Some(Lost {
                at: 1001 + MIN_GAP_SECS
            }),
            "the gap is over and the guard is still down"
        );
    }

    #[test]
    fn a_held_loss_is_dropped_when_the_guard_is_whole_again() {
        let mut watch = Watch::new();
        watch.observe(Look::Whole, 1000);
        assert!(watch.observe(Look::NotWhole, 1001).is_some());
        watch.observe(Look::Whole, 1002);
        assert_eq!(watch.observe(Look::NotWhole, 1003), None);
        assert_eq!(watch.observe(Look::Whole, 1004), None);
        assert_eq!(watch.observe(Look::Whole, 1001 + MIN_GAP_SECS + 5), None);
    }

    #[test]
    fn a_watch_that_knew_a_whole_guard_tells_a_first_look_that_finds_it_down() {
        let mut watch = Watch::resumed(true);
        assert_eq!(watch.observe(Look::NotWhole, 10), Some(Lost { at: 10 }));
        assert_eq!(watch.observe(Look::NotWhole, 11), None, "once");
        let mut never = Watch::resumed(false);
        assert_eq!(
            never.observe(Look::NotWhole, 10),
            None,
            "never whole is no loss"
        );
    }

    #[test]
    fn a_clock_that_goes_back_tells_nothing_more() {
        let mut watch = Watch::new();
        watch.observe(Look::Whole, 5000);
        assert!(watch.observe(Look::NotWhole, 5001).is_some());
        watch.observe(Look::Whole, 10);
        assert_eq!(watch.observe(Look::NotWhole, 11), None);
        assert_eq!(watch.observe(Look::NotWhole, 12), None);
    }
}

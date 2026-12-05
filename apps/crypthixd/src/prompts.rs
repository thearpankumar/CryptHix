//! What the decider keeps for first-use prompts and the deny log (A3, A4): one prompt queue and
//! one deny aggregator for the whole decider, shared by every mount it answers.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crypthix_log::DenySummary;
use crypthix_policy::denylog::{Denial, DenyAggregator};
use crypthix_policy::prompts::PromptQueue;

/// The decider's prompts and denials.
pub struct PromptState {
    /// The pending prompts and the answers they got.
    pub queue: PromptQueue,
    denials: DenyAggregator,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    wall: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for PromptState {
    fn default() -> Self {
        Self::new()
    }
}

impl PromptState {
    /// An empty state; its clocks start now.
    #[must_use]
    pub fn new() -> Self {
        let started = Instant::now();
        Self::with_clocks(
            Box::new(move || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
            Box::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
            }),
        )
    }

    /// A state that reads time, in milliseconds, from `clock`, and the denials' windows from the
    /// same clock in whole seconds (tests move it by hand).
    #[must_use]
    pub fn with_clock(clock: Box<dyn Fn() -> u64 + Send + Sync>) -> Self {
        let shared = std::sync::Arc::new(clock);
        let again = std::sync::Arc::clone(&shared);
        Self::with_clocks(Box::new(move || shared()), Box::new(move || again() / 1000))
    }

    /// A state whose queue runs on `clock` (milliseconds since it was made) and whose denials
    /// are stamped by `wall` (Unix seconds, as the log's summaries say).
    #[must_use]
    pub fn with_clocks(
        clock: Box<dyn Fn() -> u64 + Send + Sync>,
        wall: Box<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            queue: PromptQueue::new(),
            denials: DenyAggregator::new(),
            clock,
            wall,
        }
    }

    /// The queue's clock: milliseconds since this state was made.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    /// The wall clock in Unix seconds.
    #[must_use]
    pub fn wall_seconds(&self) -> u64 {
        (self.wall)()
    }

    /// Records a denial for the log. The aggregator bounds what this keeps.
    pub fn deny(&self, denial: &Denial<'_>) {
        self.denials.record(denial, (self.wall)());
    }

    /// The summaries of the windows that are over, ready to be written to the log.
    #[must_use]
    ///
    /// Denials that overran the closed list come last, as one summary of no program and no path
    /// that holds their number, so the log shows that a storm lost some.
    pub fn take_summaries(&self) -> Vec<DenySummary> {
        self.take_summaries_at((self.wall)())
    }

    /// As [`take_summaries`](Self::take_summaries) for the windows that are over at `seconds`.
    #[must_use]
    pub fn take_summaries_at(&self, seconds: u64) -> Vec<DenySummary> {
        let mut out = self.denials.drain(seconds);
        let lost = self.denials.take_lost();
        if lost > 0 {
            out.push(DenySummary {
                program: [0; 32],
                path: [0; 32],
                operation: 0,
                count: lost,
                since: seconds,
                until: seconds,
                tree: Vec::new(),
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypthix_policy::denylog::Denial;

    fn denial(path: u8) -> Denial<'static> {
        Denial {
            program: [1; 32],
            path: [path; 32],
            operation: 5,
            tree: &[],
        }
    }

    #[test]
    fn a_summary_is_stamped_in_unix_seconds_and_a_storm_leaves_its_lost_count() {
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        let wall = std::sync::Arc::new(AtomicU64::new(1_800_000_000));
        let clock = std::sync::Arc::clone(&wall);
        let state = PromptState::with_clocks(Box::new(|| 5), Box::new(move || clock.load(SeqCst)));
        state.deny(&denial(1));
        wall.store(1_800_000_061, SeqCst);
        let first = state.take_summaries();
        assert_eq!((first.len(), first[0].since), (1, 1_800_000_000));
        // Enough windows, each full of keys, to overrun the closed list.
        let windows = crypthix_policy::denylog::MAX_READY / 32 + 4;
        for w in 0..windows {
            wall.store(
                1_800_001_000 + 60 * u64::try_from(w).expect("small"),
                SeqCst,
            );
            for k in 0..40_u8 {
                state.deny(&denial(k));
            }
        }
        wall.store(1_900_000_000, SeqCst);
        let out = state.take_summaries();
        let lost = out.last().expect("a summary of the lost");
        assert!(lost.program == [0; 32] && lost.path == [0; 32] && lost.count > 0);
        assert!(
            state.take_summaries().is_empty(),
            "the lost count is taken once"
        );
    }
}

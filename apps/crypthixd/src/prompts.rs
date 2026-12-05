//! What the decider keeps for first-use prompts and the deny log (A3, A4): one prompt queue and
//! one deny aggregator for the whole decider, shared by every mount it answers.

use std::time::Instant;

use crypthix_log::DenySummary;
use crypthix_policy::denylog::{Denial, DenyAggregator};
use crypthix_policy::prompts::PromptQueue;

/// The decider's prompts and denials.
pub struct PromptState {
    /// The pending prompts and the answers they got.
    pub queue: PromptQueue,
    denials: DenyAggregator,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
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
        Self::with_clock(Box::new(move || {
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
        }))
    }

    /// A state that reads time, in milliseconds, from `clock` (tests move it by hand).
    #[must_use]
    pub fn with_clock(clock: Box<dyn Fn() -> u64 + Send + Sync>) -> Self {
        Self {
            queue: PromptQueue::new(),
            denials: DenyAggregator::new(),
            clock,
        }
    }

    /// The queue's clock: milliseconds since this state was made.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    /// Records a denial for the log. The aggregator bounds what this keeps.
    pub fn deny(&self, denial: &Denial<'_>) {
        let seconds = self.now_ms() / 1000;
        self.denials.record(denial, seconds);
    }

    /// The summaries of the windows that are over, ready to be written to the log.
    #[must_use]
    pub fn take_summaries(&self) -> Vec<DenySummary> {
        let seconds = self.now_ms() / 1000;
        self.denials.drain(seconds)
    }
}

//! The deny log (A4, M-31): denials aggregated so a storm writes a bounded number of entries.

mod aggregator;

pub use aggregator::{
    Denial, DenyAggregator, MAX_KEYS_PER_WINDOW, MAX_PROGRAMS_PER_WINDOW, MAX_READY, SUMMARY,
    WINDOW_SECS,
};

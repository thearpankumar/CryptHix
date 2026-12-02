//! The clock a queue reads the time from (AS-8).

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch. Time is used only for expiry, never as proof of freshness
/// (AS-8); an app injects the clock, so tests move it by hand.
pub trait Clock: Send + Sync {
    /// The current time in seconds since the Unix epoch.
    fn now(&self) -> u64;
}

/// The system clock. A clock set before 1970 reads as 0.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }
}

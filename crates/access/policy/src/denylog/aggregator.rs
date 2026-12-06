//! Counting denials in windows and turning each window into a bounded list of summaries.

/// The length of a window, in seconds.
pub const WINDOW_SECS: u64 = 60;
/// The most distinct (program, path, operation) summaries one window keeps.
pub const MAX_KEYS_PER_WINDOW: usize = 32;
/// The most programs one window names after the keys are used; the rest share one summary.
pub const MAX_PROGRAMS_PER_WINDOW: usize = 16;
/// The most closed summaries kept for the log to take.
pub const MAX_READY: usize = 1024;
/// The most summaries one window can make: its keys, one for each further program and one for
/// the rest. Twice this is under 100, and any 60 seconds meet at most two windows.
pub const SUMMARY: usize = MAX_KEYS_PER_WINDOW + MAX_PROGRAMS_PER_WINDOW + 1;

/// One denial.
pub struct Denial<'a> {
    /// Hash of the denied program's executable.
    pub program: [u8; 32],
    /// Hash of the path.
    pub path: [u8; 32],
    /// The operation's code.
    pub operation: u8,
    /// Hashes of the process tree, nearest first.
    pub tree: &'a [[u8; 32]],
}

struct Entry {
    program: [u8; 32],
    path: [u8; 32],
    operation: u8,
    count: u64,
    since: u64,
    until: u64,
    tree: Vec<[u8; 32]>,
}

#[derive(Default)]
struct State {
    window: u64,
    open: Vec<Entry>,
    ready: Vec<Entry>,
    lost: u64,
}

impl State {
    /// Moves the open window to the closed list as summaries.
    fn close(&mut self) {
        for entry in self.open.drain(..) {
            if self.ready.len() < MAX_READY {
                self.ready.push(entry);
            } else {
                self.lost = self.lost.saturating_add(entry.count);
            }
        }
    }
}

/// The aggregator of denials: a window of [`WINDOW_SECS`] keeps at most [`SUMMARY`] summaries
/// however many denials it sees, so a storm writes a bounded number of log entries (M-31).
#[derive(Default)]
pub struct DenyAggregator {
    state: std::sync::Mutex<State>,
}

impl DenyAggregator {
    /// An empty aggregator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .expect("the deny aggregator is not poisoned")
    }

    /// Counts a denial at `now` seconds. A key is (program, path, operation); once a window has
    /// [`MAX_KEYS_PER_WINDOW`] keys a new one is counted under its program with no path, and
    /// once [`MAX_PROGRAMS_PER_WINDOW`] such programs exist under one shared entry of all-zero
    /// program and path.
    pub fn record(&self, denial: &Denial<'_>, now: u64) {
        let mut state = self.state();
        let window = now / WINDOW_SECS;
        if window != state.window {
            if window > state.window {
                state.close();
            }
            state.window = window.max(state.window);
        }
        let find = |open: &[Entry], program: [u8; 32], path: [u8; 32], op: u8| {
            open.iter()
                .position(|e| e.program == program && e.path == path && e.operation == op)
        };
        let exact = find(&state.open, denial.program, denial.path, denial.operation);
        let (program, path, operation, at) = if let Some(at) = exact {
            (denial.program, denial.path, denial.operation, Some(at))
        } else if state.open.len() < MAX_KEYS_PER_WINDOW {
            (denial.program, denial.path, denial.operation, None)
        } else {
            let by_program = find(&state.open, denial.program, [0; 32], 0);
            let programs = state.open.iter().filter(|e| e.path == [0; 32]).count();
            if by_program.is_some() || programs < MAX_PROGRAMS_PER_WINDOW {
                (denial.program, [0; 32], 0, by_program)
            } else {
                ([0; 32], [0; 32], 0, find(&state.open, [0; 32], [0; 32], 0))
            }
        };
        if let Some(at) = at {
            let entry = &mut state.open[at];
            entry.count = entry.count.saturating_add(1);
            entry.since = entry.since.min(now);
            entry.until = entry.until.max(now);
        } else {
            let tree = denial
                .tree
                .iter()
                .take(crypthix_log::MAX_TREE)
                .copied()
                .collect();
            state.open.push(Entry {
                program,
                path,
                operation,
                count: 1,
                since: now,
                until: now,
                tree,
            });
        }
    }

    /// The summaries of the windows that ended before `now`, oldest first.
    pub fn drain(&self, now: u64) -> Vec<crypthix_log::DenySummary> {
        let mut state = self.state();
        if now / WINDOW_SECS > state.window {
            state.close();
        }
        state
            .ready
            .drain(..)
            .map(|e| crypthix_log::DenySummary {
                program: e.program,
                path: e.path,
                operation: e.operation,
                count: e.count,
                since: e.since,
                until: e.until,
                tree: e.tree,
            })
            .collect()
    }

    /// The denials dropped because [`MAX_READY`] summaries were waiting.
    #[must_use]
    pub fn lost(&self) -> u64 {
        self.state().lost
    }

    /// The denials dropped so far, and counts them from zero again: the caller writes the number
    /// to the log, so that a storm leaves a trace of what it overran.
    pub fn take_lost(&self) -> u64 {
        std::mem::take(&mut self.state().lost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denial(program: u8, path: u8, op: u8, tree: &[[u8; 32]]) -> Denial<'_> {
        Denial {
            program: [program; 32],
            path: [path; 32],
            operation: op,
            tree,
        }
    }

    #[test]
    fn one_program_on_one_path_is_one_summary_with_its_count_and_times() {
        let a = DenyAggregator::new();
        let tree = [[9; 32], [8; 32]];
        for t in 0..100 {
            a.record(&denial(1, 2, 3, &tree), 960 + t % 50);
        }
        assert!(a.drain(960 + 10).is_empty(), "the window is still open");
        let out = a.drain(960 + 2 * WINDOW_SECS);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].count, 100);
        assert_eq!(out[0].program, [1; 32]);
        assert_eq!(out[0].since, 960);
        assert_eq!(out[0].until, 1_009);
        assert_eq!(out[0].tree, tree.to_vec());
        assert!(a.drain(10_000).is_empty(), "a summary is taken once");
    }

    #[test]
    fn ten_thousand_denials_in_a_minute_make_at_most_a_hundred_summaries_and_lose_no_count() {
        let a = DenyAggregator::new();
        let mut total = 0;
        for n in 0..10_000u32 {
            // Many programs and many paths: the worst shape for aggregation.
            let program = u8::try_from(n % 200).expect("small");
            let path = u8::try_from(n / 200 + 1).expect("small");
            a.record(&denial(program, path, 1, &[]), 5_000 + u64::from(n % 60));
            total += 1;
        }
        let out = a.drain(5_000 + 3 * WINDOW_SECS);
        assert!(out.len() <= 100, "{} summaries", out.len());
        assert!(2 * SUMMARY <= 100 && out.len() <= 2 * SUMMARY);
        assert_eq!(out.iter().map(|s| s.count).sum::<u64>(), total);
    }

    #[test]
    fn a_denial_after_the_window_starts_the_next_one() {
        let a = DenyAggregator::new();
        a.record(&denial(1, 1, 1, &[]), 0);
        a.record(&denial(1, 1, 1, &[]), WINDOW_SECS + 1);
        let out = a.drain(WINDOW_SECS + 2);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].count, 1);
        assert_eq!(a.drain(3 * WINDOW_SECS)[0].count, 1);
    }

    #[test]
    fn the_closed_summaries_are_bounded_and_the_loss_is_counted() {
        let a = DenyAggregator::new();
        // Each window holds MAX_KEYS_PER_WINDOW distinct keys, and nothing drains.
        let windows = MAX_READY / MAX_KEYS_PER_WINDOW + 4;
        let mut total = 0u64;
        for w in 0..windows {
            for k in 0..MAX_KEYS_PER_WINDOW {
                a.record(
                    &denial(1, u8::try_from(k + 1).expect("small"), 1, &[]),
                    w as u64 * WINDOW_SECS,
                );
                total += 1;
            }
        }
        let out = a.drain(windows as u64 * WINDOW_SECS + 1);
        assert!(out.len() <= MAX_READY);
        let kept: u64 = out.iter().map(|s| s.count).sum();
        assert!(a.lost() > 0);
        assert_eq!(
            kept + a.lost(),
            total,
            "every denial is in a summary or in the loss count"
        );
    }
}

//! Starting a scoped thread without a panic: the system may refuse one (a process limit, a
//! control group's limit, memory), and a data path returns what it can or an error instead of
//! panicking (style guide, CryptHix addition 4).

use std::io;
use std::thread::{self, Scope, ScopedJoinHandle};

#[cfg(test)]
thread_local! {
    /// How many more threads this test thread may start before the system "refuses" one.
    static ALLOWED: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Makes the thread that calls it refuse every thread after the next `allowed` (a seam for tests,
/// since a test cannot lower the process limit).
#[cfg(test)]
pub(crate) fn allow_only(allowed: usize) {
    ALLOWED.with(|cell| cell.set(Some(allowed)));
}

/// Lifts what [`allow_only`] set.
#[cfg(test)]
pub(crate) fn allow_all() {
    ALLOWED.with(|cell| cell.set(None));
}

/// Starts `work` on a thread of `scope`, or says why the system refused.
///
/// # Errors
///
/// The error of the system when it cannot make the thread.
pub(crate) fn scoped<'scope, 'env, T: Send + 'scope>(
    scope: &'scope Scope<'scope, 'env>,
    work: impl FnOnce() -> T + Send + 'scope,
) -> io::Result<ScopedJoinHandle<'scope, T>> {
    #[cfg(test)]
    {
        let refused = ALLOWED.with(|cell| match cell.get() {
            Some(0) => true,
            Some(left) => {
                cell.set(Some(left - 1));
                false
            }
            None => false,
        });
        if refused {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
    }
    thread::Builder::new().spawn_scoped(scope, work)
}

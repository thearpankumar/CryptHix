//! What `small_commits` exits with. The benchmark is a program with no test harness, so this is
//! the one part of it a test can reach: `tests/bench_verdict.rs` includes this file.

/// 0 when no target was missed and 1 when any was, so a missed target fails the run.
pub(crate) fn exit_code(missed: &[&str]) -> i32 {
    i32::from(!missed.is_empty())
}

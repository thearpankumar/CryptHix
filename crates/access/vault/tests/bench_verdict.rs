//! The exit status of the `small_commits` benchmark: a missed target is exit 1 (the run at the
//! end of a phase fails on it), none is 0.

#[path = "../benches/small_commits/verdict.rs"]
mod verdict;

#[test]
fn a_missed_target_exits_1_and_no_miss_exits_0() {
    assert_eq!(verdict::exit_code(&[]), 0);
    assert_eq!(verdict::exit_code(&["group commit bytes"]), 1);
    assert_eq!(verdict::exit_code(&["a", "b", "c"]), 1);
}

//! Reading `guard.toml` never panics, never fails open and keeps its limits (A8, M-29).

use crypthix_guard::playbook::{Config, MAX_FILE, MAX_RATE, Op, Playbook};

/// Parses `data` as `guard.toml`.
///
/// # Panics
///
/// If a text that does not read gives anything but the defaults, if a text that reads is over
/// its size or holds a ladder that is not in order, a rate outside its bounds or a zero where a
/// number must count, if the same text reads two ways, or if the playbook panics on a ladder
/// that read.
pub fn guard_toml(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        // The decider refuses a file that is not text before the guard sees it.
        return;
    };
    let (config, valid) = Config::parse(text);
    assert_eq!(
        (config, valid),
        Config::parse(text),
        "one text, one reading"
    );
    if !valid {
        assert_eq!(
            config,
            Config::default(),
            "a refused file runs the defaults"
        );
        return;
    }
    assert!(text.len() <= MAX_FILE, "a file over its limit read");
    assert!(
        0 < config.throttle_score
            && config.throttle_score < config.freeze_score
            && config.freeze_score < config.emergency_score,
        "ladder out of order: {config:?}"
    );
    assert!((1..=MAX_RATE).contains(&config.throttle_per_second));
    assert!(config.vault_after_trees > 0 && config.freeze_budget > 0);
    assert!(config.corroboration_secs > 0 && config.budget_secs > 0 && config.throttle_secs > 0);
    // A ladder that read is one the playbook runs on without a panic, at the clock's edges too.
    let playbook = Playbook::new(config);
    for now in [0, 1, u64::MAX / 2, u64::MAX] {
        let _ = playbook.gate(None, [1; 32], Op::Write, true, now);
        let _ = playbook.status(now);
    }
}

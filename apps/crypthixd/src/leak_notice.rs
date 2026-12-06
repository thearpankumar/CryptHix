//! The notices of leak-path control: told once per unlock, with no content and no protected path
//! (A9, M-27, T-31, T-51).
//!
//! The decider runs as the daemon's own user and cannot read the human's home, so it tells only
//! what it can see: whether the machine's swap is encrypted, and that an agent whose tree it
//! meets keeps its transcripts where the agent puts them. A notice names a category, a swap
//! device or an agent's profile name, and a command; never a file, a vault path or a byte of
//! content. The user runs `crypthix doctor leaks` for the places and the fixes.

use std::sync::Mutex;

use crypthix_fs::leak::{Category, Finding};
use crypthix_policy::agent::is_agent_name;

/// The most swap devices a notice names.
pub const MAX_SWAP_DEVICES: usize = 4;

/// The most agent names remembered for one unlock.
pub const MAX_AGENTS: usize = 64;

type Sink = Box<dyn Fn(&str) + Send + Sync>;

/// The notices of one user's unlock.
pub struct LeakNotices {
    state: Mutex<State>,
    sink: Sink,
}

#[derive(Default)]
struct State {
    swap: Option<String>,
    agents: Vec<String>,
}

impl LeakNotices {
    /// Notices written to standard error.
    #[must_use]
    pub fn new() -> Self {
        Self::with_sink(Box::new(|line| {
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "crypthixd: {line}");
        }))
    }

    /// Notices written to `sink`, one call for each line.
    #[must_use]
    pub fn with_sink(sink: Sink) -> Self {
        Self {
            state: Mutex::new(State::default()),
            sink,
        }
    }

    /// A vault was unlocked: forgets what was told, and tells of the swap in `findings`.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the notices, which is a bug.
    pub fn begin_unlock(&self, findings: &[Finding]) {
        let devices: Vec<&str> = findings
            .iter()
            .filter(|finding| finding.category == Category::Swap)
            .filter_map(|finding| finding.subject.strip_prefix("swap area "))
            .filter(|device| device.len() <= 64 && device.bytes().all(|b| b.is_ascii_graphic()))
            .take(MAX_SWAP_DEVICES)
            .collect();
        let swap = (!devices.is_empty()).then(|| {
            format!(
                "swap is not encrypted ({}): pages of protected files can reach the disk; run \
                 `crypthix doctor leaks`",
                devices.join(", ")
            )
        });
        let mut state = self.state.lock().expect("the notices are not poisoned");
        *state = State {
            swap: swap.clone(),
            ..State::default()
        };
        drop(state);
        if let Some(line) = swap {
            (self.sink)(&line);
        }
    }

    /// An agent's tree was met: tells the first time in an unlock, and never again.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the notices, which is a bug.
    pub fn agent_seen(&self, name: &str) {
        if !is_agent_name(name) {
            return;
        }
        let line = {
            let mut state = self.state.lock().expect("the notices are not poisoned");
            if state.agents.len() >= MAX_AGENTS || state.agents.iter().any(|told| told == name) {
                return;
            }
            state.agents.push(name.to_owned());
            agent_line(name)
        };
        (self.sink)(&line);
    }

    /// Every notice in force, as one text, or empty.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the notices, which is a bug.
    #[must_use]
    pub fn text(&self) -> String {
        let state = self.state.lock().expect("the notices are not poisoned");
        let mut lines: Vec<String> = state.swap.iter().cloned().collect();
        lines.extend(state.agents.iter().map(|name| agent_line(name)));
        lines.join("; ")
    }
}

/// What is said of an agent: its profile name, where its transcripts probably are, the command.
fn agent_line(name: &str) -> String {
    format!(
        "agent {name} may keep its transcripts and history outside the vault, as plain text \
         (this process cannot read your home to check); run `crypthix doctor leaks`"
    )
}

impl Default for LeakNotices {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    fn swap(subject: &str) -> Finding {
        Finding {
            category: Category::Swap,
            subject: subject.to_owned(),
            detail: "SECRET-DETAIL".to_owned(),
            fix: "SECRET-FIX".to_owned(),
        }
    }

    fn notices() -> (LeakNotices, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let notices = LeakNotices::with_sink(Box::new(move |line| {
            sink.lock().expect("lines").push(line.to_owned());
        }));
        (notices, lines)
    }

    #[test]
    fn an_unencrypted_swap_is_told_once_per_unlock_and_shows_in_the_text() {
        let (notices, lines) = notices();
        notices.begin_unlock(&[swap("swap area /dev/sda2")]);
        assert_eq!(lines.lock().expect("lines").len(), 1);
        let line = lines.lock().expect("lines")[0].clone();
        assert!(
            line.contains("swap") && line.contains("/dev/sda2"),
            "{line}"
        );
        assert!(line.contains("crypthix doctor leaks"), "{line}");
        assert!(notices.text().contains("/dev/sda2"));
        // The same machine, the next unlock: told again, once.
        notices.begin_unlock(&[swap("swap area /dev/sda2")]);
        assert_eq!(lines.lock().expect("lines").len(), 2);
        // A machine with no such swap says nothing and shows nothing.
        notices.begin_unlock(&[]);
        assert_eq!(lines.lock().expect("lines").len(), 2);
        assert_eq!(notices.text(), "");
    }

    #[test]
    fn an_agent_is_told_once_per_unlock_and_a_new_unlock_starts_afresh() {
        let (notices, lines) = notices();
        notices.begin_unlock(&[]);
        notices.agent_seen("claude-code");
        notices.agent_seen("claude-code");
        notices.agent_seen("codex");
        assert_eq!(lines.lock().expect("lines").len(), 2);
        let text = notices.text();
        assert!(
            text.contains("claude-code") && text.contains("codex"),
            "{text}"
        );
        assert!(text.contains("outside the vault"), "{text}");
        notices.begin_unlock(&[]);
        assert_eq!(notices.text(), "");
        notices.agent_seen("claude-code");
        assert_eq!(lines.lock().expect("lines").len(), 3);
    }

    #[test]
    fn a_notice_carries_no_detail_no_fix_and_nothing_but_a_swap_device_or_an_agent_name() {
        let (notices, lines) = notices();
        let other = Finding {
            category: Category::AgentStore,
            subject: "/home/me/vault/payroll.txt".to_owned(),
            detail: "SECRET-DETAIL".to_owned(),
            fix: "SECRET-FIX".to_owned(),
        };
        notices.begin_unlock(&[swap("swap area /dev/sda2"), other]);
        notices.agent_seen("a name \u{7} with\ncontrol");
        let everything = format!(
            "{} {}",
            notices.text(),
            lines.lock().expect("lines").join(" ")
        );
        for leaked in ["SECRET", "payroll", "/home/me", "\u{7}", "\ncontrol"] {
            assert!(!everything.contains(leaked), "{leaked:?} in {everything}");
        }
    }

    #[test]
    fn a_notice_names_at_most_four_swap_devices() {
        let (notices, _) = notices();
        let areas = |count: usize| -> Vec<Finding> {
            (0..count)
                .map(|n| swap(&format!("swap area /dev/sd{n}")))
                .collect()
        };
        notices.begin_unlock(&areas(MAX_SWAP_DEVICES));
        let four = notices.text();
        assert!(four.contains("/dev/sd3"), "{four}");
        notices.begin_unlock(&areas(MAX_SWAP_DEVICES + 1));
        let five = notices.text();
        assert!(
            five.contains("/dev/sd3") && !five.contains("/dev/sd4"),
            "{five}"
        );
    }

    #[test]
    fn the_names_kept_for_one_unlock_are_bounded() {
        let (notices, lines) = notices();
        notices.begin_unlock(&[]);
        for n in 0..(MAX_AGENTS * 3) {
            notices.agent_seen(&format!("agent-{n}"));
        }
        assert_eq!(lines.lock().expect("lines").len(), MAX_AGENTS);
        assert!(notices.text().len() < 64 * 1024);
    }
}

//! The per-agent access feed (U1): what each agent tree asked for and what it got, newest last,
//! in memory and bounded. It shows the user a running agent's reach; it is not the log.

use std::collections::{HashMap, VecDeque};

/// The most agents the feed keeps; a new name beyond it drops the one idle longest.
pub const MAX_FEED_AGENTS: usize = 32;
/// The most entries kept for one agent; the oldest is dropped first.
pub const MAX_FEED_ENTRIES: usize = 128;
/// The longest path kept in an entry, in bytes; a longer one is cut.
pub const MAX_FEED_PATH: usize = 256;

/// One access of an agent tree.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FeedEntry {
    /// Unix seconds.
    pub at: u64,
    /// The operation's code on the decider's channel.
    pub operation: u8,
    /// Whether the access was allowed.
    pub allowed: bool,
    /// The path, cut to [`MAX_FEED_PATH`] bytes.
    pub path: Vec<u8>,
}

/// The feeds of every agent.
#[derive(Default)]
pub struct Feed {
    agents: HashMap<String, (u64, VecDeque<FeedEntry>)>,
    tick: u64,
}

impl Feed {
    /// An empty feed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Notes an access of `agent`.
    pub fn record(&mut self, agent: &str, mut entry: FeedEntry) {
        entry.path.truncate(MAX_FEED_PATH);
        self.tick += 1;
        if !self.agents.contains_key(agent) && self.agents.len() >= MAX_FEED_AGENTS {
            let idle = self
                .agents
                .iter()
                .min_by_key(|(_, (seen, _))| *seen)
                .map(|(name, _)| name.clone());
            if let Some(name) = idle {
                self.agents.remove(&name);
            }
        }
        let (seen, entries) = self.agents.entry(agent.to_owned()).or_default();
        *seen = self.tick;
        if entries.len() == MAX_FEED_ENTRIES {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    /// The entries of `agent`, oldest first, at most the last `limit`; empty for an unknown name.
    #[must_use]
    pub fn entries(&self, agent: &str, limit: usize) -> Vec<FeedEntry> {
        self.agents.get(agent).map_or_else(Vec::new, |(_, list)| {
            list.iter()
                .skip(list.len().saturating_sub(limit))
                .cloned()
                .collect()
        })
    }

    /// The agents that have entries, sorted.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.agents.keys().cloned().collect();
        names.sort();
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: u64, path: &[u8]) -> FeedEntry {
        FeedEntry {
            at: n,
            operation: 5,
            allowed: n.is_multiple_of(2),
            path: path.to_vec(),
        }
    }

    #[test]
    fn an_agent_keeps_its_newest_entries_in_order() {
        let mut feed = Feed::new();
        for n in 0..(MAX_FEED_ENTRIES as u64 + 10) {
            feed.record("claude-code", entry(n, b"a"));
        }
        let all = feed.entries("claude-code", usize::MAX);
        assert_eq!(all.len(), MAX_FEED_ENTRIES);
        assert_eq!(all[0].at, 10);
        let last = feed.entries("claude-code", 3);
        assert_eq!(
            last.iter().map(|e| e.at).collect::<Vec<_>>(),
            [135, 136, 137]
        );
        assert_eq!(feed.entries("codex", 5).len(), 0);
        assert_eq!(feed.names(), ["claude-code"]);
    }

    #[test]
    fn a_long_path_is_cut_and_too_many_agents_drop_the_one_idle_longest() {
        let mut feed = Feed::new();
        feed.record("a0", entry(1, &[b'x'; MAX_FEED_PATH + 50]));
        assert_eq!(feed.entries("a0", 1)[0].path.len(), MAX_FEED_PATH);
        for n in 1..MAX_FEED_AGENTS {
            feed.record(&format!("a{n}"), entry(1, b"p"));
        }
        feed.record("a0", entry(2, b"again"));
        feed.record("fresh", entry(3, b"p"));
        let names = feed.names();
        assert_eq!(names.len(), MAX_FEED_AGENTS);
        assert!(names.contains(&"a0".to_owned()), "a0 was seen last but one");
        assert!(!names.contains(&"a1".to_owned()), "a1 was idle longest");
        assert!(names.contains(&"fresh".to_owned()));
    }
}

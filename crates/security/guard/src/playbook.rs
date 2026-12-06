//! The response playbook (A8): the ladder from an alert to an emergency rotation, within a
//! denial-of-service budget (M-30, T-75).
//!
//! The playbook is a state machine and nothing else. It is told alerts and the time (always an
//! argument, so tests move it by hand) and answers with [`Action`]s for the caller to apply; it
//! touches no file, no process and no key. The caller (the daemon) applies a freeze in the
//! decider, writes the log entry in the same commit as the effect, takes the snapshot and does
//! the rotation in the key holder.

use std::collections::HashMap;

use crate::alert::Alert;

/// The longest `guard.toml` read.
pub const MAX_FILE: usize = 4096;
/// The most answers a second a throttle may allow.
pub const MAX_RATE: u32 = 10_000;

/// A rung of the ladder (vision 5.7).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Level {
    /// Level 1: an alert, no other effect.
    Alert = 1,
    /// Level 2: the program's answers are rate limited.
    Throttle = 2,
    /// Level 3: writes and protected reads are denied to the tree, then the vault.
    Freeze = 3,
    /// Level 4: a KEK rotation and withdrawn approvals.
    Emergency = 4,
}

/// What the caller must do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// Rate limit the identity to this many answers a second.
    Throttle {
        /// The tree or program the limit is for.
        key: [u8; 32],
        /// Answers a second.
        per_second: u32,
    },
    /// Freeze the tree or program, and pin a snapshot.
    FreezeTree {
        /// The tree or program.
        key: [u8; 32],
    },
    /// Freeze the whole vault, and pin a snapshot.
    FreezeVault,
    /// Rotate the KEK through the E7 path.
    Rotate,
    /// Withdraw the approvals of the program.
    Revoke {
        /// The program's hash.
        program: [u8; 32],
    },
}

/// The levels and numbers of `guard.toml`'s `[playbook]` table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    /// Score at which a program is throttled.
    pub throttle_score: u32,
    /// Score at which its tree is frozen.
    pub freeze_score: u32,
    /// Score at which an emergency rotation starts (the vault must be frozen).
    pub emergency_score: u32,
    /// Answers a second for a throttled program.
    pub throttle_per_second: u32,
    /// Frozen trees inside the window that freeze the whole vault.
    pub vault_after_trees: u32,
    /// Seconds in which those trees count.
    pub corroboration_secs: u64,
    /// Freezes the playbook starts in one budget window, over all identities.
    pub freeze_budget: u32,
    /// Seconds of the budget window.
    pub budget_secs: u64,
    /// Seconds after an unfreeze in which the same identity is not frozen again.
    pub quiet_secs: u64,
    /// Seconds between two emergency rotations.
    pub rotation_gap_secs: u64,
    /// Seconds a throttle lasts.
    pub throttle_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            throttle_score: 150,
            freeze_score: 250,
            emergency_score: 400,
            throttle_per_second: 20,
            vault_after_trees: 3,
            corroboration_secs: 600,
            freeze_budget: 8,
            budget_secs: 3600,
            quiet_secs: 300,
            rotation_gap_secs: 3600,
            throttle_secs: 600,
        }
    }
}

impl Config {
    /// Reads `guard.toml`. Anything that is not a well-formed, consistent file gives the
    /// defaults and `false`: the daemon never fails open and never runs without a ladder.
    #[must_use]
    pub fn parse(text: &str) -> (Self, bool) {
        Self::try_parse(text).map_or((Self::default(), false), |config| (config, true))
    }

    fn try_parse(text: &str) -> Option<Self> {
        if text.len() > MAX_FILE {
            return None;
        }
        let mut config = Self::default();
        let mut inside = false;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') {
                if line != "[playbook]" || inside {
                    return None;
                }
                inside = true;
                continue;
            }
            let (key, value) = line.split_once('=')?;
            let value: u64 = value.trim().parse().ok()?;
            if !inside {
                return None;
            }
            let small = || u32::try_from(value).ok();
            match key.trim() {
                "throttle_score" => config.throttle_score = small()?,
                "freeze_score" => config.freeze_score = small()?,
                "emergency_score" => config.emergency_score = small()?,
                "throttle_per_second" => config.throttle_per_second = small()?,
                "vault_after_trees" => config.vault_after_trees = small()?,
                "freeze_budget" => config.freeze_budget = small()?,
                "corroboration_secs" => config.corroboration_secs = value,
                "budget_secs" => config.budget_secs = value,
                "quiet_secs" => config.quiet_secs = value,
                "rotation_gap_secs" => config.rotation_gap_secs = value,
                "throttle_secs" => config.throttle_secs = value,
                _ => return None,
            }
        }
        config.consistent().then_some(config)
    }

    fn consistent(&self) -> bool {
        self.throttle_score > 0
            && self.throttle_score < self.freeze_score
            && self.freeze_score < self.emergency_score
            && (1..=MAX_RATE).contains(&self.throttle_per_second)
            && self.vault_after_trees > 0
            && self.freeze_budget > 0
            && self.corroboration_secs > 0
            && self.budget_secs > 0
            && self.throttle_secs > 0
    }
}

/// A scope a response applies to (A8): a tree or program by its hash, or the whole vault. Never
/// a path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    /// The whole vault.
    Vault,
    /// One process tree (or program), named by its hash.
    Tree([u8; 32]),
}

/// One scope the playbook holds something against: what `crypthix guard status` shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ScopeStatus {
    /// The scope.
    pub scope: Scope,
    /// The rung it is on.
    pub level: Level,
    /// Seconds left of the throttle or of the quiet period after an unfreeze; 0 for a freeze,
    /// which ends only by a protected unfreeze.
    pub cooldown_secs: u64,
}

/// What a request of the decider is told.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Gate {
    /// Served as the policy says.
    Pass,
    /// Served after this many milliseconds.
    Delay(u64),
    /// Refused: the scope is frozen.
    Deny,
}

/// The kind of request a gate is asked about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// A read of contents.
    Read,
    /// Any change.
    Write,
}

/// One vault's playbook.
#[derive(Debug)]
pub struct Playbook {
    config: Config,
    frozen: HashMap<[u8; 32], u64>,
    vault_frozen: Option<u64>,
    throttled: HashMap<[u8; 32], u64>,
    quiet: HashMap<[u8; 32], u64>,
    starts: Vec<u64>,
    rotating: bool,
    last_rotation: Option<u64>,
    withheld: u64,
    seen: u64,
    pruned_at: u64,
}

impl Playbook {
    /// A playbook with `config`.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            config,
            frozen: HashMap::new(),
            vault_frozen: None,
            throttled: HashMap::new(),
            quiet: HashMap::new(),
            starts: Vec::new(),
            rotating: false,
            last_rotation: None,
            withheld: 0,
            seen: 0,
            pruned_at: u64::MAX,
        }
    }

    /// The rung an alert reaches by itself. A signal with almost no false positives goes straight
    /// to a freeze, whatever its score and any exception; a behaviour alert marked as learning
    /// stays an alert (W7).
    #[must_use]
    pub fn level_of(&self, alert: &Alert) -> Level {
        let crossing = &alert.crossing;
        if crossing.immediate {
            return Level::Freeze;
        }
        if !alert.escalates() {
            return Level::Alert;
        }
        let score = crossing.score;
        if score >= self.config.emergency_score {
            Level::Emergency
        } else if score >= self.config.freeze_score {
            Level::Freeze
        } else if score >= self.config.throttle_score {
            Level::Throttle
        } else {
            Level::Alert
        }
    }

    /// Takes an alert and says what to do.
    pub fn on_alert(&mut self, alert: &Alert, now: u64) -> Vec<Action> {
        // A clock that goes back never gives back budget or ends a quiet period early.
        self.seen = self.seen.max(now);
        let now = self.seen;
        let level = self.level_of(alert);
        let subject = alert.crossing.subject;
        let key = subject.tree.unwrap_or(subject.program);
        let mut out = Vec::new();
        self.prune(now);
        if level >= Level::Throttle
            && level < Level::Freeze
            && !self.throttled.contains_key(&key)
            && !self.is_frozen(&key)
        {
            self.throttled
                .insert(key, now.saturating_add(self.config.throttle_secs));
            out.push(Action::Throttle {
                key,
                per_second: self.config.throttle_per_second,
            });
        }
        if level >= Level::Freeze {
            self.freeze(key, now, &mut out);
        }
        if level == Level::Emergency {
            self.emergency(subject.program, now, &mut out);
        }
        out
    }

    fn is_frozen(&self, key: &[u8; 32]) -> bool {
        self.vault_frozen.is_some() || self.frozen.contains_key(key)
    }

    fn freeze(&mut self, key: [u8; 32], now: u64, out: &mut Vec<Action>) {
        if self.is_frozen(&key) {
            return;
        }
        if self.quiet.get(&key).is_some_and(|until| now < *until) {
            return;
        }
        let window = self.config.budget_secs;
        self.starts.retain(|at| now < at.saturating_add(window));
        if self.starts.len() >= self.config.freeze_budget as usize {
            self.withheld = self.withheld.saturating_add(1);
            return;
        }
        self.starts.push(now);
        self.throttled.remove(&key);
        self.frozen.insert(key, now);
        out.push(Action::FreezeTree { key });
        let span = self.config.corroboration_secs;
        let recent = self
            .frozen
            .values()
            .filter(|at| now < at.saturating_add(span))
            .count();
        if recent >= self.config.vault_after_trees as usize {
            self.vault_frozen = Some(now);
            out.push(Action::FreezeVault);
        }
    }

    fn emergency(&mut self, program: [u8; 32], now: u64, out: &mut Vec<Action>) {
        let gap_over = self
            .last_rotation
            .is_none_or(|at| now >= at.saturating_add(self.config.rotation_gap_secs));
        if self.vault_frozen.is_none() || self.rotating || !gap_over {
            return;
        }
        self.rotating = true;
        self.last_rotation = Some(now);
        out.push(Action::Rotate);
        out.push(Action::Revoke { program });
    }

    /// The caller finished (or gave up) the rotation it was told to start.
    pub fn rotation_done(&mut self) {
        self.rotating = false;
    }

    /// Lifts the freeze of `key` (a protected change: the caller checked presence and logged).
    /// The same identity is not frozen again for [`Config::quiet_secs`].
    pub fn unfreeze_tree(&mut self, key: &[u8; 32], now: u64) -> bool {
        self.seen = self.seen.max(now);
        if self.frozen.remove(key).is_none() {
            return false;
        }
        self.quiet
            .insert(*key, self.seen.saturating_add(self.config.quiet_secs));
        true
    }

    /// Lifts the freeze of the vault and of every tree.
    pub fn unfreeze_vault(&mut self, now: u64) -> bool {
        self.seen = self.seen.max(now);
        if self.vault_frozen.is_none() && self.frozen.is_empty() {
            return false;
        }
        let until = self.seen.saturating_add(self.config.quiet_secs);
        for (key, _) in self.frozen.drain() {
            self.quiet.insert(key, until);
        }
        self.vault_frozen = None;
        true
    }

    /// What a request of `tree` (or of `program` when it has none) is told. A frozen scope
    /// refuses every write and every read of a protected class and serves the rest; a throttled
    /// identity waits. The key holder's own work and a user's unlock never come here: only
    /// mount requests are asked.
    #[must_use]
    pub fn gate(
        &self,
        tree: Option<[u8; 32]>,
        program: [u8; 32],
        op: Op,
        protected: bool,
        now: u64,
    ) -> Gate {
        let key = tree.unwrap_or(program);
        if (self.vault_frozen.is_some() || self.frozen.contains_key(&key))
            && (op == Op::Write || protected)
        {
            return Gate::Deny;
        }
        match self.throttled.get(&key) {
            Some(until) if now < *until => {
                Gate::Delay(1000 / u64::from(self.config.throttle_per_second))
            }
            _ => Gate::Pass,
        }
    }

    /// The scopes that are frozen: the vault, then each tree. Never a path.
    #[must_use]
    pub fn frozen(&self) -> (bool, usize) {
        (self.vault_frozen.is_some(), self.frozen.len())
    }

    /// What the playbook holds against each scope, vault first, then trees by level (highest
    /// first) and hash; at `now`.
    #[must_use]
    pub fn status(&self, now: u64) -> Vec<ScopeStatus> {
        let mut out = Vec::new();
        if self.vault_frozen.is_some() {
            out.push(ScopeStatus {
                scope: Scope::Vault,
                level: if self.rotating
                    || self
                        .last_rotation
                        .is_some_and(|at| now < at.saturating_add(self.config.rotation_gap_secs))
                {
                    Level::Emergency
                } else {
                    Level::Freeze
                },
                cooldown_secs: 0,
            });
        }
        let mut trees: Vec<ScopeStatus> = Vec::new();
        for key in self.frozen.keys() {
            trees.push(ScopeStatus {
                scope: Scope::Tree(*key),
                level: Level::Freeze,
                cooldown_secs: 0,
            });
        }
        let left = |until: &u64| until.saturating_sub(now);
        for (key, until) in &self.throttled {
            if *until > now && !self.frozen.contains_key(key) {
                trees.push(ScopeStatus {
                    scope: Scope::Tree(*key),
                    level: Level::Throttle,
                    cooldown_secs: left(until),
                });
            }
        }
        for (key, until) in &self.quiet {
            if *until > now && !self.frozen.contains_key(key) && !self.throttled.contains_key(key) {
                trees.push(ScopeStatus {
                    scope: Scope::Tree(*key),
                    level: Level::Alert,
                    cooldown_secs: left(until),
                });
            }
        }
        // Frozen first, so a list that is cut shows the scopes the user must lift (W29).
        trees.sort_by_key(|s| {
            (
                std::cmp::Reverse(s.level),
                match s.scope {
                    Scope::Tree(key) => key,
                    Scope::Vault => [0; 32],
                },
            )
        });
        out.extend(trees);
        out
    }

    /// Whether a request of `tree` (or `program`) would be refused as frozen: the vault is
    /// frozen, or that identity is.
    #[must_use]
    pub fn is_frozen_identity(&self, tree: Option<[u8; 32]>, program: [u8; 32]) -> bool {
        self.is_frozen(&tree.unwrap_or(program))
    }

    /// Whether `tree` (or `program` when it has none) is frozen on its own, whatever the vault
    /// is: the one who unfreezes must not be what is frozen (W29).
    #[must_use]
    pub fn is_frozen_alone(&self, tree: Option<[u8; 32]>, program: [u8; 32]) -> bool {
        self.frozen.contains_key(&tree.unwrap_or(program))
    }

    /// The identities the playbook holds anything for (throttles, freezes, quiet periods).
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.frozen.len() + self.throttled.len() + self.quiet.len()
    }

    /// Drops the throttles and quiet periods that ended, at most once a second: the scan costs
    /// as much as the identities held, and the steps of the same second do not pay it again.
    fn prune(&mut self, now: u64) {
        if now == self.pruned_at {
            return;
        }
        self.pruned_at = now;
        self.throttled.retain(|_, until| *until > now);
        self.quiet.retain(|_, until| *until > now);
    }

    /// Replaces the numbers in force (the accepted `guard.toml`) and keeps what is frozen.
    pub fn reconfigure(&mut self, config: Config) {
        self.config = config;
    }

    /// Freezes the budget or the corroboration held back.
    #[must_use]
    pub const fn withheld(&self) -> u64 {
        self.withheld
    }

    /// The configuration in force.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::score::{Crossing, Subject};
    use crate::signal::Signal;

    fn subject(n: u8, tree: Option<u8>) -> Subject {
        Subject {
            program: [n; 32],
            device: 1,
            inode: u64::from(n),
            start_ticks: 1,
            tree: tree.map(|t| [t; 32]),
        }
    }

    fn alert(n: u8, tree: Option<u8>, signal: Signal, score: u32, learning: bool) -> Alert {
        Alert {
            crossing: Crossing {
                subject: subject(n, tree),
                signal,
                score,
                immediate: signal.immediate(),
            },
            at: 0,
            suppressed: 0,
            learning,
            context: false,
        }
    }

    /// The telemetry's alerts are context: a score of any size acts on nothing (T-75, M-155).
    #[test]
    fn an_alert_of_the_telemetry_acts_on_nothing_whatever_its_score() {
        let mut book = Playbook::new(Config::default());
        let context = Alert {
            context: true,
            ..alert(9, None, Signal::MassReads, 1_000_000, false)
        };
        assert_eq!(book.level_of(&context), Level::Alert);
        assert_eq!(book.on_alert(&context, 100).len(), 0);
    }

    fn behaviour(n: u8, score: u32) -> Alert {
        alert(n, None, Signal::MassWrites, score, false)
    }

    fn canary(n: u8, tree: Option<u8>) -> Alert {
        alert(n, tree, Signal::CanaryRead, 200, false)
    }

    fn pb() -> Playbook {
        Playbook::new(Config::default())
    }

    #[test]
    fn the_ladder_follows_the_score() {
        let p = pb();
        assert_eq!(p.level_of(&behaviour(1, 100)), Level::Alert);
        assert_eq!(p.level_of(&behaviour(1, 150)), Level::Throttle);
        assert_eq!(p.level_of(&behaviour(1, 250)), Level::Freeze);
        assert_eq!(p.level_of(&behaviour(1, 400)), Level::Emergency);
    }

    #[test]
    fn a_canary_goes_straight_to_freeze_whatever_the_score() {
        let p = pb();
        assert_eq!(
            p.level_of(&alert(1, None, Signal::CanaryRead, 100, false)),
            Level::Freeze
        );
        assert_eq!(
            p.level_of(&alert(1, None, Signal::UnauthenticatedAdmin, 100, false)),
            Level::Freeze
        );
    }

    #[test]
    fn learning_holds_back_behaviour_but_never_a_canary() {
        let mut p = pb();
        let held = alert(1, None, Signal::MassWrites, 500, true);
        assert_eq!(p.level_of(&held), Level::Alert);
        assert_eq!(p.on_alert(&held, 10), Vec::<Action>::new());
        let c = alert(2, None, Signal::CanaryRead, 200, true);
        assert_eq!(p.level_of(&c), Level::Freeze);
        assert_eq!(
            p.on_alert(&c, 10),
            vec![Action::FreezeTree { key: [2; 32] }]
        );
    }

    #[test]
    fn throttle_names_the_program() {
        let mut p = pb();
        let acts = p.on_alert(&behaviour(3, 160), 10);
        assert_eq!(
            acts,
            vec![Action::Throttle {
                key: [3; 32],
                per_second: 20
            }]
        );
        assert_eq!(p.gate(None, [3; 32], Op::Read, true, 10), Gate::Delay(50));
        assert_eq!(p.gate(None, [4; 32], Op::Read, true, 10), Gate::Pass);
    }

    #[test]
    fn a_freeze_takes_the_tree_and_not_the_vault() {
        let mut p = pb();
        let acts = p.on_alert(&canary(5, Some(9)), 10);
        assert_eq!(acts, vec![Action::FreezeTree { key: [9; 32] }]);
        assert_eq!(p.frozen(), (false, 1));
        // Writes and protected reads of the tree (any program in it) are denied, reads of
        // ordinary files and every other tree pass.
        assert_eq!(
            p.gate(Some([9; 32]), [6; 32], Op::Write, false, 11),
            Gate::Deny
        );
        assert_eq!(
            p.gate(Some([9; 32]), [6; 32], Op::Read, true, 11),
            Gate::Deny
        );
        assert_eq!(
            p.gate(Some([9; 32]), [6; 32], Op::Read, false, 11),
            Gate::Pass
        );
        assert_eq!(p.gate(None, [7; 32], Op::Write, true, 11), Gate::Pass);
        assert_eq!(
            p.gate(Some([8; 32]), [7; 32], Op::Write, true, 11),
            Gate::Pass
        );
    }

    #[test]
    fn the_vault_freezes_only_past_the_bound_of_distinct_trees() {
        let mut p = pb();
        assert_eq!(p.on_alert(&canary(1, None), 10).len(), 1);
        assert_eq!(p.on_alert(&canary(2, None), 20).len(), 1);
        // The same identity again changes nothing.
        assert_eq!(p.on_alert(&canary(2, None), 21), Vec::<Action>::new());
        assert_eq!(p.frozen(), (false, 2));
        let acts = p.on_alert(&canary(3, None), 30);
        assert_eq!(
            acts,
            vec![Action::FreezeTree { key: [3; 32] }, Action::FreezeVault]
        );
        assert_eq!(p.gate(None, [99; 32], Op::Write, false, 31), Gate::Deny);
        assert_eq!(p.gate(None, [99; 32], Op::Read, true, 31), Gate::Deny);
        assert_eq!(p.gate(None, [99; 32], Op::Read, false, 31), Gate::Pass);
    }

    #[test]
    fn trees_far_apart_in_time_do_not_add_up_to_a_vault_freeze() {
        let mut p = pb();
        for (n, t) in [(1, 0), (2, 700), (3, 1400)] {
            let acts = p.on_alert(&canary(n, None), t);
            assert_eq!(acts, vec![Action::FreezeTree { key: [n; 32] }]);
        }
        assert!(!p.frozen().0);
    }

    #[test]
    fn the_budget_bounds_freezes_over_all_identities_and_recovers() {
        let mut p = Playbook::new(Config {
            vault_after_trees: 1000,
            ..Config::default()
        });
        let mut got = 0;
        for n in 0..20_u8 {
            got += p.on_alert(&canary(n, None), 10).len();
        }
        assert_eq!(got, 8, "the budget");
        assert_eq!(p.withheld(), 12);
        // An hour later the window has passed.
        assert_eq!(p.on_alert(&canary(100, None), 10 + 3600).len(), 1);
    }

    #[test]
    fn an_unfreeze_quiets_the_same_identity_for_a_while_and_no_other() {
        let mut p = pb();
        p.on_alert(&canary(1, None), 10);
        assert!(p.unfreeze_tree(&[1; 32], 100));
        assert_eq!(p.gate(None, [1; 32], Op::Write, false, 101), Gate::Pass);
        assert_eq!(
            p.on_alert(&canary(1, None), 200),
            Vec::<Action>::new(),
            "quiet"
        );
        assert_eq!(
            p.on_alert(&canary(2, None), 200).len(),
            1,
            "another identity"
        );
        assert_eq!(
            p.on_alert(&canary(1, None), 100 + 300).len(),
            1,
            "quiet is over"
        );
    }

    #[test]
    fn unfreezing_what_is_not_frozen_says_so() {
        let mut p = pb();
        assert!(!p.unfreeze_tree(&[1; 32], 5));
        assert!(!p.unfreeze_vault(5));
    }

    #[test]
    fn an_unfreeze_of_the_vault_lifts_every_tree_too() {
        let mut p = pb();
        for n in 1..=3 {
            p.on_alert(&canary(n, None), 10);
        }
        assert_eq!(p.frozen(), (true, 3));
        assert!(p.unfreeze_vault(50));
        assert_eq!(p.frozen(), (false, 0));
        assert_eq!(p.gate(None, [1; 32], Op::Write, true, 51), Gate::Pass);
    }

    #[test]
    fn an_emergency_needs_a_frozen_vault_one_rotation_in_flight_and_a_gap() {
        let mut p = pb();
        // A score of 500 freezes the tree only: the vault is not frozen yet.
        let acts = p.on_alert(&behaviour(1, 500), 10);
        assert_eq!(acts, vec![Action::FreezeTree { key: [1; 32] }]);
        for n in 2..=3 {
            p.on_alert(&canary(n, None), 11);
        }
        assert!(p.frozen().0);
        let acts = p.on_alert(&behaviour(4, 500), 12);
        assert!(acts.contains(&Action::Rotate));
        assert!(acts.contains(&Action::Revoke { program: [4; 32] }));
        // One in flight at a time.
        let again = p.on_alert(&behaviour(5, 500), 13);
        assert!(!again.contains(&Action::Rotate));
        p.rotation_done();
        // And a gap between two.
        let soon = p.on_alert(&behaviour(6, 500), 14);
        assert!(!soon.contains(&Action::Rotate));
        let later = p.on_alert(&behaviour(7, 500), 12 + 3600);
        assert!(later.contains(&Action::Rotate));
    }

    #[test]
    fn a_clock_that_goes_back_gives_no_free_budget() {
        let mut p = Playbook::new(Config {
            vault_after_trees: 1000,
            ..Config::default()
        });
        for n in 0..8_u8 {
            p.on_alert(&canary(n, None), 10_000);
        }
        assert_eq!(p.on_alert(&canary(50, None), 1), Vec::<Action>::new());
    }

    #[test]
    fn guard_toml_defaults_and_values() {
        let (c, ok) = Config::parse("");
        assert!(ok && c == Config::default());
        let (c, ok) = Config::parse(
            "[playbook]\nthrottle_score = 120\nfreeze_score = 200\nemergency_score = 300\n",
        );
        assert!(ok);
        assert_eq!(
            (c.throttle_score, c.freeze_score, c.emergency_score),
            (120, 200, 300)
        );
    }

    #[test]
    fn a_bad_guard_toml_falls_back_to_the_safe_defaults() {
        for bad in [
            "[playbook]\nfreeze_score = 0\n",
            "[playbook]\nthrottle_score = 300\nfreeze_score = 200\n",
            "[playbook]\nfreeze_score = lots\n",
            "[playbook]\nunknown = 1\n",
            "[playbook\n",
            "[playbook]\nfreeze_score = 99999999999999999999\n",
            "[playbook]\nthrottle_per_second = 0\n",
            "[playbook]\nvault_after_trees = 0\n",
            &"x".repeat(5000),
        ] {
            let (c, ok) = Config::parse(bad);
            assert!(!ok, "{bad:.40}");
            assert_eq!(c, Config::default());
        }
    }

    #[test]
    fn guard_toml_limits_hold_at_their_value_and_one_above() {
        // The size: a comment pads a one-key file to the length.
        let head = "[playbook]\nfreeze_score = 260\n#";
        let padded = |len: usize| format!("{head}{}", "x".repeat(len - head.len()));
        let (config, ok) = Config::parse(&padded(MAX_FILE));
        assert!(
            ok && config.freeze_score == 260,
            "a file of exactly the limit"
        );
        let (config, ok) = Config::parse(&padded(MAX_FILE + 1));
        assert!(!ok && config == Config::default(), "one byte over");
        // The rate.
        let rate = |n: u32| format!("[playbook]\nthrottle_per_second = {n}\n");
        let (config, ok) = Config::parse(&rate(MAX_RATE));
        assert!(ok && config.throttle_per_second == MAX_RATE);
        assert!(!Config::parse(&rate(MAX_RATE + 1)).1);
        let (config, ok) = Config::parse(&rate(1));
        assert!(ok && config.throttle_per_second == 1);
        assert!(!Config::parse(&rate(0)).1);
        // A score that does not fit 32 bits is refused, not cut.
        assert!(Config::parse("[playbook]\nemergency_score = 4294967295\n").1);
        assert!(!Config::parse("[playbook]\nemergency_score = 4294967296\n").1);
    }

    #[test]
    fn status_shows_each_scope_with_its_level_and_cooldown_and_never_a_path() {
        let mut p = pb();
        assert_eq!(p.status(0).len(), 0);
        p.on_alert(&behaviour(3, 160), 10);
        p.on_alert(&canary(1, None), 10);
        let shown = p.status(100);
        assert!(shown.contains(&ScopeStatus {
            scope: Scope::Tree([3; 32]),
            level: Level::Throttle,
            cooldown_secs: 510
        }));
        assert!(shown.contains(&ScopeStatus {
            scope: Scope::Tree([1; 32]),
            level: Level::Freeze,
            cooldown_secs: 0
        }));
        assert_eq!(shown.len(), 2);
        for n in 2..=3 {
            p.on_alert(&canary(n, None), 11);
        }
        let levels: Vec<Level> = p.status(100).iter().map(|s| s.level).collect();
        assert!(
            levels.windows(2).all(|pair| pair[0] >= pair[1]),
            "the highest level first, so a cut list keeps the freezes: {levels:?}"
        );
        assert_eq!(p.status(100)[0].scope, Scope::Vault, "the vault is first");
        assert_eq!(p.status(100)[0].level, Level::Freeze);
    }

    #[test]
    fn status_shows_the_quiet_period_after_an_unfreeze_and_then_nothing() {
        let mut p = pb();
        p.on_alert(&canary(1, None), 10);
        assert!(p.unfreeze_tree(&[1; 32], 100));
        assert_eq!(
            p.status(150),
            vec![ScopeStatus {
                scope: Scope::Tree([1; 32]),
                level: Level::Alert,
                cooldown_secs: 250
            }]
        );
        assert_eq!(p.status(400).len(), 0, "the period is over");
    }

    #[test]
    fn a_frozen_identity_is_told_from_one_that_is_not() {
        let mut p = pb();
        p.on_alert(&canary(1, Some(9)), 10);
        assert!(p.is_frozen_identity(Some([9; 32]), [5; 32]), "by its tree");
        assert!(
            !p.is_frozen_identity(Some([8; 32]), [1; 32]),
            "another tree"
        );
        assert!(!p.is_frozen_identity(None, [1; 32]), "the tree is the key");
        for n in 2..=3 {
            p.on_alert(&canary(n, None), 11);
        }
        assert!(p.is_frozen_identity(None, [77; 32]), "the whole vault");
    }

    #[test]
    fn a_new_configuration_keeps_what_is_frozen_and_changes_the_ladder() {
        let mut p = pb();
        p.on_alert(&canary(1, None), 10);
        p.reconfigure(Config {
            freeze_score: 300,
            ..Config::default()
        });
        assert!(p.is_frozen_identity(None, [1; 32]));
        assert_eq!(p.level_of(&behaviour(2, 250)), Level::Throttle);
        assert_eq!(p.config().freeze_score, 300);
    }

    #[test]
    fn expired_throttles_and_quiet_periods_are_dropped_and_the_table_stays_bounded() {
        let mut p = pb();
        for n in 0..50_u8 {
            p.on_alert(&behaviour(n, 160), 10);
        }
        assert_eq!(p.tracked(), 50);
        // Past the throttle (600 s): the next alert prunes them.
        p.on_alert(&behaviour(99, 100), 10 + 601);
        assert_eq!(p.tracked(), 0);
    }

    #[test]
    fn being_frozen_alone_is_not_the_vault_being_frozen() {
        let mut p = pb();
        p.on_alert(&canary(1, None), 10);
        assert!(p.is_frozen_alone(None, [1; 32]));
        assert!(!p.is_frozen_alone(None, [2; 32]));
        for n in 2..=3 {
            p.on_alert(&canary(n, None), 11);
        }
        assert!(p.frozen().0);
        assert!(
            !p.is_frozen_alone(None, [77; 32]),
            "only the vault is frozen for it"
        );
    }
}

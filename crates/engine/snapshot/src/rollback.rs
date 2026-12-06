//! The rules of a ransomware rollback (U3, M-47): which snapshot is the last clean one, what to
//! do with each file that changed since, and which restored files need a person's review.
//!
//! Pure functions over hashes and numbers, so the rules are tested apart from a vault. The
//! vault supplies the facts: the snapshots, the anomalies the guard logged, and who touched
//! which path (by the hash of the path, never the path, FS-84).

use std::collections::BTreeSet;

/// The lowest `operation` of a kind 8 summary that is an anomaly of the guard: the signals of the
/// canaries and the honey key (10 to 12), the behaviour alerts (13 to 20) and the responses of
/// the playbook (21 to 25). Operations 1 to 6 are denials of a read or a write, which a person
/// can cause by mistake, and 7 to 9 count the writes of an agent tree to a lockfile, a manifest
/// or a steering file, which an agent makes in normal work (M-6): they feed the score and are
/// no alert, so neither the clean point nor the default target is taken from them.
pub const FIRST_ANOMALY_OPERATION: u8 = 10;
/// The highest operation of a response of the playbook.
pub const LAST_ANOMALY_OPERATION: u8 = 25;

/// How long before the first logged anomaly a snapshot must have been taken to count as clean
/// (seconds). The guard alerts when a window of 60 seconds is over its limit, and the alert is
/// logged after its aggregation window, so the attack began before the first entry. A snapshot a
/// little older costs nothing: clean edits are kept whatever snapshot is restored from.
pub const DETECTION_MARGIN_SECS: u64 = 300;

/// The longest quiet time inside one incident (seconds): anomalies of one program or tree that
/// are further apart than this belong to different incidents, so a false alert of a month ago
/// does not move the clean point back by a month (T-181).
pub const EPISODE_GAP_SECS: u64 = 24 * 3600;

/// One snapshot, as the choice of a clean point needs it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Point {
    /// The snapshot's number.
    pub seq: u64,
    /// Unix seconds, from the signer's clock.
    pub created_at: u64,
}

/// The newest snapshot taken strictly before `first_anomaly` (Unix seconds); of two taken in the
/// same second the one with the higher number. `None` when every snapshot is as old as the
/// anomaly or older than nothing: no snapshot is then known clean and none is guessed.
#[must_use]
pub fn clean_point(points: &[Point], first_anomaly: u64) -> Option<Point> {
    points
        .iter()
        .filter(|point| point.created_at < first_anomaly)
        .max_by_key(|point| (point.created_at, point.seq))
        .copied()
}

/// The last clean snapshot for an attack the guard first logged at `first_anomaly`: the newest
/// one taken [`DETECTION_MARGIN_SECS`] before it, strictly.
#[must_use]
pub fn last_clean(points: &[Point], first_anomaly: u64) -> Option<Point> {
    clean_point(points, first_anomaly.saturating_sub(DETECTION_MARGIN_SECS))
}

/// Whether one summary of the log is an anomaly of `offender`: its operation is an anomaly of
/// the guard and it names `offender` as its program or among the programs of its tree.
#[must_use]
pub fn is_anomaly_of(
    offender: &[u8; 32],
    program: &[u8; 32],
    tree: &[[u8; 32]],
    operation: u8,
) -> bool {
    (FIRST_ANOMALY_OPERATION..=LAST_ANOMALY_OPERATION).contains(&operation)
        && (program == offender || tree.contains(offender))
}

/// The incident an offender's anomalies make, found from the newest one back: each older anomaly
/// joins it while it ended no more than [`EPISODE_GAP_SECS`] before the incident began, and the
/// first one that is further back ends it.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Episode {
    start: Option<u64>,
    over: bool,
}

impl Episode {
    /// Adds the next older anomaly, a summary that began at `since` and ended at `until` (Unix
    /// seconds). Once the incident is over nothing is added.
    pub fn add(&mut self, since: u64, until: u64) {
        if self.over {
            return;
        }
        match self.start {
            Some(start) if start.saturating_sub(until) > EPISODE_GAP_SECS => self.over = true,
            Some(start) => self.start = Some(start.min(since)),
            None => self.start = Some(since),
        }
    }

    /// When the incident's first anomaly began, if any anomaly was added.
    #[must_use]
    pub fn start(&self) -> Option<u64> {
        self.start
    }

    /// Whether an older anomaly was found that is not part of the incident, so no older entry
    /// can move its start.
    #[must_use]
    pub fn is_over(&self) -> bool {
        self.over
    }
}

/// How far a rollback reaches.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    /// Only the files the offender wrote, renamed or removed.
    Affected,
    /// Every file that differs from the clean snapshot, but the clean edits.
    Vault,
}

/// What a rollback does with one file that differs from the clean snapshot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    /// Put back what the snapshot had.
    Restore,
    /// Both the offender and another identity changed it: left as it is and reported, since
    /// either choice loses someone's work.
    Collision,
    /// Another identity changed it and the offender did not: kept.
    KeepClean,
    /// Nobody is known to have changed it: kept by a rollback of the affected files, put back
    /// by one of the whole vault (the tree it replaces is pinned first).
    KeepUnattributed,
    /// As [`Decision::Restore`], though nobody is known to have changed the file.
    RestoreUnattributed,
}

/// Who touched which path since the clean point, by the hash of the path.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Attribution {
    /// The paths the offender wrote, renamed or removed.
    pub offender: BTreeSet<[u8; 32]>,
    /// The paths any other identity wrote, renamed or removed.
    pub others: BTreeSet<[u8; 32]>,
}

impl Attribution {
    /// What to do with the file at `path_hash`, which differs from the clean snapshot.
    #[must_use]
    pub fn decide(&self, scope: Scope, path_hash: &[u8; 32]) -> Decision {
        match (
            self.offender.contains(path_hash),
            self.others.contains(path_hash),
            scope,
        ) {
            (true, true, _) => Decision::Collision,
            (true, false, _) => Decision::Restore,
            (false, true, _) => Decision::KeepClean,
            (false, false, Scope::Affected) => Decision::KeepUnattributed,
            (false, false, Scope::Vault) => Decision::RestoreUnattributed,
        }
    }
}

/// Whether a restored file needs a person's review before anything trusts it (M-47): it is
/// executable (any execute bit of its mode) or it is a steering file.
#[must_use]
pub fn needs_review(mode: Option<u32>, steering: bool) -> bool {
    steering || mode.is_some_and(|mode| mode & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(seq: u64, created_at: u64) -> Point {
        Point { seq, created_at }
    }

    #[test]
    fn the_clean_point_is_the_newest_snapshot_strictly_before_the_first_anomaly() {
        let all = [point(1, 100), point(2, 200), point(3, 300), point(4, 400)];
        assert_eq!(clean_point(&all, 350), Some(point(3, 300)));
        // Taken in the same second as the anomaly: not known clean.
        assert_eq!(clean_point(&all, 300), Some(point(2, 200)));
        assert_eq!(clean_point(&all, 301), Some(point(3, 300)));
        // Every one is at or after it.
        assert_eq!(clean_point(&all, 100), None);
        assert_eq!(clean_point(&[], 100), None);
        // The order of the list never matters, and the higher number wins a tie.
        let shuffled = [point(4, 400), point(2, 300), point(1, 100), point(3, 300)];
        assert_eq!(clean_point(&shuffled, 350), Some(point(3, 300)));
    }

    #[test]
    fn the_last_clean_snapshot_is_one_detection_margin_older_than_the_first_alert() {
        let all = [point(1, 1_000), point(2, 2_000), point(3, 2_800)];
        // The alert was logged at 3,000: the attack may have begun five minutes earlier.
        assert_eq!(last_clean(&all, 3_000), Some(point(2, 2_000)));
        assert_eq!(
            last_clean(&all, 3_100),
            Some(point(2, 2_000)),
            "strictly before"
        );
        assert_eq!(last_clean(&all, 3_101), Some(point(3, 2_800)));
        assert_eq!(
            last_clean(&all, 100),
            None,
            "the margin never wraps below zero"
        );
    }

    #[test]
    fn a_summary_is_an_anomaly_of_the_offender_by_program_or_by_tree_only() {
        let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
        assert!(is_anomaly_of(&a, &a, &[], 14));
        assert!(is_anomaly_of(&a, &b, &[c, a], 22));
        assert!(!is_anomaly_of(&a, &b, &[c], 14), "another program");
        // A denial and the signals of an agent's routine writes are no anomaly; the first and
        // last anomaly codes are.
        assert!(!is_anomaly_of(&a, &a, &[], 6));
        for routine in 7..=9 {
            assert!(!is_anomaly_of(&a, &a, &[], routine), "{routine}");
        }
        assert!(is_anomaly_of(&a, &a, &[], 10));
        assert!(is_anomaly_of(&a, &a, &[], 25));
        assert!(!is_anomaly_of(&a, &a, &[], 26));
        assert!(!is_anomaly_of(&a, &a, &[], 0));
    }

    #[test]
    fn an_incident_stops_at_the_first_gap_longer_than_a_day() {
        let day = EPISODE_GAP_SECS;
        let mut episode = Episode::default();
        assert_eq!(episode.start(), None);
        // Newest first: the attack, a response, a first alert three hours before.
        episode.add(10 * day, 10 * day + 60);
        episode.add(10 * day - 100, 10 * day);
        episode.add(10 * day - 10_800, 10 * day - 10_700);
        assert_eq!(episode.start(), Some(10 * day - 10_800));
        assert!(!episode.is_over());
        // An alert that ended exactly one gap before still joins; one second more does not.
        let begun = 10 * day - 10_800;
        let mut joined = episode;
        joined.add(begun - day - 50, begun - day);
        assert_eq!(joined.start(), Some(begun - day - 50));
        let mut apart = episode;
        apart.add(begun - day - 51, begun - day - 1);
        assert_eq!(
            apart.start(),
            Some(begun),
            "a false alert of long ago is not the start"
        );
        assert!(apart.is_over());
        // Nothing older can move it once it is over.
        apart.add(1, 2);
        assert_eq!(apart.start(), Some(begun));
    }

    fn set(hashes: &[u8]) -> BTreeSet<[u8; 32]> {
        hashes.iter().map(|n| [*n; 32]).collect()
    }

    #[test]
    fn each_changed_file_gets_one_decision_by_who_touched_it() {
        let who = Attribution {
            offender: set(&[1, 2]),
            others: set(&[2, 3]),
        };
        for scope in [Scope::Affected, Scope::Vault] {
            assert_eq!(who.decide(scope, &[1; 32]), Decision::Restore);
            assert_eq!(
                who.decide(scope, &[2; 32]),
                Decision::Collision,
                "both touched it"
            );
            assert_eq!(who.decide(scope, &[3; 32]), Decision::KeepClean);
        }
        assert_eq!(
            who.decide(Scope::Affected, &[9; 32]),
            Decision::KeepUnattributed
        );
        assert_eq!(
            who.decide(Scope::Vault, &[9; 32]),
            Decision::RestoreUnattributed
        );
    }

    #[test]
    fn an_empty_attribution_restores_nothing_but_a_whole_vault_rollback() {
        let nobody = Attribution::default();
        assert_eq!(
            nobody.decide(Scope::Affected, &[1; 32]),
            Decision::KeepUnattributed
        );
        assert_eq!(
            nobody.decide(Scope::Vault, &[1; 32]),
            Decision::RestoreUnattributed
        );
    }

    #[test]
    fn executables_and_steering_files_are_flagged_and_plain_files_are_not() {
        assert!(needs_review(Some(0o755), false));
        assert!(needs_review(Some(0o100), false), "any execute bit");
        assert!(needs_review(Some(0o010), false));
        assert!(needs_review(Some(0o001), false));
        assert!(needs_review(Some(0o644), true), "a steering file");
        assert!(!needs_review(Some(0o644), false));
        assert!(
            !needs_review(None, false),
            "no mode stored, not a steering file"
        );
        assert!(needs_review(None, true));
    }
}

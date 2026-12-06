//! A rollback after an attack (U3, M-47): the key holder asks the decider's ledger which paths
//! the offender changed, plans the rollback in the vault and, unless it is a dry run, shows
//! presence through the gate of A14 and makes the restore with its log entry in one commit.
//! The decider answers with hashes and numbers only; no process but the key holder reads the
//! vault, and nothing here is a new privileged path.

use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crypthix_api::admin_channel::{AdminAsk, AdminReply, TOUCHED_PAGES};
use crypthix_api::internal::{HolderReply, MAX_TEXT};
use crypthix_api::presence::PolkitSubject;
use crypthix_api::request::{Coverage, ErrorCode, Field, RollbackMode, RollbackScope};
use crypthix_log::Presence;
use crypthix_vault::held::Summary;
use crypthix_vault::rollback::{
    Action, Attribution, CleanPoint, RollbackPlan, RollbackRequest, Scope,
};

use crate::approve::Decider;
use crate::holder::{
    Duty, HandLimit, Secret, fail, field, from_vault_error, now, set_summary, show_presence,
    success, tagged_hash, unusable, with_vault,
};
use crypthix_fs::vault_backend::SharedVault;

/// What the guard's ledger told of one offender: the paths each side changed, and what the
/// ledger could not keep.
#[derive(Default, Debug)]
pub struct Touched {
    /// The paths the offender changed and the paths every other identity changed.
    pub attribution: Attribution,
    /// A path was dropped at a bound, a page was not read or the decider did not answer.
    dropped: bool,
    /// The latest change of an identity the ledger forgot, Unix seconds (0 when it forgot none).
    lost_until: u64,
}

impl Touched {
    /// How much of the record a rollback that restores from a snapshot made at `clean` could
    /// use. A forgotten identity matters only if its last change came at or after the snapshot.
    #[must_use]
    pub fn coverage(&self, clean: u64) -> Coverage {
        if self.attribution.offender.is_empty() {
            Coverage::None
        } else if self.dropped || (self.lost_until != 0 && self.lost_until >= clean) {
            Coverage::Partial
        } else {
            Coverage::Complete
        }
    }
}

/// The paths the guard saw `offender` and every other identity change at or after `since` (the
/// clean snapshot's time), page by page. A page has a header of ten bytes (more pages, dropped,
/// the time the ledger forgot, big-endian).
#[must_use]
pub fn fetch_attribution(
    decider: &dyn Decider,
    uid: u32,
    offender: &[u8; 32],
    since: u64,
) -> Touched {
    let mut found = Touched::default();
    let mut more = true;
    for page in 0..TOUCHED_PAGES {
        let reply = decider.call(&AdminAsk::Touched {
            uid,
            offender: *offender,
            since,
            page,
        });
        let Ok(AdminReply::Summaries(list)) = reply else {
            // The decider did not answer, or answered another thing: what was read is partial.
            found.dropped = true;
            more = false;
            break;
        };
        let Some((header, entries)) = list.split_first().and_then(|(head, rest)| {
            let head = <[u8; 10]>::try_from(head.as_slice()).ok()?;
            Some((head, rest))
        }) else {
            found.dropped = true;
            more = false;
            break;
        };
        found.dropped |= header[1] == 1;
        let mut forgotten = [0; 8];
        forgotten.copy_from_slice(&header[2..]);
        found.lost_until = found.lost_until.max(u64::from_be_bytes(forgotten));
        for entry in entries {
            let Some((tag, hashes)) = entry.split_first() else {
                continue;
            };
            let into = if *tag == 0 {
                &mut found.attribution.offender
            } else {
                &mut found.attribution.others
            };
            into.extend(hashes.as_chunks::<32>().0.iter().copied());
        }
        more = header[0] == 1;
        if !more {
            break;
        }
    }
    // What lies past the last page a rollback reads is not known.
    found.dropped |= more;
    found
}

/// Whether a character may not be shown as it is: a control character or one that hides or
/// reorders text. It is the class the extension replaces (`HIDING_CLASS`) and the command line's
/// `hides`, so a path reads the same on every surface.
fn hides(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
        )
}

/// One path as a line may show it: a character that hides or reorders text, or ends a line,
/// is a question mark.
fn shown(path: &[u8]) -> String {
    String::from_utf8_lossy(path)
        .chars()
        .map(|c| if hides(c) { '?' } else { c })
        .collect()
}

/// The lines of a plan, as many as fit in one answer, and how many were left out. Decoys are
/// never listed (T-134): the plan counts them.
pub(crate) fn plan_text(plan: &RollbackPlan) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(plan.paths.len() + plan.collisions.len());
    for p in &plan.paths {
        let name = shown(&p.path);
        lines.push(match (p.action, p.flagged) {
            (Action::Put, false) => format!("restore {name}"),
            (Action::Put, true) => {
                format!("restore {name} (review: executable or steering file)")
            }
            (Action::Remove, _) => format!("remove {name}"),
        });
    }
    for path in &plan.collisions {
        lines.push(format!(
            "kept as it is, changed by others too: {}",
            shown(path)
        ));
    }
    let mut out = String::new();
    for (n, line) in lines.iter().enumerate() {
        if out.len() + line.len() + 1 > MAX_TEXT - 64 {
            out.push_str(&(lines.len() - n).to_string());
            out.push_str(" more not listed\n");
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// What a rollback asks the owner thread to do.
pub(crate) struct RollbackCmd {
    pub(crate) uid: u32,
    pub(crate) now_ms: u64,
    pub(crate) offender: Option<[u8; 32]>,
    pub(crate) scope: RollbackScope,
    pub(crate) mode: RollbackMode,
    /// The snapshot the dry run showed: a real rollback must name it.
    pub(crate) snapshot: Option<u64>,
    pub(crate) polkit: Option<PolkitSubject>,
    pub(crate) credential: Option<Secret>,
    pub(crate) reply: Sender<HolderReply>,
}

/// What a plan or a rollback is answered with.
struct Outcome<'a> {
    plan: &'a RollbackPlan,
    coverage: Coverage,
    dry_run: bool,
    root: u64,
    pinned: Option<u64>,
}

fn answer(outcome: &Outcome<'_>) -> HolderReply {
    let Outcome {
        plan,
        coverage,
        dry_run,
        root,
        pinned,
    } = outcome;
    let flagged = plan.paths.iter().filter(|p| p.flagged).count();
    let number = |n: usize| Field::Int(u64::try_from(n).unwrap_or(u64::MAX));
    success(vec![
        field("dry_run", Field::Bool(*dry_run)),
        field("snapshot", Field::Int(plan.snapshot.seq)),
        field("first_anomaly", Field::Int(plan.first_anomaly)),
        field("changes", number(plan.paths.len())),
        field("collisions", number(plan.collisions.len())),
        field("kept_clean", Field::Int(plan.kept_clean)),
        field("unattributed", Field::Int(plan.unattributed)),
        field("canaries", Field::Int(plan.canaries)),
        field("flagged", number(flagged)),
        field("attribution", Field::Str(coverage.word().to_owned())),
        field("root", Field::Int(*root)),
        field("pinned", Field::Int(pinned.unwrap_or(0))),
        field("text", Field::Str(plan_text(plan))),
    ])
}

/// What polkit is asked about for a rollback: the offender, the scope and the snapshot the user
/// was shown, so a verdict holds for that one rollback and for no other (M-74).
fn rollback_action(offender: &[u8; 32], scope: RollbackScope, snapshot: u64) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(41);
    bytes.extend_from_slice(offender);
    bytes.push(u8::from(scope == RollbackScope::Vault));
    bytes.extend_from_slice(&snapshot.to_be_bytes());
    tagged_hash("rollback", &bytes)
}

/// The offender: the one named, or the newest anomaly of the log.
fn target_of(vault: &SharedVault, named: Option<[u8; 32]>) -> Result<[u8; 32], HolderReply> {
    if let Some(hash) = named {
        return Ok(hash);
    }
    with_vault(vault, |v| v.latest_offender()).map_or_else(
        || Err(unusable()),
        |found| match found {
            Ok(Some(hash)) => Ok(hash),
            Ok(None) => Err(fail(
                ErrorCode::Usage,
                "the log holds no anomaly to roll back: name the program with --program",
            )),
            Err(error) => Err(from_vault_error(&error)),
        },
    )
}

/// Where a rollback of `target` restores from, or the answer to refuse with.
fn point_of(vault: &SharedVault, target: &[u8; 32]) -> Result<CleanPoint, HolderReply> {
    with_vault(vault, |v| v.rollback_clean_point(target)).map_or_else(
        || Err(unusable()),
        |found| found.map_err(|error| from_vault_error(&error)),
    )
}

/// What one rollback is run with once its offender is known.
struct Run<'a> {
    duty: &'a Duty,
    vault: &'a SharedVault,
    summary: &'a Arc<Mutex<Option<Summary>>>,
    uid: u32,
    target: [u8; 32],
    scope: RollbackScope,
    request: RollbackRequest,
    reply: &'a Sender<HolderReply>,
}

impl Run<'_> {
    /// Refuses with `refusal`; false when the vault is gone and must be given up.
    fn refuse(&self, refusal: HolderReply) -> bool {
        let gone = refusal.code == Some(ErrorCode::Locked);
        let _ = self.reply.send(refusal);
        !gone
    }

    /// The dry run: the clean point, the ledger from its time, and the plan; nothing is written.
    fn plan(mut self, plans: &mut HandLimit) -> bool {
        if let Err(wait) = plans.check(Instant::now()) {
            let _ = self.reply.send(fail(
                ErrorCode::Refused,
                format!(
                    "a rollback plan reads both trees of the vault and is limited to one every \
                     ten seconds; try again in {wait} seconds"
                ),
            ));
            return true;
        }
        plans.made(Instant::now());
        let point = match point_of(self.vault, &self.target) {
            Ok(point) => point,
            Err(refusal) => return self.refuse(refusal),
        };
        let touched = fetch_attribution(
            &self.duty.shared.admin,
            self.uid,
            &self.target,
            point.snapshot.created_at,
        );
        self.request.attribution = touched.attribution.clone();
        let Some((planned, summed, behind)) = with_vault(self.vault, |v| {
            (v.rollback_plan(&self.request), v.summary(), v.is_behind())
        }) else {
            let _ = self.reply.send(unusable());
            return false;
        };
        set_summary(self.summary, Some(summed));
        let _ = self.reply.send(planned.map_or_else(
            |error| from_vault_error(&error),
            |plan| {
                answer(&Outcome {
                    coverage: touched.coverage(plan.snapshot.created_at),
                    plan: &plan,
                    dry_run: true,
                    root: 0,
                    pinned: None,
                })
            },
        ));
        !behind
    }

    /// The real run for the snapshot the dry run showed: presence for that one rollback, then
    /// the ledger from the clean point the log names now, then the rollback.
    fn roll_back(mut self, shown_snapshot: u64, show: Showing) -> bool {
        self.request.presence = match show_presence(
            self.duty,
            self.vault,
            self.uid,
            show.now_ms,
            show.polkit,
            show.credential.as_ref(),
            &rollback_action(&self.target, self.scope, shown_snapshot),
        ) {
            Ok(presence) => presence,
            Err(why) => {
                let _ = self.reply.send(fail(ErrorCode::Refused, why));
                return true;
            }
        };
        drop(show);
        // The ledger is read after the wait for presence, so it holds what happened meanwhile,
        // and from the clean point the log names now: if that is not the snapshot that was
        // shown, nothing is asked of the ledger and nothing is written.
        let point = match point_of(self.vault, &self.target) {
            Ok(point) if point.snapshot.seq == shown_snapshot => point,
            Ok(point) => {
                let _ = self.reply.send(fail(
                    ErrorCode::Refused,
                    format!(
                        "the log now points at snapshot {}, not the snapshot {shown_snapshot} \
                         that was shown: run the dry run again",
                        point.snapshot.seq
                    ),
                ));
                return true;
            }
            Err(refusal) => return self.refuse(refusal),
        };
        let touched = fetch_attribution(
            &self.duty.shared.admin,
            self.uid,
            &self.target,
            point.snapshot.created_at,
        );
        self.request.attribution = touched.attribution.clone();
        let Some((done, summed, behind)) = with_vault(self.vault, |v| {
            (v.rollback(now(), &self.request), v.summary(), v.is_behind())
        }) else {
            let _ = self.reply.send(unusable());
            return false;
        };
        set_summary(self.summary, Some(summed));
        if let Ok(rolled) = &done {
            self.duty.notice(&crate::notify::Event::Rollback {
                incident: None,
                files: rolled.plan.paths.len() as u64,
            });
        }
        let _ = self.reply.send(done.map_or_else(
            |error| from_vault_error(&error),
            |done| {
                answer(&Outcome {
                    coverage: touched.coverage(done.plan.snapshot.created_at),
                    plan: &done.plan,
                    dry_run: false,
                    root: done.root_seq.unwrap_or(0),
                    pinned: done.pinned,
                })
            },
        ));
        !behind
    }
}

/// How the user shows presence for a real rollback.
struct Showing {
    now_ms: u64,
    polkit: Option<PolkitSubject>,
    credential: Option<Secret>,
}

/// A rollback (U3): the offender, the ledger, the plan and, unless it is a dry run, presence
/// first through the same gate and limiter as an approval, then the restore with its log entry
/// in one commit. A refusal of presence changes nothing, and no lock of the vault is held while
/// polkit waits for the user. A dry run is spaced like the other work that reads both trees; a
/// real run names the snapshot the dry run showed, presence is shown for that rollback only and
/// the vault refuses when the log has come to point at another snapshot.
pub(crate) fn serve_rollback(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    plans: &mut HandLimit,
    given: RollbackCmd,
) -> bool {
    let RollbackCmd {
        uid,
        now_ms,
        offender,
        scope,
        mode,
        snapshot,
        polkit,
        credential,
        reply,
    } = given;
    let target = match target_of(vault, offender) {
        Ok(hash) => hash,
        Err(refusal) => {
            let gone = refusal.code == Some(ErrorCode::Locked);
            let _ = reply.send(refusal);
            return !gone;
        }
    };
    let run = Run {
        duty,
        vault,
        summary,
        uid,
        target,
        scope,
        request: RollbackRequest {
            offender: target,
            scope: match scope {
                RollbackScope::Vault => Scope::Vault,
                RollbackScope::Affected => Scope::Affected,
            },
            attribution: Attribution::default(),
            presence: Presence::None,
            expect_snapshot: snapshot,
        },
        reply: &reply,
    };
    if mode == RollbackMode::DryRun {
        return run.plan(plans);
    }
    let Some(shown_snapshot) = snapshot else {
        drop(credential);
        let _ = reply.send(fail(
            ErrorCode::Usage,
            "a rollback names the snapshot its dry run showed: run it with --dry-run first",
        ));
        return true;
    };
    run.roll_back(
        shown_snapshot,
        Showing {
            now_ms,
            polkit,
            credential,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypthix_types::registry::SnapshotOrigin;
    use crypthix_vault::rollback::PlannedPath;
    use std::cell::RefCell;

    struct Pages {
        replies: Vec<Result<AdminReply, String>>,
        asked: RefCell<Vec<u32>>,
    }

    impl Decider for Pages {
        fn call(&self, ask: &AdminAsk) -> Result<AdminReply, String> {
            let AdminAsk::Touched { page, .. } = ask else {
                return Err("not asked".to_owned());
            };
            self.asked.borrow_mut().push(*page);
            self.replies
                .get(usize::try_from(*page).unwrap())
                .cloned()
                .unwrap_or_else(|| Err("no page".to_owned()))
        }
    }

    fn page(more: bool, dropped: bool, entries: &[(u8, &[[u8; 32]])]) -> AdminReply {
        page_lost(more, dropped, 0, entries)
    }

    fn page_lost(
        more: bool,
        dropped: bool,
        lost_until: u64,
        entries: &[(u8, &[[u8; 32]])],
    ) -> AdminReply {
        let mut head = vec![u8::from(more), u8::from(dropped)];
        head.extend_from_slice(&lost_until.to_be_bytes());
        let mut list = vec![head];
        for (tag, hashes) in entries {
            let mut entry = vec![*tag];
            for hash in *hashes {
                entry.extend_from_slice(hash);
            }
            list.push(entry);
        }
        AdminReply::Summaries(list)
    }

    #[test]
    fn pages_are_read_until_the_decider_says_there_are_no_more() {
        let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
        let decider = Pages {
            replies: vec![
                Ok(page(true, false, &[(0, &[a, b])])),
                Ok(page(false, false, &[(1, &[c])])),
            ],
            asked: RefCell::new(Vec::new()),
        };
        let touched = fetch_attribution(&decider, 1000, &[9; 32], 0);
        assert_eq!(touched.coverage(0), Coverage::Complete);
        assert_eq!(touched.attribution.offender, [a, b].into_iter().collect());
        assert_eq!(touched.attribution.others, [c].into_iter().collect());
        assert_eq!(*decider.asked.borrow(), vec![0, 1]);
    }

    #[test]
    fn a_dropped_path_makes_the_coverage_partial_and_nothing_known_makes_it_none() {
        let a = [1; 32];
        let partial = Pages {
            replies: vec![Ok(page(false, true, &[(0, &[a])]))],
            asked: RefCell::new(Vec::new()),
        };
        assert_eq!(
            fetch_attribution(&partial, 1, &[9; 32], 0).coverage(0),
            Coverage::Partial
        );
        let empty = Pages {
            replies: vec![Ok(page(false, false, &[(1, &[a])]))],
            asked: RefCell::new(Vec::new()),
        };
        assert_eq!(
            fetch_attribution(&empty, 1, &[9; 32], 0).coverage(0),
            Coverage::None
        );
        let silent = Pages {
            replies: Vec::new(),
            asked: RefCell::new(Vec::new()),
        };
        let touched = fetch_attribution(&silent, 1, &[9; 32], 0);
        assert_eq!(touched.coverage(0), Coverage::None);
        assert_eq!(touched.attribution, Attribution::default());
    }

    #[test]
    fn the_pages_read_are_bounded() {
        let a = [1; 32];
        let endless = Pages {
            replies: (0..TOUCHED_PAGES + 4)
                .map(|_| Ok(page(true, false, &[(0, &[a])])))
                .collect(),
            asked: RefCell::new(Vec::new()),
        };
        let touched = fetch_attribution(&endless, 1, &[9; 32], 0);
        assert_eq!(endless.asked.borrow().len(), TOUCHED_PAGES as usize);
        assert_eq!(
            touched.coverage(0),
            Coverage::Partial,
            "what was not read is not known"
        );
    }

    fn plan_of(paths: Vec<PlannedPath>, collisions: Vec<Vec<u8>>) -> RollbackPlan {
        RollbackPlan {
            snapshot: crypthix_vault::snapshot::SnapshotInfo {
                seq: 4,
                root_seq: 9,
                created_at: 1,
                origin: SnapshotOrigin::Timer,
            },
            first_anomaly: 5,
            paths,
            collisions,
            canaries: 2,
            kept_clean: 0,
            unattributed: 0,
        }
    }

    #[test]
    fn the_listing_names_paths_flags_and_collisions_and_never_a_canary() {
        let plan = plan_of(
            vec![
                PlannedPath {
                    path: b"p/a.txt".to_vec(),
                    action: Action::Put,
                    flagged: false,
                },
                PlannedPath {
                    path: b"p/run.sh".to_vec(),
                    action: Action::Put,
                    flagged: true,
                },
                PlannedPath {
                    path: b"p/evil.locked".to_vec(),
                    action: Action::Remove,
                    flagged: false,
                },
            ],
            vec![b"p/shared.txt".to_vec()],
        );
        let text = plan_text(&plan);
        assert_eq!(
            text,
            "restore p/a.txt\nrestore p/run.sh (review: executable or steering file)\nremove p/evil.locked\nkept as it is, changed by others too: p/shared.txt\n"
        );
    }

    #[test]
    fn a_long_listing_is_cut_to_fit_the_answer_and_says_how_much_was_left_out() {
        let paths = (0..2_000)
            .map(|n| PlannedPath {
                path: format!("project/some/long/directory/name/file-{n}.txt").into_bytes(),
                action: Action::Put,
                flagged: false,
            })
            .collect();
        let text = plan_text(&plan_of(paths, Vec::new()));
        assert!(text.len() <= MAX_TEXT, "{}", text.len());
        assert!(text.contains("more not listed"), "{text}");
    }

    #[test]
    fn a_path_with_a_control_character_cannot_forge_a_line() {
        let plan = plan_of(
            vec![PlannedPath {
                path: b"p/a\nremove /etc/passwd".to_vec(),
                action: Action::Put,
                flagged: false,
            }],
            Vec::new(),
        );
        assert_eq!(plan_text(&plan).lines().count(), 1);
    }

    #[test]
    fn a_forgotten_identity_makes_the_coverage_partial_only_if_it_changed_something_since_the_clean_snapshot()
     {
        let decider = Pages {
            replies: vec![Ok(page_lost(false, false, 500, &[(0, &[[1; 32]])]))],
            asked: RefCell::new(Vec::new()),
        };
        let touched = fetch_attribution(&decider, 1, &[9; 32], 0);
        assert_eq!(touched.coverage(500), Coverage::Partial, "at the snapshot");
        assert_eq!(touched.coverage(400), Coverage::Partial, "after it");
        assert_eq!(touched.coverage(501), Coverage::Complete, "before it");
    }

    #[test]
    fn a_page_with_a_short_or_long_header_is_read_as_a_page_that_could_not_be_read() {
        for head in [vec![0, 0], vec![0; 11], Vec::new()] {
            let decider = Pages {
                replies: vec![Ok(AdminReply::Summaries(vec![head]))],
                asked: RefCell::new(Vec::new()),
            };
            assert_eq!(
                fetch_attribution(&decider, 1, &[9; 32], 0).coverage(0),
                Coverage::None
            );
        }
    }

    #[test]
    fn every_character_that_hides_or_reorders_text_is_shown_as_a_question_mark() {
        let hiding: Vec<char> = (0..=0x1f_u32)
            .chain(0x7f..=0x9f)
            .chain([0xad, 0x061c, 0x180e, 0xfeff])
            .chain(0x200b..=0x200f)
            .chain(0x2028..=0x202e)
            .chain(0x2060..=0x206f)
            .filter_map(char::from_u32)
            .collect();
        for c in hiding {
            let path = format!("p/a{c}b");
            assert_eq!(shown(path.as_bytes()), "p/a?b", "U+{:04X}", u32::from(c));
        }
        for plain in [
            "p/a b.txt",
            "p/\u{e9}t\u{e9}",
            "p/\u{65e5}\u{672c}",
            "p/\u{2010}x",
            "p/\u{200a}x",
        ] {
            assert_eq!(shown(plain.as_bytes()), plain, "{plain}");
        }
    }

    #[test]
    fn the_polkit_action_names_the_offender_the_scope_and_the_snapshot() {
        let base = rollback_action(&[1; 32], RollbackScope::Affected, 4);
        assert_ne!(base, rollback_action(&[2; 32], RollbackScope::Affected, 4));
        assert_ne!(base, rollback_action(&[1; 32], RollbackScope::Vault, 4));
        assert_ne!(base, rollback_action(&[1; 32], RollbackScope::Affected, 5));
        assert_eq!(base, rollback_action(&[1; 32], RollbackScope::Affected, 4));
    }
}

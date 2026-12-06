//! A rollback after an attack (U3, M-47): the key holder asks the decider's ledger which paths
//! the offender changed, plans the rollback in the vault and, unless it is a dry run, shows
//! presence through the gate of A14 and makes the restore with its log entry in one commit.
//! The decider answers with hashes and numbers only; no process but the key holder reads the
//! vault, and nothing here is a new privileged path.

use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use super::{
    Duty, ErrorCode, Field, HolderReply, MAX_TEXT, PolkitSubject, Secret, SharedVault, Summary,
    fail, field, from_vault_error, now, set_summary, show_presence, success, unusable, with_vault,
};
use crypthix_api::admin_channel::AdminAsk;

use crypthix_api::admin_channel::{AdminReply, TOUCHED_PAGES};
use crypthix_log::Presence;
use crypthix_vault::rollback::{Action, Attribution, RollbackPlan, RollbackRequest, Scope};

use crate::approve::Decider;

/// What the polkit prompt names for a rollback, and nothing more.
pub(super) const ROLLBACK_ACTION: [u8; 32] = *b"crypthix/snapshot/rollback\0\0\0\0\0\0";

/// How much of the decider's ledger the answer covers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Coverage {
    /// Every path the guard saw changed is known.
    Complete,
    /// The ledger dropped paths at a bound: clean edits may be taken for the offender's.
    Partial,
    /// The decider holds nothing for the offender or did not answer (a restart loses it).
    None,
}

impl Coverage {
    pub(super) const fn word(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::None => "none",
        }
    }
}

/// The paths the guard saw `offender` and every other identity change, page by page.
pub(super) fn fetch_attribution(
    decider: &dyn Decider,
    uid: u32,
    offender: &[u8; 32],
) -> (Attribution, Coverage) {
    let mut found = Attribution::default();
    let mut dropped = false;
    let mut read_any = false;
    let mut more = true;
    for page in 0..TOUCHED_PAGES {
        let reply = decider.call(&AdminAsk::Touched {
            uid,
            offender: *offender,
            page,
        });
        let Ok(AdminReply::Summaries(list)) = reply else {
            // The decider did not answer, or answered another thing: what was read is partial.
            dropped = true;
            more = false;
            break;
        };
        let Some(([head_more, head_dropped], entries)) = list
            .split_first()
            .and_then(|(head, rest)| Some((<[u8; 2]>::try_from(head.as_slice()).ok()?, rest)))
        else {
            dropped = true;
            more = false;
            break;
        };
        read_any = true;
        dropped |= head_dropped == 1;
        for entry in entries {
            let Some((tag, hashes)) = entry.split_first() else {
                continue;
            };
            let into = if *tag == 0 {
                &mut found.offender
            } else {
                &mut found.others
            };
            into.extend(hashes.as_chunks::<32>().0.iter().copied());
        }
        more = head_more == 1;
        if !more {
            break;
        }
    }
    // What lies past the last page a rollback reads is not known.
    dropped |= more;
    let coverage = if found.offender.is_empty() {
        Coverage::None
    } else if dropped {
        Coverage::Partial
    } else {
        Coverage::Complete
    };
    let _ = read_any;
    (found, coverage)
}

/// One path as a line may show it: a control character cannot start a line of its own.
fn shown(path: &[u8]) -> String {
    String::from_utf8_lossy(path)
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The lines of a plan, as many as fit in one answer, and how many were left out. Decoys are
/// never listed (T-134): the plan counts them.
pub(super) fn plan_text(plan: &RollbackPlan) -> String {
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
pub(super) struct RollbackCmd {
    pub(super) uid: u32,
    pub(super) now_ms: u64,
    pub(super) offender: Option<[u8; 32]>,
    pub(super) whole: bool,
    pub(super) dry_run: bool,
    pub(super) polkit: Option<PolkitSubject>,
    pub(super) credential: Option<Secret>,
    pub(super) reply: Sender<HolderReply>,
}

fn answer(
    plan: &RollbackPlan,
    coverage: Coverage,
    dry_run: bool,
    root: u64,
    pinned: Option<u64>,
) -> HolderReply {
    let flagged = plan.paths.iter().filter(|p| p.flagged).count();
    let number = |n: usize| Field::Int(u64::try_from(n).unwrap_or(u64::MAX));
    success(vec![
        field("dry_run", Field::Bool(dry_run)),
        field("snapshot", Field::Int(plan.snapshot.seq)),
        field("first_anomaly", Field::Int(plan.first_anomaly)),
        field("changes", number(plan.paths.len())),
        field("collisions", number(plan.collisions.len())),
        field("kept_clean", Field::Int(plan.kept_clean)),
        field("unattributed", Field::Int(plan.unattributed)),
        field("canaries", Field::Int(plan.canaries)),
        field("flagged", number(flagged)),
        field("attribution", Field::Str(coverage.word().to_owned())),
        field("root", Field::Int(root)),
        field("pinned", Field::Int(pinned.unwrap_or(0))),
        field("text", Field::Str(plan_text(plan))),
    ])
}

/// A rollback (U3): the offender, the ledger, the plan and, unless it is a dry run, presence
/// first through the same gate and limiter as an approval, then the restore with its log entry
/// in one commit. A refusal of presence changes nothing, and no lock of the vault is held while
/// polkit waits for the user.
pub(super) fn serve_rollback(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: RollbackCmd,
) -> bool {
    let RollbackCmd {
        uid,
        now_ms,
        offender,
        whole,
        dry_run,
        polkit,
        credential,
        reply,
    } = given;
    let target = match offender {
        Some(hash) => Ok(hash),
        None => with_vault(vault, |v| v.latest_offender()).map_or_else(
            || Err(unusable()),
            |found| match found {
                Ok(Some(hash)) => Ok(hash),
                Ok(None) => Err(fail(
                    ErrorCode::Usage,
                    "the log holds no anomaly to roll back: name the program with --program",
                )),
                Err(error) => Err(from_vault_error(&error)),
            },
        ),
    };
    let target = match target {
        Ok(hash) => hash,
        Err(refusal) => {
            let gone = refusal.code == Some(ErrorCode::Locked);
            let _ = reply.send(refusal);
            return !gone;
        }
    };
    let (attribution, coverage) = fetch_attribution(&duty.shared.admin, uid, &target);
    let mut request = RollbackRequest {
        offender: target,
        scope: if whole { Scope::Vault } else { Scope::Affected },
        attribution,
        presence: Presence::None,
    };
    if dry_run {
        let Some((planned, summed, behind)) = with_vault(vault, |v| {
            (v.rollback_plan(&request), v.summary(), v.is_behind())
        }) else {
            let _ = reply.send(unusable());
            return false;
        };
        set_summary(summary, Some(summed));
        let _ = reply.send(planned.map_or_else(
            |error| from_vault_error(&error),
            |plan| answer(&plan, coverage, true, 0, None),
        ));
        return !behind;
    }
    request.presence = match show_presence(
        duty,
        vault,
        uid,
        now_ms,
        polkit,
        credential.as_ref(),
        &ROLLBACK_ACTION,
    ) {
        Ok(presence) => presence,
        Err(why) => {
            drop(credential);
            let _ = reply.send(fail(ErrorCode::Refused, why));
            return true;
        }
    };
    drop(credential);
    let Some((done, summed, behind)) = with_vault(vault, |v| {
        (v.rollback(now(), &request), v.summary(), v.is_behind())
    }) else {
        let _ = reply.send(unusable());
        return false;
    };
    set_summary(summary, Some(summed));
    let _ = reply.send(done.map_or_else(
        |error| from_vault_error(&error),
        |done| {
            answer(
                &done.plan,
                coverage,
                false,
                done.root_seq.unwrap_or(0),
                done.pinned,
            )
        },
    ));
    !behind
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
        let mut list = vec![vec![u8::from(more), u8::from(dropped)]];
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
        let (attribution, coverage) = fetch_attribution(&decider, 1000, &[9; 32]);
        assert_eq!(coverage, Coverage::Complete);
        assert_eq!(attribution.offender, [a, b].into_iter().collect());
        assert_eq!(attribution.others, [c].into_iter().collect());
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
            fetch_attribution(&partial, 1, &[9; 32]).1,
            Coverage::Partial
        );
        let empty = Pages {
            replies: vec![Ok(page(false, false, &[(1, &[a])]))],
            asked: RefCell::new(Vec::new()),
        };
        assert_eq!(fetch_attribution(&empty, 1, &[9; 32]).1, Coverage::None);
        let silent = Pages {
            replies: Vec::new(),
            asked: RefCell::new(Vec::new()),
        };
        let (attribution, coverage) = fetch_attribution(&silent, 1, &[9; 32]);
        assert_eq!(coverage, Coverage::None);
        assert_eq!(attribution, Attribution::default());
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
        let (_, coverage) = fetch_attribution(&endless, 1, &[9; 32]);
        assert_eq!(endless.asked.borrow().len(), TOUCHED_PAGES as usize);
        assert_eq!(
            coverage,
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
}

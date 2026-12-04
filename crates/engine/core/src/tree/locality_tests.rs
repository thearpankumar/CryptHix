//! Tests of locality (FS-95): a small change of the content changes only the nodes near it, level
//! by level, and part 7d can tell where the new boundaries agree with the old ones again.
//!
//! Trees are built from `Fat` entries with references that depend only on a node's content (a
//! hash of its CBOR), so a node's bytes are a function of its subtree, and two trees can be
//! compared by the plaintext of their nodes, which is what a commit that reuses unchanged nodes
//! would write: the nodes of the new tree that the old tree does not have.

use std::collections::BTreeSet;

use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

use crate::blob::{Force, SplitKey};
use crate::table::BlobRef;
use crate::table::test_support::epoch;
use crate::tree::node::{Body, Node};
use crate::tree::test_support::{Fat, forced, split};
use crate::tree::{NodeLimits, TreeWriter};
use crypthix_crypto::hash;
use crypthix_crypto::label::HashLabel;
use crypthix_types::id::BlobId;

/// A reference to a node that depends on nothing but the node's bytes.
fn content_ref(bytes: &[u8]) -> BlobRef {
    let digest = hash::hash(HashLabel::Blob, bytes);
    BlobRef::new(
        BlobId::try_from_bytes(*digest.as_bytes()).expect("non-zero"),
        digest,
        Some(epoch(2)),
    )
}

/// A built tree: the CBOR of every node by level (leaves first, in key order), and how many
/// items each node holds.
struct Built {
    nodes: Vec<Vec<Vec<u8>>>,
    widths: Vec<Vec<usize>>,
}

fn build(entries: &[Fat], limits: NodeLimits, key: &SplitKey) -> Built {
    let mut placed: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut writer = TreeWriter::with_limits(
        |level: u8, bytes: &[u8]| {
            placed.push((level, bytes.to_vec()));
            Ok(content_ref(bytes))
        },
        key,
        limits,
    );
    for entry in entries {
        writer.push(entry.clone()).expect("pushes");
    }
    writer.finish().expect("finishes");
    let top = placed.iter().map(|(level, _)| *level).max().unwrap_or(0);
    let mut nodes = Vec::new();
    let mut widths = Vec::new();
    for level in 0..=top {
        let at_level: Vec<&Vec<u8>> = placed
            .iter()
            .filter(|(l, _)| *l == level)
            .map(|(_, bytes)| bytes)
            .collect();
        widths.push(
            at_level
                .iter()
                .map(|bytes| {
                    match Node::<Fat, BlobRef>::decode_with(bytes, level, limits)
                        .expect("reads back")
                        .body
                    {
                        Body::Leaf(entries) => entries.len(),
                        Body::Inner(children) => children.len(),
                    }
                })
                .collect(),
        );
        nodes.push(at_level.into_iter().cloned().collect());
    }
    Built { nodes, widths }
}

/// The items of a level, each as bytes that are equal exactly when the items are: an entry's
/// key and padding at level 0, the bytes of the child node below at any other level.
fn items(built: &Built, entries: &[Fat], level: usize) -> Vec<Vec<u8>> {
    if level == 0 {
        entries
            .iter()
            .map(|e| [e.key.clone(), e.pad.to_be_bytes().to_vec()].concat())
            .collect()
    } else {
        built.nodes.get(level - 1).cloned().unwrap_or_default()
    }
}

/// The length of the common prefix and of the common suffix of two sequences, the suffix not
/// overlapping the prefix.
fn common_ends(old: &[Vec<u8>], new: &[Vec<u8>]) -> (usize, usize) {
    let prefix = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let room = old.len().min(new.len()) - prefix;
    let suffix = old
        .iter()
        .rev()
        .zip(new.iter().rev())
        .take(room)
        .take_while(|(a, b)| a == b)
        .count();
    (prefix, suffix)
}

/// The indices of the items after which a natural cut falls in a level whose items have the sort
/// keys `keys`, worked out as a plain loop from the keyed words (independently of the writer).
fn natural_cuts(keys: &[Vec<u8>], level: u8, limits: NodeLimits, key: &SplitKey) -> Vec<usize> {
    let mut since = 0usize;
    let mut cuts = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        since += 1;
        let candidate =
            limits.target_shift == 0 || key.word(level, k) >> (64 - limits.target_shift) == 0;
        if candidate {
            if since >= limits.min_items {
                cuts.push(i);
            }
            since = 0;
        }
    }
    cuts
}

/// The first keys of the nodes of a level: where its nodes start. An item's sort key at level 0
/// is its entry key; above, the first key of its child.
fn starts(built: &Built, level: usize) -> Vec<Vec<u8>> {
    built
        .nodes
        .get(level)
        .into_iter()
        .flatten()
        .map(|bytes| first_key(bytes, level, built))
        .collect()
}

fn first_key(bytes: &[u8], level: usize, _built: &Built) -> Vec<u8> {
    let level = u8::try_from(level).expect("small");
    match Node::<Fat, BlobRef>::decode_with(
        bytes,
        level,
        NodeLimits::sized(usize::MAX / 2, usize::MAX / 2),
    )
    .expect("reads")
    .body
    {
        Body::Leaf(entries) => entries[0].key.clone(),
        Body::Inner(children) => children[0].first_key.clone(),
    }
}

/// The sort keys of the items of a level.
fn item_keys(built: &Built, entries: &[Fat], level: usize) -> Vec<Vec<u8>> {
    if level == 0 {
        entries.iter().map(|e| e.key.clone()).collect()
    } else {
        starts(built, level - 1)
    }
}

/// A change of the content: the entries from `at`, `remove` of them taken out and `put` put in
/// their place, in key order.
#[derive(Clone, Debug)]
struct Change {
    at: usize,
    remove: usize,
    put: Vec<Fat>,
}

/// Odd keys are the content, even ones are free for inserts. Entry `i` has the key `2i + 1`.
fn content(n: usize, pad: &[usize]) -> Vec<Fat> {
    (0..n)
        .map(|i| {
            Fat::new(
                u32::try_from(2 * i + 1).expect("small"),
                12,
                pad[i % pad.len()],
            )
        })
        .collect()
}

fn apply(entries: &[Fat], change: &Change) -> Vec<Fat> {
    let mut out: Vec<Fat> = entries[..change.at].to_vec();
    out.extend(change.put.iter().cloned());
    out.extend(entries[change.at + change.remove..].iter().cloned());
    out
}

/// A change of the content of `n` entries, from the numbers a test draws: where (the front, the
/// middle, the end or anywhere), what (insert one entry, remove a range, replace the values of a
/// range under unchanged keys) and how large (up to 12 entries).
fn change_from(
    n: usize,
    place: usize,
    any: usize,
    kind: usize,
    range: usize,
    pad: usize,
) -> Change {
    let at = match place % 4 {
        0 => 0,
        1 => n / 2,
        2 => n - 1,
        _ => any % n,
    };
    let range = range.clamp(1, 12).min(n - at);
    match kind % 3 {
        // One entry with the even key just below entry `at`.
        0 => Change {
            at,
            remove: 0,
            put: vec![Fat::new(u32::try_from(2 * at).expect("small"), 12, pad)],
        },
        1 => Change {
            at,
            remove: range,
            put: Vec::new(),
        },
        _ => Change {
            at,
            remove: range,
            put: (at..at + range)
                .map(|i| Fat::new(u32::try_from(2 * i + 1).expect("small"), 12, pad))
                .collect(),
        },
    }
}

/// The nodes of `new` that `old` does not have, per level, and their bytes.
fn differing(old: &Built, new: &Built) -> Vec<(usize, usize)> {
    new.nodes
        .iter()
        .enumerate()
        .map(|(level, nodes)| {
            let had: BTreeSet<&Vec<u8>> = old.nodes.get(level).into_iter().flatten().collect();
            let fresh: Vec<&Vec<u8>> = nodes.iter().filter(|n| !had.contains(*n)).collect();
            (fresh.len(), fresh.iter().map(|n| n.len()).sum())
        })
        .collect()
}

fn ceil_div(a: usize, b: usize) -> usize {
    a.div_ceil(b)
}

proptest! {

    /// FS-95: with the format's rule and nothing forced, a change of `r` consecutive entries
    /// changes at most `ceil((r + m) / m) + 2` nodes of the leaf level, `m` being the minimum of
    /// items, and at each level above the same bound on what the level below changed. The
    /// bound comes from the rule and the depth, never from the size of the tree.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_small_change_changes_only_the_nodes_on_its_paths(
        n in 800usize..3000,
        pad in proptest::collection::vec(0usize..120, 1..8),
        (place, any, kind, range, pad_to) in (0usize..4, 0usize..100_000, 0usize..3, 1usize..13, 0usize..400),
    ) {
        let entries = content(n, &pad);
        let change = change_from(n, place, any, kind, range, pad_to);
        let limits = NodeLimits::FORMAT_0;
        let after = apply(&entries, &change);
        let old = build(&entries, limits, split());
        let new = build(&after, limits, split());
        let m = limits.min_items;
        // The tree is big enough for the bound to mean something: many leaves, and levels above.
        prop_assert!(old.nodes[0].len() >= 10 && old.nodes.len() >= 2);
        let diff = differing(&old, &new);
        let mut changed = change.remove.max(change.put.len());
        for (level, (nodes, bytes)) in diff.iter().enumerate() {
            let bound = ceil_div(changed + m, m) + 2;
            prop_assert!(
                *nodes <= bound,
                "level {level}: {nodes} nodes differ, bound {bound}, change {change:?}"
            );
            // The bytes of the differing nodes are bounded by the nodes of the touched run
            // (`check_change` below), and no node is above the hard bound whatever the keys are.
            prop_assert!(*bytes <= nodes * crate::tree::MAX_NODE_BYTES);
            let old_gone = old.nodes.get(level).map_or(0, |o| {
                let have: BTreeSet<&Vec<u8>> = new.nodes[level].iter().collect();
                o.iter().filter(|b| !have.contains(*b)).count()
            });
            changed = (*nodes).max(old_gone);
        }
        check_change(&entries, &change, limits)?;
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_change_at_the_front_the_middle_and_the_end_each_change_a_path_of_nodes() {
    let n = 3000;
    let entries = content(n, &[40]);
    let limits = NodeLimits::FORMAT_0;
    let old = build(&entries, limits, split());
    let depth = old.nodes.len();
    assert!(depth >= 2, "{depth} levels");
    for at in [0, n / 2, n - 1] {
        let mut changed = entries.clone();
        changed[at] = Fat::new(u32::try_from(2 * at + 1).expect("small"), 12, 41);
        let new = build(&changed, limits, split());
        let diff = differing(&old, &new);
        assert_eq!(diff.len(), depth);
        for (level, (nodes, _)) in diff.iter().enumerate() {
            assert!(
                (1..=3).contains(nodes),
                "replace at {at}, level {level}: {nodes}"
            );
        }
        // The old rule changed every node after the change (4,096 entries per node and
        // so about one node here, but the new tree has more levels): the new rule does not
        // rewrite the whole level.
        let total: usize = new.nodes.iter().map(Vec::len).sum();
        let rewritten: usize = diff.iter().map(|(nodes, _)| nodes).sum();
        assert!(rewritten * 4 < total, "{rewritten} of {total} nodes");
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_same_content_gives_the_same_nodes_whatever_the_history() {
    // A tree built from the final content equals one built after the same edits applied in any
    // order to the content: the nodes are a function of the content and the key.
    let entries = content(800, &[30, 90]);
    let limits = NodeLimits::FORMAT_0;
    let mut a = entries.clone();
    a.remove(400);
    a.insert(10, Fat::new(20, 12, 7));
    let mut b = entries.clone();
    b.insert(10, Fat::new(20, 12, 7));
    b.remove(401);
    assert_eq!(a, b);
    let one = build(&a, limits, split());
    let two = build(&b, limits, split());
    assert_eq!(one.nodes, two.nodes);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_key_with_no_candidate_loses_locality_and_the_real_key_keeps_it() {
    // With no natural cut (the old rule), one insert at the front moves every later boundary
    // and rewrites every node of the level; under the real key it does not.
    let entries = content(2000, &[40]);
    let limits = NodeLimits::FORMAT_0;
    let narrow = NodeLimits {
        fanout: 64,
        ..limits
    };
    let mut inserted = entries.clone();
    inserted.insert(0, Fat::new(0, 12, 40));
    let (old, new) = (
        build(&entries, narrow, forced(Force::Never)),
        build(&inserted, narrow, forced(Force::Never)),
    );
    let leaves = old.nodes[0].len();
    assert!(
        differing(&old, &new)[0].0 >= leaves - 1,
        "all the leaves move"
    );
    let (old, new) = (
        build(&entries, narrow, split()),
        build(&inserted, narrow, split()),
    );
    assert!(differing(&old, &new)[0].0 <= 4);
}

/// What a change touches at one level (FS-95 item 7): the run of items from the natural cut
/// before the first changed item to the first natural cut after the last one that a window
/// reaches, and the natural cuts themselves, worked out from the keyed words alone.
struct Touch {
    /// The first item of the touched run and the one after its last.
    start: usize,
    end: usize,
    /// The index (in the new level) after which each natural cut falls.
    cuts: Vec<usize>,
    /// The first unchanged item after the change, in the new level.
    changed_end: usize,
}

fn touch(
    old_items: &[Vec<u8>],
    new_items: &[Vec<u8>],
    keys: &[Vec<u8>],
    level: usize,
    limits: NodeLimits,
) -> Touch {
    let (prefix, suffix) = common_ends(old_items, new_items);
    let cuts = natural_cuts(keys, u8::try_from(level).expect("small"), limits, split());
    // A natural cut decided at item `i` looks back `min_items - 1` items, so cuts from `first` to
    // `last + min_items - 1` can differ.
    let first = prefix.saturating_sub(1);
    let last = new_items.len() - suffix + limits.min_items;
    Touch {
        start: cuts.iter().rev().find(|c| **c < first).map_or(0, |c| c + 1),
        end: cuts
            .iter()
            .find(|c| **c + 1 >= last)
            .map_or(keys.len(), |c| c + 1),
        cuts,
        changed_end: new_items.len() - suffix,
    }
}

/// The index of the first item of each node of a level, from the nodes' widths.
fn start_indices(widths: &[usize]) -> Vec<usize> {
    let mut at = 0;
    widths
        .iter()
        .map(|width| {
            let start = at;
            at += width;
            start
        })
        .collect()
}

/// The checks of one change of the content under `limits`, whose bounds the change's nodes often
/// reach (a forced cut): every node outside the touched run is in the old tree; the number of
/// nodes that differ, and their bytes, stay under what the touched run holds, which the rule
/// bounds (at the leaves: by the natural cuts inside it, its items over the fan-out and its bytes
/// over the node size less the largest entry); and the node starts meet again after the change
/// whenever a natural cut falls `min_items - 1` items or more after it.
fn check_change(entries: &[Fat], change: &Change, limits: NodeLimits) -> Result<(), TestCaseError> {
    let after = apply(entries, change);
    let (old, new) = (
        build(entries, limits, split()),
        build(&after, limits, split()),
    );
    let largest = after.iter().map(Fat::encoded_len).max().unwrap_or(0);
    for level in 0..new.nodes.len() {
        let (old_items, new_items) = (items(&old, entries, level), items(&new, &after, level));
        let keys = item_keys(&new, &after, level);
        let t = touch(&old_items, &new_items, &keys, level, limits);
        let had: BTreeSet<&Vec<u8>> = old.nodes.get(level).into_iter().flatten().collect();
        let (mut differing, mut differing_bytes) = (0usize, 0usize);
        let (mut overlapping, mut overlapping_bytes) = (0usize, 0usize);
        for ((bytes, width), from) in new.nodes[level]
            .iter()
            .zip(&new.widths[level])
            .zip(start_indices(&new.widths[level]))
        {
            let inside = from < t.end && from + width > t.start;
            if inside {
                overlapping += 1;
                overlapping_bytes += bytes.len();
            }
            if !had.contains(bytes) {
                differing += 1;
                differing_bytes += bytes.len();
                prop_assert!(
                    inside,
                    "level {level}: a node outside the touched run is new (items {from}..{}, run {}..{}, change {change:?})",
                    from + width,
                    t.start,
                    t.end
                );
            }
        }
        prop_assert!(differing <= overlapping && differing_bytes <= overlapping_bytes);
        if level == 0 {
            // The nodes of the run: those a natural cut closed (the cuts inside it) and the last,
            // and those a forced cut closed, each holding the fan-out of items or more than the
            // bound less the array and the largest entry in bytes.
            let run = &after[t.start..t.end];
            let bytes: usize = run.iter().map(Fat::encoded_len).sum();
            let natural = t
                .cuts
                .iter()
                .filter(|c| **c >= t.start && **c < t.end)
                .count();
            let forced = run.len() / limits.fanout + bytes / (limits.max_bytes - 7 - largest);
            prop_assert!(
                overlapping <= natural + 1 + forced,
                "{overlapping} nodes in a run of {} items and {bytes} bytes, bound {} (change {change:?})",
                run.len(),
                natural + 1 + forced
            );
        }
        // The starts meet again: from the first start that both trees have, at least
        // `min_items` items after the last changed one, the start lists are the same; and such
        // a start exists whenever a natural cut falls late enough, since the window of that cut
        // holds only unchanged items and so both trees cut there.
        let (old_starts, new_starts) = (starts(&old, level), starts(&new, level));
        let meeting = new_starts
            .iter()
            .zip(start_indices(&new.widths[level]))
            .find(|(start, index)| {
                *index >= t.changed_end + limits.min_items && old_starts.contains(start)
            });
        let late_cut = t
            .cuts
            .iter()
            .any(|c| *c + 1 >= t.changed_end + limits.min_items && *c + 1 < keys.len());
        if late_cut {
            prop_assert!(
                meeting.is_some(),
                "level {level}: a natural cut falls {} items after the change and the starts never meet (change {change:?})",
                limits.min_items
            );
        }
        if let Some((start, _)) = meeting {
            let old_tail: Vec<&Vec<u8>> = old_starts.iter().skip_while(|s| *s != start).collect();
            let new_tail: Vec<&Vec<u8>> = new_starts.iter().skip_while(|s| *s != start).collect();
            prop_assert_eq!(
                old_tail,
                new_tail,
                "the starts after the meeting point are the same"
            );
        }
    }
    Ok(())
}

proptest! {

    /// With nodes that the size and count bounds often cut (a forced cut) and the minimum and
    /// share of candidates of the format, a change of up to 12 entries (insert, remove or
    /// replace, at the front, middle, end or anywhere) leaves every node of the runs it does not
    /// touch as it was, and the number and bytes of nodes that differ stay under what the touched
    /// run holds (`check_change`).
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn forced_cuts_stay_inside_their_run_and_the_starts_meet_again(
        n in 100usize..1500,
        pad in proptest::collection::vec(60usize..400, 1..6),
        (place, any, kind, range, pad_to) in (0usize..4, 0usize..100_000, 0usize..3, 1usize..13, 0usize..400),
        small in 0usize..2,
    ) {
        let limits = if small == 0 {
            NodeLimits { fanout: 64, max_bytes: 1500, min_items: 2, target_shift: 3 }
        } else {
            NodeLimits { fanout: 64, max_bytes: 1500, min_items: 16, target_shift: 5 }
        };
        let entries = content(n, &pad);
        let change = change_from(n, place, any, kind, range, pad_to);
        check_change(&entries, &change, limits)?;
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_value_or_its_size_never_moves_a_natural_boundary() {
    // The same keys with every value replaced by another of another size: every node starts at
    // the same key, level by level, since a natural boundary depends on the keys alone
    // (FS-95 item 7) and nothing is near the bounds.
    let limits = NodeLimits::FORMAT_0;
    let (small, large) = (content(2500, &[10]), content(2500, &[300, 5, 90]));
    let (one, two) = (
        build(&small, limits, split()),
        build(&large, limits, split()),
    );
    assert!(one.nodes.len() >= 2, "{} levels", one.nodes.len());
    assert_eq!(one.nodes.len(), two.nodes.len());
    for level in 0..one.nodes.len() {
        assert_eq!(starts(&one, level), starts(&two, level), "level {level}");
        assert_eq!(one.widths[level], two.widths[level], "level {level}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn another_epoch_cuts_the_same_content_differently() {
    // The key of each tree changes with the epoch (FS-95 item 6), so a writer that cut under
    // epoch 3 with the key of epoch 2 would make nodes that no rebuild under epoch 3 gives.
    use crate::blob::{MetaContext, MetaKind};
    use crate::table::epoch_keys_tests::{kek, vault};
    let key_of = |e: u32| {
        SplitKey::derive(
            &kek(5),
            &MetaContext::new(vault(), MetaKind::KeyTable, epoch(e)),
        )
        .expect("derives")
    };
    let entries = content(2500, &[40]);
    let limits = NodeLimits::FORMAT_0;
    let (two, again, three) = (
        build(&entries, limits, &key_of(2)),
        build(&entries, limits, &key_of(2)),
        build(&entries, limits, &key_of(3)),
    );
    assert_eq!(two.widths, again.widths, "one epoch, one tree");
    assert_ne!(two.widths[0], three.widths[0], "another epoch, other cuts");
    assert_eq!(
        two.widths[0].iter().sum::<usize>(),
        three.widths[0].iter().sum::<usize>()
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn only_the_last_node_of_a_level_can_hold_one_child() {
    // With no natural cut and a fan-out of 16, nodes close after 16 items. 257 entries are 16
    // leaves of 16 and a leaf of 1; their 17 children are a node of 16 and a node of 1: a short
    // tail may hold a single child, and only the tail of a level can (FS-95 item 5).
    let entries = content(257, &[40]);
    let built = build(&entries, NodeLimits::with_fanout(16), forced(Force::Never));
    let mut leaves = vec![16usize; 16];
    leaves.push(1);
    assert_eq!(built.widths, vec![leaves, vec![16, 1], vec![2]]);
    for level in &built.widths {
        let (tail, rest) = level.split_last().expect("a node");
        assert!(rest.iter().all(|width| *width >= 16), "{level:?}");
        assert!(*tail >= 1);
    }
}

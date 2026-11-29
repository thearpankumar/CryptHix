//! Tests of locality (FS-95): a small change of the content changes only the nodes near it, level
//! by level, and part 7d can tell where the new boundaries agree with the old ones again.
//!
//! Trees are built from `Fat` entries with references that depend only on a node's content (a
//! hash of its CBOR), so a node's bytes are a function of its subtree, and two trees can be
//! compared by the plaintext of their nodes, which is what a commit that reuses unchanged nodes
//! would write: the nodes of the new tree that the old tree does not have.

use std::collections::BTreeSet;

use proptest::prelude::*;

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
            // Each differing node is at most the size of the largest node of the new tree.
            let largest = new.nodes[level].iter().map(Vec::len).max().unwrap_or(0);
            prop_assert!(*bytes <= nodes * largest);
            let old_gone = old.nodes.get(level).map_or(0, |o| {
                let have: BTreeSet<&Vec<u8>> = new.nodes[level].iter().collect();
                o.iter().filter(|b| !have.contains(*b)).count()
            });
            changed = (*nodes).max(old_gone);
        }
    }
}

#[test]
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

proptest! {

    /// With nodes that the size bound often cuts (a forced cut), a change still leaves every node
    /// of the stretches it does not touch as it was: a stretch is the run of items between two
    /// natural cuts, which are decided by the keys alone, and each stretch is cut by the bounds
    /// from an empty node, so a forced cut moves boundaries only inside its own stretch. The
    /// nodes after the change agree again from the first node start that both trees share at
    /// least `min_items` items after the last changed one (the resync of part 7d).
    #[test]
    fn forced_cuts_stay_inside_their_stretch_and_the_starts_meet_again(
        n in 60usize..600,
        pad in proptest::collection::vec(60usize..400, 1..6),
        at in 0usize..600,
        kind in 0usize..3,
    ) {
        let limits = NodeLimits { fanout: 64, max_bytes: 1500, min_items: 2, target_shift: 3 };
        let entries = content(n, &pad);
        let at = at % n;
        let change = match kind {
            0 => Change { at, remove: 0, put: vec![Fat::new(u32::try_from(2 * at).expect("small"), 12, pad[0])] },
            1 => Change { at, remove: 1, put: Vec::new() },
            _ => Change { at, remove: 1, put: vec![Fat::new(u32::try_from(2 * at + 1).expect("small"), 12, pad[0] + 5)] },
        };
        let after = apply(&entries, &change);
        let (old, new) = (build(&entries, limits, split()), build(&after, limits, split()));
        for level in 0..new.nodes.len() {
            let (old_items, new_items) = (items(&old, &entries, level), items(&new, &after, level));
            let (prefix, suffix) = common_ends(&old_items, &new_items);
            let keys = item_keys(&new, &after, level);
            let lvl = u8::try_from(level).expect("small");
            let cuts = natural_cuts(&keys, lvl, limits, split());
            // The new items from `first` to `last` (exclusive) are the changed ones, and a natural
            // cut decided at item `i` looks back `min_items - 1` items, so cuts from `first` to
            // `last + min_items - 1` can differ.
            let first = prefix.saturating_sub(1);
            let last = new_items.len() - suffix + limits.min_items;
            // Stretch boundaries: the stretches that hold an item of [first, last).
            let stretch_start = cuts.iter().rev().find(|c| **c < first).map_or(0, |c| c + 1);
            let stretch_end = cuts.iter().find(|c| **c + 1 >= last).map_or(keys.len(), |c| c + 1);
            // Every node of the new level outside [stretch_start, stretch_end) is in the old tree.
            let had: BTreeSet<&Vec<u8>> = old.nodes.get(level).into_iter().flatten().collect();
            let mut at_item = 0;
            for (bytes, width) in new.nodes[level].iter().zip(&new.widths[level]) {
                let (from, to) = (at_item, at_item + width);
                at_item = to;
                if to <= stretch_start || from >= stretch_end {
                    prop_assert!(had.contains(bytes), "level {level}: a node outside the touched stretches is new (items {from}..{to}, stretches {stretch_start}..{stretch_end}, change {change:?})");
                }
            }
            // The starts meet again: from the first start that both trees have, at least
            // `min_items` items after the last changed item, the start lists are the same.
            let (old_starts, new_starts) = (starts(&old, level), starts(&new, level));
            let new_start_index: Vec<usize> = {
                let mut v = Vec::new();
                let mut s = 0;
                for w in &new.widths[level] { v.push(s); s += w; }
                v
            };
            let changed_end = new_items.len() - suffix;
            let meeting = new_starts.iter().zip(&new_start_index).find(|(start, index)| {
                **index >= changed_end + limits.min_items && old_starts.contains(*start)
            });
            if let Some((start, _)) = meeting {
                let old_tail: Vec<&Vec<u8>> = old_starts.iter().skip_while(|s| *s != start).collect();
                let new_tail: Vec<&Vec<u8>> = new_starts.iter().skip_while(|s| *s != start).collect();
                prop_assert_eq!(old_tail, new_tail, "the starts after the meeting point are the same");
            }
        }
    }
}

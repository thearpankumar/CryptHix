//! The split rule of tree nodes (format spec 10.5), written here once more from the spec: the
//! `Split` groups of TV-10 and TV-21 and the exact-size node cases use it.
//!
//! Entries are taken in order, and a node takes the next one unless it would then pass
//! `fanout` entries or `max_bytes` bytes of CBOR: the map of `{-1 level, -2 [items]}` takes 4
//! bytes (one each for the map head, key -1, the level and key -2) and the array head takes 1
//! byte up to 23 items, 2 up to 255 and 3 up to 65,535. The same rule fills each level from the
//! children below it. The expected result is the number of items in every node, level by level.

use crate::cbor::{bstr, map, uint};
use crate::test_case::{Input, TestCase};
use crate::{cx, labels};

/// The format's bounds (10.5).
pub(crate) const FANOUT: usize = 4096;
pub(crate) const MAX_BYTES: usize = 1 << 21;

/// A tree is at most 16 levels deep: the root's level is at most 15 (FS-11).
const MAX_LEVELS: usize = 16;

/// One item of a node: its sort key, its CBOR and the number of entries below it.
pub(crate) struct Item {
    pub(crate) key: Vec<u8>,
    pub(crate) cbor: Vec<u8>,
    pub(crate) count: u64,
}

impl Item {
    /// A leaf entry.
    pub(crate) fn entry(key: Vec<u8>, cbor: Vec<u8>) -> Self {
        Self {
            key,
            cbor,
            count: 1,
        }
    }
}

fn array_head(n: usize) -> usize {
    match n {
        0..=23 => 1,
        24..=255 => 2,
        _ => 3,
    }
}

/// The bytes of a node of `count` items of `items` bytes together.
pub(crate) fn node_len(count: usize, items: usize) -> usize {
    4 + array_head(count) + items
}

/// The number of items in each node of each level (leaves first) of the tree of `entries`,
/// where a child refers to its node by the CBOR `reference`, or `None` if the rule cannot be
/// kept: an item that does not fit a node alone, or more than 16 levels.
pub(crate) fn widths(
    entries: Vec<Item>,
    reference: &[u8],
    fanout: usize,
    max_bytes: usize,
) -> Option<Vec<Vec<usize>>> {
    let mut level = entries;
    let mut levels: Vec<Vec<usize>> = Vec::new();
    loop {
        // Cut the level into nodes, each as full as the rule allows.
        let mut nodes: Vec<Vec<Item>> = Vec::new();
        let mut bytes = 0usize;
        for item in level {
            let len = item.cbor.len();
            // An item that does not fit a node alone cannot be written at all.
            if node_len(1, len) > max_bytes {
                return None;
            }
            let open = nodes.last().map_or(0, Vec::len);
            if open == 0 || open + 1 > fanout || node_len(open + 1, bytes + len) > max_bytes {
                nodes.push(Vec::new());
                bytes = 0;
            }
            bytes += len;
            nodes.last_mut().expect("a node is open").push(item);
        }
        if nodes.is_empty() {
            nodes.push(Vec::new());
        }
        levels.push(nodes.iter().map(Vec::len).collect());
        if nodes.len() == 1 {
            return (levels.len() <= MAX_LEVELS).then_some(levels);
        }
        // The children: the first key of each node, the reference and the entries below it.
        level = nodes
            .into_iter()
            .map(|node| {
                let key = node[0].key.clone();
                let count: u64 = node.iter().map(|item| item.count).sum();
                let cbor = map(&[
                    (-1, bstr(&key)),
                    (-2, reference.to_vec()),
                    (-3, uint(count)),
                ]);
                Item { key, cbor, count }
            })
            .collect();
    }
}

/// A `Split` test: `inputs` describe the entries, `fanout` and `max_bytes` the bounds, and the
/// expected result is the widths of every level, written as the widths of a level joined by
/// commas and the levels by slashes, with the root's level and the number of entries.
pub(crate) fn case(
    comment: &'static str,
    flag: &'static str,
    mut inputs: Vec<(&'static str, Input)>,
    count: usize,
    bounds: (usize, usize),
    result: Option<Vec<Vec<usize>>>,
) -> TestCase {
    inputs.push(("count", Input::Int(i64::try_from(count).expect("small"))));
    inputs.push((
        "fanout",
        Input::Int(i64::try_from(bounds.0).expect("small")),
    ));
    inputs.push((
        "maxBytes",
        Input::Int(i64::try_from(bounds.1).expect("small")),
    ));
    match result {
        Some(levels) => {
            let text = levels
                .iter()
                .map(|level| {
                    level
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .collect::<Vec<_>>()
                .join("/");
            TestCase::new(comment, &[flag], "Ok", inputs).with_outputs(vec![
                ("widths", Input::text(&text)),
                (
                    "level",
                    Input::Int(i64::try_from(levels.len() - 1).expect("small")),
                ),
                ("count", Input::Int(i64::try_from(count).expect("small"))),
            ])
        }
        None => TestCase::new(comment, &[flag], "Limit", inputs),
    }
}

/// The length of the zero bytes `v` that make `base` (a map) plus the entry `1: v` exactly
/// `target` bytes: the map head is unchanged below 24 entries, the key takes 1 byte and the
/// byte string a head of 1, 2, 3 or 5 bytes.
pub(crate) fn pad_for(base_len: usize, target: usize) -> usize {
    (0..target)
        .rev()
        .find(|pad| {
            let head = match pad {
                0..=23 => 1,
                24..=255 => 2,
                256..=65_535 => 3,
                _ => 5,
            };
            base_len + 1 + head + pad == target
        })
        .expect("a padding that makes the size")
}

/// A node of exactly `bytes` bytes and one of `bytes + 1`, made of `base` (a node whose map
/// has two entries) and an unknown non-critical key 1 holding zero bytes, which every reader
/// ignores. The padding is not written out: `padLen` is its length, and the node is the map of
/// `cbor` with the entry `1: bstr(padLen zero bytes)` added first.
pub(crate) fn padded_node(
    kind: &'static str,
    level: i64,
    base: &[u8],
    comment: &'static str,
    over: bool,
    count: Option<i64>,
) -> TestCase {
    let target = MAX_BYTES + usize::from(over);
    let pad = pad_for(base.len(), target);
    let case = TestCase::new(
        comment,
        &["NodeSize"],
        if over { "Limit" } else { "Ok" },
        vec![
            ("kind", Input::text(kind)),
            ("level", Input::Int(level)),
            ("cbor", Input::bytes(base)),
            ("padLen", Input::Int(i64::try_from(pad).expect("small"))),
        ],
    );
    match (over, count) {
        (false, Some(count)) => case.with_outputs(vec![("count", Input::Int(count))]),
        _ => case,
    }
}

/// The sealed bytes of a node in these cases are not a real seal: `junkLen` bytes of 0xAA, named
/// by the root reference (`rootBlobId`, the hash `rootBlobHash` of them or of other bytes), so a
/// reader's order of checks shows: the hash (`Binding`), then the size from the length
/// (`Limit`, above 2,097,152 plus the 72 bytes of a seal), then the seal (`Decrypt`).
/// `kind` is the tree's `kind` input where the set has one (TV-10).
pub(crate) fn sealed_size_cases(
    kek: &[u8; 32],
    vault: &[u8; 16],
    kind: Option<&'static str>,
) -> Vec<TestCase> {
    const SEAL: usize = 72;
    let mut out = Vec::new();
    for (comment, len, right_hash, expect) in [
        (
            "a sealed node of exactly 2,097,224 bytes with its hash is read to the seal, which fails",
            MAX_BYTES + SEAL,
            true,
            "Decrypt",
        ),
        (
            "a sealed node of 2,097,225 bytes with its hash is Limit, before the seal is opened",
            MAX_BYTES + SEAL + 1,
            true,
            "Limit",
        ),
        (
            "a sealed node of one pack (16 MiB) with its hash is Limit",
            1 << 24,
            true,
            "Limit",
        ),
        (
            "a sealed node of 2,097,225 bytes with a wrong hash is Binding, the hash first",
            MAX_BYTES + SEAL + 1,
            false,
            "Binding",
        ),
        (
            "a sealed node of exactly 2,097,224 bytes with a wrong hash is Binding",
            MAX_BYTES + SEAL,
            false,
            "Binding",
        ),
    ] {
        let junk = vec![0xAA; len];
        let mut hash = cx::h(labels::full("hash", "blob"), &junk);
        if !right_hash {
            hash[0] ^= 1;
        }
        let mut inputs = vec![("kek", Input::bytes(kek)), ("vaultId", Input::bytes(vault))];
        if let Some(kind) = kind {
            inputs.push(("kind", Input::text(kind)));
        }
        inputs.extend([
            ("rootBlobId", Input::bytes(&[0x5A; 32])),
            ("rootBlobHash", Input::bytes(&hash)),
            ("rootEpoch", Input::Int(2)),
            ("rootLevel", Input::Int(0)),
            ("rootCount", Input::text("1")),
            ("blobIds", Input::Bytes(Vec::new())),
            ("blobLens", Input::Ints(Vec::new())),
            ("blobs", Input::Bytes(Vec::new())),
            ("mode", Input::text("iterate")),
            ("junkLen", Input::Int(i64::try_from(len).expect("small"))),
        ]);
        out.push(TestCase::new(comment, &["SealedSize"], expect, inputs));
    }
    out
}

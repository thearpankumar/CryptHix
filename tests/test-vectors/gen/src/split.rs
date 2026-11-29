//! The split rule of tree nodes (format spec 10.5, FS-95), written here once more from the spec: the
//! `Split` groups of TV-10 and TV-21 and the exact-size node cases use it.
//!
//! A level is cut into nodes from left to right, and every cut starts a node from nothing. A
//! node takes the next item unless it would then pass `fanout` items or `max_bytes` bytes of
//! CBOR (a forced cut before the item): the map of `{-1 level, -2 [items]}` takes 4 bytes (one
//! each for the map head, key -1, the level and key -2) and the array head takes 1 byte up to 23
//! items, 2 up to 255 and 3 up to 65,535. Otherwise the item joins. An item is a candidate when
//! `word >> (64 - target_shift) == 0`, where `word` is the first 8 bytes, big-endian, of
//! `MAC(K_split, u8 level ‖ key)`, `key` being the item's sort key (an entry's key, a child's
//! first key) and `level` the level of the nodes that hold the items; a candidate is the last
//! item of its node (a natural cut) when at least `min_items` items have passed since the
//! previous candidate, itself counted, the start of the level counting as a candidate. The count
//! belongs to the level: a cut does not reset it. `K_split = KDF(KEK, -, kdf/tree-split-key, vault_id ‖
//! u32be(epoch) ‖ u8 kind)`. The same rule fills each level from the children below it. The
//! expected result is the number of items in every node, level by level.

use crate::cbor::{bstr, map, uint};
use crate::test_case::{Input, TestCase};
use crate::{cx, labels};

/// The bounds and parameters of a node.
#[derive(Clone, Copy)]
pub(crate) struct Bounds {
    pub(crate) fanout: usize,
    pub(crate) max_bytes: usize,
    pub(crate) min_items: usize,
    pub(crate) target_shift: u32,
}

/// The format's bounds (10.5) and parameters (FS-95).
pub(crate) const FANOUT: usize = 4096;
pub(crate) const MAX_BYTES: usize = 1 << 21;
pub(crate) const REAL: Bounds = Bounds {
    fanout: FANOUT,
    max_bytes: MAX_BYTES,
    min_items: 16,
    target_shift: 5,
};

/// No natural cut: the minimum can never be reached, so only the bounds cut.
pub(crate) const NEVER: usize = 1 << 40;

impl Bounds {
    /// The format's bounds with no natural cut, which shows the forced cuts alone.
    pub(crate) const fn forced(fanout: usize, max_bytes: usize) -> Self {
        Self {
            fanout,
            max_bytes,
            min_items: NEVER,
            target_shift: 5,
        }
    }
}

/// The inputs every `Split` test names: the KEK, vault and epoch the split key comes from, and
/// the kind byte of the tree (0x03 index, 0x04 key table, 0x05 location, 0x06 pack table).
pub(crate) const KEK: [u8; 32] = [0x5C; 32];
pub(crate) const VAULT: [u8; 16] = [0xAB; 16];
pub(crate) const EPOCH: u32 = 2;

/// `K_split` of a tree of kind `kind`.
pub(crate) fn split_key(kind: u8) -> [u8; 32] {
    let mut context = VAULT.to_vec();
    context.extend_from_slice(&EPOCH.to_be_bytes());
    context.push(kind);
    cx::kdf(&KEK, None, labels::full("kdf", "tree-split-key"), &context)
}

/// The word of an item at `level` with sort key `key`.
fn word(key_of_tree: &[u8; 32], level: usize, key: &[u8]) -> u64 {
    let mut input = vec![u8::try_from(level).expect("at most 16 levels")];
    input.extend_from_slice(key);
    u64::from_be_bytes(
        cx::mac(key_of_tree, &input)[..8]
            .try_into()
            .expect("8 bytes"),
    )
}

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
/// kept: an item that does not fit a node alone, or more than 16 levels. `kind` is the tree's
/// kind byte.
pub(crate) fn widths(
    entries: Vec<Item>,
    reference: &[u8],
    bounds: Bounds,
    kind: u8,
) -> Option<Vec<Vec<usize>>> {
    let tree_key = split_key(kind);
    let mut level = entries;
    let mut levels: Vec<Vec<usize>> = Vec::new();
    loop {
        // Cut the level into nodes.
        let mut nodes: Vec<Vec<Item>> = Vec::new();
        let mut bytes = 0usize;
        let mut closed = true;
        let mut since = 0usize;
        for item in level {
            let len = item.cbor.len();
            // An item that does not fit a node alone cannot be written at all.
            if node_len(1, len) > bounds.max_bytes {
                return None;
            }
            let open = if closed {
                0
            } else {
                nodes.last().map_or(0, Vec::len)
            };
            let forced =
                open + 1 > bounds.fanout || node_len(open + 1, bytes + len) > bounds.max_bytes;
            if open == 0 || forced {
                nodes.push(Vec::new());
                bytes = 0;
            }
            bytes += len;
            nodes.last_mut().expect("a node is open").push(Item {
                key: item.key.clone(),
                cbor: item.cbor,
                count: item.count,
            });
            since += 1;
            let candidate = bounds.target_shift == 0
                || word(&tree_key, levels.len(), &item.key) >> (64 - bounds.target_shift) == 0;
            closed = candidate && since >= bounds.min_items;
            if candidate {
                since = 0;
            }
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

/// A `Split` test: `inputs` describe the entries, `bounds` the bounds and parameters, and the
/// expected result is the widths of every level, written as the widths of a level joined by
/// commas and the levels by slashes, with the root's level and the number of entries.
pub(crate) fn case(
    comment: &'static str,
    flag: &'static str,
    mut inputs: Vec<(&'static str, Input)>,
    count: usize,
    bounds: Bounds,
    result: Option<Vec<Vec<usize>>>,
) -> TestCase {
    let int = |value: usize| Input::Int(i64::try_from(value).expect("small"));
    inputs.push(("count", int(count)));
    inputs.push(("kek", Input::bytes(&KEK)));
    inputs.push(("vaultId", Input::bytes(&VAULT)));
    inputs.push(("epoch", Input::Int(i64::from(EPOCH))));
    inputs.push(("fanout", int(bounds.fanout)));
    inputs.push(("maxBytes", int(bounds.max_bytes)));
    inputs.push(("minItems", int(bounds.min_items)));
    inputs.push((
        "targetShift",
        int(usize::try_from(bounds.target_shift).expect("small")),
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

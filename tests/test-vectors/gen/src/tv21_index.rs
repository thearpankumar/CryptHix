//! The entry, node, tree and manifest groups of TV-21 (FS-72, FS-73): see `tv21`.
//!
//! The entries are written byte by byte from the table of FS-73, the nodes from the CDDL of
//! 10.5 and the sealing from section 7, none of it through `crypthix-core`. Listings and walks
//! are expected from a sorted list of paths and a filter on the prefix `directory/`, never from
//! how the code finds them.

use crate::cbor::{array, bstr, map, map_in_order, null, uint};
use crate::test_case::{Input, TestCase};
use crate::tv10::{Forest, Sealed};

type Fields = Vec<(i64, Vec<u8>)>;

/// What an entry must read as: its kind, its path and its symlink target.
type Reads<'a> = (i64, &'a [u8], Option<&'a [u8]>);

fn b(n: u8, len: usize) -> Vec<u8> {
    bstr(&vec![n; len])
}

fn with(fields: &Fields, k: i64, value: Vec<u8>) -> Fields {
    let mut out: Fields = fields.iter().filter(|f| f.0 != k).cloned().collect();
    out.push((k, value));
    out
}

fn without(fields: &Fields, k: i64) -> Fields {
    fields.iter().filter(|f| f.0 != k).cloned().collect()
}

fn int(value: usize) -> i64 {
    i64::try_from(value).expect("small")
}

// ----------------------------------------------------------------------------------------------
// Entries

/// A `manifest-ref` made of `n`.
fn mref(n: u8) -> Vec<u8> {
    map(&[(-1, b(n, 32)), (-2, b(n ^ 0x10, 32)), (-3, b(n, 16))])
}

fn file_fields(path: &[u8], n: u8) -> Fields {
    vec![
        (-1, bstr(path)),
        (-2, uint(1)),
        (-3, b(n, 16)),
        (-4, uint(u64::from(n))),
        (-5, mref(n)),
        (-6, uint(u64::from(n % 2))),
    ]
}

fn dir_fields(path: &[u8]) -> Fields {
    vec![(-1, bstr(path)), (-2, uint(2))]
}

fn link_fields(path: &[u8], target: &[u8]) -> Fields {
    vec![(-1, bstr(path)), (-2, uint(3)), (-7, bstr(target))]
}

/// One entry of a tree: its path, its kind code and its CBOR.
#[derive(Clone)]
struct E {
    path: Vec<u8>,
    kind: u8,
    cbor: Vec<u8>,
}

fn fe(path: &str, n: u8) -> E {
    E {
        path: path.as_bytes().to_vec(),
        kind: 1,
        cbor: map(&file_fields(path.as_bytes(), n)),
    }
}

fn de(path: &str) -> E {
    E {
        path: path.as_bytes().to_vec(),
        kind: 2,
        cbor: map(&dir_fields(path.as_bytes())),
    }
}

fn le(path: &str, target: &str) -> E {
    E {
        path: path.as_bytes().to_vec(),
        kind: 3,
        cbor: map(&link_fields(path.as_bytes(), target.as_bytes())),
    }
}

fn entry(
    comment: &'static str,
    flag: &'static str,
    cbor: Vec<u8>,
    expect: &'static str,
    reads: Option<Reads<'_>>,
) -> TestCase {
    let case = TestCase::new(
        comment,
        &[flag],
        expect,
        vec![
            ("structure", Input::text("index-entry")),
            ("cbor", Input::Bytes(cbor)),
        ],
    );
    match reads {
        Some((kind, path, target)) => {
            let mut outputs = vec![("kind", Input::Int(kind)), ("path", Input::bytes(path))];
            if let Some(target) = target {
                outputs.push(("target", Input::bytes(target)));
            }
            case.with_outputs(outputs)
        }
        None => case,
    }
}

/// A valid path of `len` bytes: components of 255 bytes, each followed by a slash, and a last
/// component of at least 1 byte.
fn long_path(len: usize) -> Vec<u8> {
    let mut path = Vec::new();
    loop {
        let rest = len - path.len();
        if rest <= 255 {
            path.extend(std::iter::repeat_n(b'a', rest));
            return path;
        }
        path.extend(std::iter::repeat_n(b'a', 255.min(rest - 2)));
        path.push(b'/');
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
pub(crate) fn entry_tests() -> Vec<TestCase> {
    let ok = |comment, flag, fields: &Fields, kind: i64, path: &[u8], target: Option<&[u8]>| {
        entry(comment, flag, map(fields), "Ok", Some((kind, path, target)))
    };
    let bad =
        |comment, flag, fields: &Fields, expect| entry(comment, flag, map(fields), expect, None);
    let file = file_fields(b"docs/plan.txt", 3);
    let dir = dir_fields(b"docs");
    let link = link_fields(b"docs/link", b"../target");
    let mut tests = vec![
        ok("a file", "Entry", &file, 1, b"docs/plan.txt", None),
        ok(
            "a file of the secret class",
            "Entry",
            &with(&file, -6, uint(1)),
            1,
            b"docs/plan.txt",
            None,
        ),
        ok(
            "the largest object version",
            "Entry",
            &with(&file, -4, uint(u64::MAX)),
            1,
            b"docs/plan.txt",
            None,
        ),
        ok("a directory", "Entry", &dir, 2, b"docs", None),
        ok(
            "a symlink",
            "Entry",
            &link,
            3,
            b"docs/link",
            Some(b"../target"),
        ),
        ok(
            "an empty symlink target is stored data",
            "SymlinkData",
            &link_fields(b"l", b""),
            3,
            b"l",
            Some(b""),
        ),
        ok(
            "an absolute target",
            "SymlinkData",
            &link_fields(b"l", b"/etc/passwd"),
            3,
            b"l",
            Some(b"/etc/passwd"),
        ),
        ok(
            "a target that climbs out",
            "SymlinkData",
            &link_fields(b"l", b"../../../etc"),
            3,
            b"l",
            Some(b"../../../etc"),
        ),
        ok(
            "a target with a NUL and a bidirectional control",
            "SymlinkData",
            &link_fields(b"l", "a\0\u{202e}b".as_bytes()),
            3,
            b"l",
            Some("a\0\u{202e}b".as_bytes()),
        ),
        ok(
            "a target of 4,096 bytes",
            "SymlinkLimit",
            &link_fields(b"l", &[b'x'; 4096]),
            3,
            b"l",
            Some(&[b'x'; 4096]),
        ),
        bad(
            "a target of 4,097 bytes",
            "SymlinkLimit",
            &link_fields(b"l", &[b'x'; 4097]),
            "Schema",
        ),
        ok(
            "a path of 4,096 bytes",
            "PathLimit",
            &dir_fields(&long_path(4096)),
            2,
            &long_path(4096),
            None,
        ),
        bad(
            "a path of 4,097 bytes",
            "PathLimit",
            &dir_fields(&long_path(4097)),
            "Path",
        ),
        ok(
            "a component of 255 bytes",
            "PathLimit",
            &dir_fields(&[b'a'; 255]),
            2,
            &[b'a'; 255],
            None,
        ),
        bad(
            "a component of 256 bytes",
            "PathLimit",
            &dir_fields(&[b'a'; 256]),
            "Path",
        ),
        bad("an empty path", "PathRule", &dir_fields(b""), "Path"),
        bad("a lone slash", "PathRule", &dir_fields(b"/"), "Path"),
        bad("a leading slash", "PathRule", &dir_fields(b"/a"), "Path"),
        bad("a trailing slash", "PathRule", &dir_fields(b"a/"), "Path"),
        bad("a doubled slash", "PathRule", &dir_fields(b"a//b"), "Path"),
        bad("a dot component", "PathRule", &dir_fields(b"a/./b"), "Path"),
        bad(
            "a dot-dot component",
            "PathRule",
            &dir_fields(b"a/../b"),
            "Path",
        ),
        bad("a NUL byte", "PathRule", &dir_fields(b"a\0b"), "Path"),
        bad(
            "a bad path in a file",
            "PathRule",
            &with(&file, -1, bstr(b"a//b")),
            "Path",
        ),
        bad(
            "a bad path in a symlink",
            "PathRule",
            &with(&link, -1, bstr(b"../x")),
            "Path",
        ),
        ok(
            "a path of every byte but NUL and slash",
            "PathRule",
            &dir_fields(&(1u8..=0x2e).chain(0x30..=0xff).collect::<Vec<u8>>()),
            2,
            &(1u8..=0x2e).chain(0x30..=0xff).collect::<Vec<u8>>(),
            None,
        ),
    ];
    // Every field a file needs is needed.
    for (k, comment) in [
        (-1, "a file without a path"),
        (-2, "an entry without a kind"),
        (-3, "a file without an object ID"),
        (-4, "a file without an object version"),
        (-5, "a file without a manifest reference"),
        (-6, "a file without a class"),
    ] {
        tests.push(bad(comment, "Presence", &without(&file, k), "Schema"));
    }
    tests.push(bad(
        "a symlink without a target",
        "Presence",
        &without(&link, -7),
        "Schema",
    ));
    tests.push(bad(
        "a file with a symlink target",
        "Presence",
        &with(&file, -7, bstr(b"x")),
        "Schema",
    ));
    for (k, value, comment) in [
        (-3, b(1, 16), "a directory with an object ID"),
        (-4, uint(1), "a directory with an object version"),
        (-5, mref(1), "a directory with a manifest reference"),
        (-6, uint(0), "a directory with a class"),
        (-7, bstr(b"x"), "a directory with a symlink target"),
    ] {
        tests.push(bad(comment, "Presence", &with(&dir, k, value), "Schema"));
    }
    for (k, value, comment) in [
        (-3, b(1, 16), "a symlink with an object ID"),
        (-4, uint(1), "a symlink with an object version"),
        (-5, mref(1), "a symlink with a manifest reference"),
        (-6, uint(0), "a symlink with a class"),
    ] {
        tests.push(bad(comment, "Presence", &with(&link, k, value), "Schema"));
    }
    tests.push(bad(
        "null where a field is absent",
        "Presence",
        &with(&dir, -3, null()),
        "Schema",
    ));
    tests.push(bad(
        "null for a file's object ID",
        "Presence",
        &with(&file, -3, null()),
        "Schema",
    ));
    tests.push(bad(
        "null for a symlink target",
        "Presence",
        &with(&link, -7, null()),
        "Schema",
    ));
    // Kinds, types, sizes and ranges.
    for kind in [0u64, 4, 255, 256] {
        tests.push(bad(
            "a kind outside 1 to 3",
            "Ranges",
            &with(&dir, -2, uint(kind)),
            "Schema",
        ));
    }
    tests.extend([
        bad(
            "a path as a text string",
            "Ranges",
            &with(&dir, -1, [vec![0x62], b"ab".to_vec()].concat()),
            "Schema",
        ),
        bad(
            "a kind as a byte string",
            "Ranges",
            &with(&dir, -2, bstr(b"\x02")),
            "Schema",
        ),
        bad(
            "an object version as a byte string",
            "Ranges",
            &with(&file, -4, bstr(b"\x01")),
            "Schema",
        ),
        bad(
            "a class of true",
            "Ranges",
            &with(&file, -6, vec![0xf5]),
            "Schema",
        ),
        bad(
            "a class of 2",
            "Ranges",
            &with(&file, -6, uint(2)),
            "Schema",
        ),
        bad(
            "an object ID of 15 bytes",
            "Ranges",
            &with(&file, -3, b(1, 15)),
            "Schema",
        ),
        bad(
            "an object ID of 17 bytes",
            "Ranges",
            &with(&file, -3, b(1, 17)),
            "Schema",
        ),
        bad(
            "an all-zero object ID",
            "ZeroValues",
            &with(&file, -3, b(0, 16)),
            "ZeroValue",
        ),
        bad(
            "an object version of 0",
            "ZeroValues",
            &with(&file, -4, uint(0)),
            "ZeroValue",
        ),
        bad(
            "a manifest reference that is not a map",
            "Ranges",
            &with(&file, -5, array(&[])),
            "Schema",
        ),
        bad(
            "a manifest blob ID of 31 bytes",
            "Ranges",
            &with(
                &file,
                -5,
                map(&[(-1, b(1, 31)), (-2, b(2, 32)), (-3, b(3, 16))]),
            ),
            "Schema",
        ),
        bad(
            "a manifest hash of 33 bytes",
            "Ranges",
            &with(
                &file,
                -5,
                map(&[(-1, b(1, 32)), (-2, b(2, 33)), (-3, b(3, 16))]),
            ),
            "Schema",
        ),
        bad(
            "a manifest reference without its DEK ID",
            "Ranges",
            &with(&file, -5, map(&[(-1, b(1, 32)), (-2, b(2, 32))])),
            "Schema",
        ),
        bad(
            "an all-zero manifest blob ID",
            "ZeroValues",
            &with(
                &file,
                -5,
                map(&[(-1, b(0, 32)), (-2, b(2, 32)), (-3, b(3, 16))]),
            ),
            "ZeroValue",
        ),
        bad(
            "an all-zero manifest hash",
            "ZeroValues",
            &with(
                &file,
                -5,
                map(&[(-1, b(1, 32)), (-2, b(0, 32)), (-3, b(3, 16))]),
            ),
            "ZeroValue",
        ),
        bad(
            "an all-zero manifest DEK ID",
            "ZeroValues",
            &with(
                &file,
                -5,
                map(&[(-1, b(1, 32)), (-2, b(2, 32)), (-3, b(0, 16))]),
            ),
            "ZeroValue",
        ),
        bad(
            "an unknown critical key in the manifest reference",
            "UnknownKeys",
            &with(
                &file,
                -5,
                map(&[
                    (-1, b(1, 32)),
                    (-2, b(2, 32)),
                    (-3, b(3, 16)),
                    (-4, uint(1)),
                ]),
            ),
            "UnknownCritical",
        ),
        ok(
            "an unknown non-critical key in the manifest reference",
            "UnknownKeys",
            &with(
                &file,
                -5,
                map(&[(-1, b(1, 32)), (-2, b(2, 32)), (-3, b(3, 16)), (7, uint(1))]),
            ),
            1,
            b"docs/plan.txt",
            None,
        ),
    ]);
    for (k, comment) in [
        (0, "key 0 is ignored"),
        (1, "key 1 is ignored"),
        (4095, "the last key of the copied range is ignored"),
        (4096, "the first key of the dropped range is ignored"),
        (0x0a0a, "a GREASE key is ignored"),
        (-0x0a0a, "a negative GREASE key is ignored"),
    ] {
        tests.push(ok(
            comment,
            "UnknownKeys",
            &with(&file, k, uint(1)),
            1,
            b"docs/plan.txt",
            None,
        ));
    }
    tests.push(bad(
        "an unknown critical key",
        "UnknownKeys",
        &with(&file, -8, uint(1)),
        "UnknownCritical",
    ));
    tests.push(bad(
        "a far unknown critical key",
        "UnknownKeys",
        &with(&dir, -100, uint(1)),
        "UnknownCritical",
    ));
    // FS-20: a rewritten entry keeps the unknown keys 0 to 4,095 byte for byte and drops the
    // others, GREASE included when its key is outside that range.
    for (k, comment, kept) in [
        (0, "a rewrite keeps key 0", true),
        (5, "a rewrite keeps key 5", true),
        (4095, "a rewrite keeps key 4,095", true),
        (0x0a0a, "a rewrite keeps the GREASE key 0x0a0a", true),
        (4096, "a rewrite drops key 4,096", false),
        (
            -0x0a0a,
            "a rewrite drops the negative GREASE key, which is not in 0 to 4,095",
            false,
        ),
    ] {
        for (kind, base, path, target) in [
            (1i64, &file, &b"docs/plan.txt"[..], None),
            (2, &dir, &b"docs"[..], None),
            (3, &link, &b"docs/link"[..], Some(&b"../target"[..])),
        ] {
            let fields = with(base, k, b(7, 3));
            let written = if kept { map(&fields) } else { map(base) };
            tests.push(
                entry(
                    comment,
                    "UnknownCopy",
                    map(&fields),
                    "Ok",
                    Some((kind, path, target)),
                )
                .with_extra_output("rewritten", Input::Bytes(written)),
            );
        }
    }
    // The cap on the unknown keys an entry may carry (10.5): the sum, over the kept keys (0 to
    // 4,095), of each encoded key and encoded value is at most 1,024 bytes. The same on read and
    // on write, so an entry that reads is written back as it came.
    for (comment, n, ok) in [
        (
            "1,024 bytes of unknown keys: one key 1 and a value of 1,020 bytes",
            1020usize,
            true,
        ),
        ("1,025 bytes of unknown keys", 1021, false),
    ] {
        for (kind, base, path, target) in [
            (1i64, &file, &b"docs/plan.txt"[..], None),
            (2, &dir, &b"docs"[..], None),
            (3, &link, &b"docs/link"[..], Some(&b"../target"[..])),
        ] {
            let fields = with(base, 1, b(0xcd, n));
            tests.push(if ok {
                entry(
                    comment,
                    "UnknownCap",
                    map(&fields),
                    "Ok",
                    Some((kind, path, target)),
                )
                .with_extra_output("rewritten", Input::Bytes(map(&fields)))
            } else {
                entry(comment, "UnknownCap", map(&fields), "Limit", None)
            });
        }
    }
    {
        let fields = with(
            &with(&with(&dir, 4096, b(1, 5000)), 0x1a1a, b(2, 3000)),
            -0x0a0a,
            b(3, 2000),
        );
        tests.push(
            entry(
                "keys that a rewrite drops do not count against the cap",
                "UnknownCap",
                map(&fields),
                "Ok",
                Some((2, b"docs", None)),
            )
            .with_extra_output("rewritten", Input::Bytes(map(&dir))),
        );
    }
    tests.push(bad(
        "the cap is checked before the path: unknown keys sort first",
        "UnknownCap",
        &with(&with(&dir, 1, b(0xcd, 1021)), -1, bstr(b"a//b")),
        "Limit",
    ));
    // The largest valid entry of the index: a symlink with a path and a target of 4,096 bytes
    // and 1,024 bytes of unknown keys in 326 keys (keys 0 to 23 take two bytes each, 24 to 255
    // three, 256 to 325 four), so the map head takes three bytes: 9,229 bytes.
    {
        let path = long_path(4096);
        let target = vec![b't'; 4096];
        let mut fields = link_fields(&path, &target);
        for k in 0..326 {
            fields.push((k, uint(0)));
        }
        let cbor = map(&fields);
        assert_eq!(cbor.len(), 9229);
        let case = entry(
            "the largest valid entry: a symlink with 4,096-byte path and target and 326 unknown keys",
            "LargestEntry",
            cbor.clone(),
            "Ok",
            Some((3, &path, Some(&target))),
        )
        .with_extra_output("rewritten", Input::Bytes(cbor));
        tests.push(case);
    }
    // The first key in key order decides.
    tests.extend([
        bad(
            "a bad path and a bad kind",
            "Precedence",
            &with(&with(&file, -1, bstr(b"a//b")), -2, uint(9)),
            "Path",
        ),
        bad(
            "a bad kind and a zero object ID",
            "Precedence",
            &with(&with(&file, -2, uint(9)), -3, b(0, 16)),
            "Schema",
        ),
        bad(
            "a zero object ID and a bad class",
            "Precedence",
            &with(&with(&file, -3, b(0, 16)), -6, uint(7)),
            "ZeroValue",
        ),
        bad(
            "a zero version and a bad class",
            "Precedence",
            &with(&with(&file, -4, uint(0)), -6, uint(7)),
            "ZeroValue",
        ),
        bad(
            "a bad manifest reference and a bad class",
            "Precedence",
            &with(
                &with(
                    &file,
                    -5,
                    map(&[(-1, b(1, 32)), (-2, b(0, 32)), (-3, b(3, 16))]),
                ),
                -6,
                uint(7),
            ),
            "ZeroValue",
        ),
        bad(
            "a bad class and an unknown critical key",
            "Precedence",
            &with(&with(&file, -6, uint(7)), -8, uint(1)),
            "Schema",
        ),
        bad(
            "a symlink target too long and an unknown critical key",
            "Precedence",
            &with(&with(&link, -7, bstr(&[b'x'; 4097])), -8, uint(1)),
            "Schema",
        ),
    ]);
    // The encoding comes first.
    tests.extend([
        entry(
            "a path length in the long form",
            "Encoding",
            [vec![0xa2, 0x20, 0x58, 0x01, b'a', 0x21, 0x02]].concat(),
            "NonCanonical",
            None,
        ),
        entry(
            "keys out of order",
            "Encoding",
            map_in_order(&[(-2, uint(2)), (-1, bstr(b"a"))]),
            "NonCanonical",
            None,
        ),
        entry(
            "a map of a text key",
            "Encoding",
            vec![0xa1, 0x61, b'a', 0x00],
            "Schema",
            None,
        ),
        entry(
            "an entry that is not a map",
            "Encoding",
            array(&[uint(1)]),
            "Schema",
            None,
        ),
        entry(
            "an entry cut short",
            "Encoding",
            map(&dir)[..map(&dir).len() - 1].to_vec(),
            "Truncated",
            None,
        ),
    ]);
    tests
}

// ----------------------------------------------------------------------------------------------
// Nodes

fn node(
    comment: &'static str,
    flag: &'static str,
    level: u64,
    cbor: Vec<u8>,
    expect: &'static str,
    count: Option<usize>,
) -> TestCase {
    let case = TestCase::new(
        comment,
        &[flag],
        expect,
        vec![
            ("kind", Input::text("index")),
            (
                "level",
                Input::Int(int(usize::try_from(level).expect("small"))),
            ),
            ("cbor", Input::Bytes(cbor)),
        ],
    );
    match count {
        Some(count) => case.with_outputs(vec![("count", Input::Int(int(count)))]),
        None => case,
    }
}

fn leaf_cbor(entries: &[Vec<u8>]) -> Vec<u8> {
    map(&[(-1, uint(0)), (-2, array(entries))])
}

fn child(first: &[u8], n: u8, count: u64) -> Vec<u8> {
    map(&[
        (-1, bstr(first)),
        (-2, map(&[(-1, b(n, 32)), (-2, b(n, 32)), (-3, uint(2))])),
        (-3, uint(count)),
    ])
}

fn inner_cbor(level: u64, children: &[Vec<u8>]) -> Vec<u8> {
    map(&[(-1, uint(level)), (-2, array(children))])
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
pub(crate) fn node_tests() -> Vec<TestCase> {
    let d = |p: &str| map(&dir_fields(p.as_bytes()));
    let order = ["a", "a-b", "a.txt", "a/b"];
    // The short form of a located ref belongs to the location tree and the pack table only: a
    // child of an index node holds a blob reference, and a map where its blob ID is is `Schema`.
    let short_child = map(&[
        (-1, bstr(b"a")),
        (
            -2,
            map(&[
                (-1, map(&[(-1, b(1, 32)), (-2, b(2, 32)), (-3, uint(2))])),
                (-3, uint(0)),
                (-4, uint(200)),
            ]),
        ),
        (-3, uint(1)),
    ]);
    let mut tests = vec![
        node(
            "a child of an index node in the short form of a located ref",
            "NodeOrder",
            1,
            inner_cbor(1, &[short_child]),
            "Schema",
            None,
        ),
        node(
            "a leaf of three entries in path order",
            "NodeOrder",
            0,
            leaf_cbor(&[d("a"), d("a-b"), d("a/b")]),
            "Ok",
            Some(3),
        ),
        node(
            "a leaf where - and . sort before / and 0 after it",
            "NodeOrder",
            0,
            leaf_cbor(&order.map(d)),
            "Ok",
            Some(4),
        ),
        node(
            "an empty leaf",
            "NodeOrder",
            0,
            leaf_cbor(&[]),
            "Ok",
            Some(0),
        ),
        node(
            "a leaf with the slash name before the dash name",
            "NodeOrder",
            0,
            leaf_cbor(&[d("a/b"), d("a-b")]),
            "Merkle",
            None,
        ),
        node(
            "a leaf with a path twice",
            "NodeOrder",
            0,
            leaf_cbor(&[d("a"), d("a")]),
            "Merkle",
            None,
        ),
        node(
            "a leaf in reverse order",
            "NodeOrder",
            0,
            leaf_cbor(&[d("b"), d("a")]),
            "Merkle",
            None,
        ),
        node(
            "a leaf that says level 1",
            "NodeOrder",
            1,
            leaf_cbor(&[d("a")]),
            "Merkle",
            None,
        ),
        node(
            "a leaf entry with a bad path",
            "NodePath",
            0,
            leaf_cbor(&[d("a//b")]),
            "Path",
            None,
        ),
        node(
            "a bad path after a good one",
            "NodePath",
            0,
            leaf_cbor(&[d("a"), d("b/")]),
            "Path",
            None,
        ),
        node(
            "an entry out of order, then a bad path",
            "NodePath",
            0,
            leaf_cbor(&[d("b"), d("a"), d("c/")]),
            "Merkle",
            None,
        ),
        node(
            "a bad path, then an entry out of order",
            "NodePath",
            0,
            leaf_cbor(&[d("b/"), d("a")]),
            "Path",
            None,
        ),
        node(
            "a directory with an object ID in a leaf",
            "NodePath",
            0,
            leaf_cbor(&[map(&with(&dir_fields(b"a"), -3, b(1, 16)))]),
            "Schema",
            None,
        ),
        node(
            "two children with first keys in order",
            "NodeFirstKey",
            1,
            inner_cbor(1, &[child(b"a", 1, 5), child(b"a-b", 2, 5)]),
            "Ok",
            Some(10),
        ),
        node(
            "first keys where the dash name follows the slash name",
            "NodeFirstKey",
            1,
            inner_cbor(1, &[child(b"a/b", 1, 5), child(b"a-b", 2, 5)]),
            "Merkle",
            None,
        ),
        node(
            "first keys that repeat",
            "NodeFirstKey",
            1,
            inner_cbor(1, &[child(b"a", 1, 5), child(b"a", 2, 5)]),
            "Merkle",
            None,
        ),
        node(
            "a first key of 4,096 bytes",
            "NodeFirstKey",
            1,
            inner_cbor(1, &[child(&long_path(4096), 1, 5)]),
            "Ok",
            Some(5),
        ),
        node(
            "a first key of 4,097 bytes",
            "NodeFirstKey",
            1,
            inner_cbor(1, &[child(&long_path(4097), 1, 5)]),
            "Path",
            None,
        ),
        node(
            "a first key with a component of 255 bytes",
            "NodeFirstKey",
            1,
            inner_cbor(1, &[child(&[b'a'; 255], 1, 5)]),
            "Ok",
            Some(5),
        ),
        node(
            "a first key with a component of 256 bytes",
            "NodeFirstKey",
            1,
            inner_cbor(1, &[child(&[b'a'; 256], 1, 5)]),
            "Path",
            None,
        ),
    ];
    for (bad, comment) in [
        (&b""[..], "an empty first key"),
        (b"/a", "a first key with a leading slash"),
        (b"a/", "a first key with a trailing slash"),
        (b"a//b", "a first key with a doubled slash"),
        (b"a/./b", "a first key with a dot component"),
        (b"a/../b", "a first key with a dot-dot component"),
        (b"a\0b", "a first key with a NUL"),
    ] {
        tests.push(node(
            comment,
            "NodeFirstKey",
            1,
            inner_cbor(1, &[child(bad, 1, 5)]),
            "Path",
            None,
        ));
    }
    tests.push(node(
        "a bad first key in the second child",
        "NodeFirstKey",
        1,
        inner_cbor(1, &[child(b"a", 1, 5), child(b"b//c", 2, 5)]),
        "Path",
        None,
    ));
    tests.push(node(
        "a bad first key and a count of 0",
        "NodeFirstKey",
        1,
        inner_cbor(1, &[child(b"a//b", 1, 0)]),
        "Path",
        None,
    ));
    tests.push(node(
        "a bad first key and a bad reference",
        "NodeFirstKey",
        1,
        inner_cbor(
            1,
            &[map(&[(-1, bstr(b"a//b")), (-2, b(1, 32)), (-3, uint(1))])],
        ),
        "Path",
        None,
    ));
    tests.push(node(
        "a good first key and a bad reference",
        "NodeFirstKey",
        1,
        inner_cbor(
            1,
            &[map(&[(-1, bstr(b"a")), (-2, b(1, 32)), (-3, uint(1))])],
        ),
        "Schema",
        None,
    ));
    // Nodes of exactly 4,096 and 4,097 entries or children, too long to write out: entry `i` is
    // the directory `{-1: path, -2: 2}` with the path `i` as four lowercase hex digits, and
    // child `i` has that path as its first key, a reference of 32 bytes 0x01 twice with epoch 2
    // and a leaf count of 1.
    for (comment, pattern, level, count, expect) in [
        (
            "a leaf of exactly 4,096 index entries",
            "index-sequence",
            0,
            4096usize,
            "Ok",
        ),
        (
            "a leaf of 4,097 index entries",
            "index-sequence",
            0,
            4097,
            "Limit",
        ),
        (
            "a node of exactly 4,096 index children",
            "index-children-sequence",
            1,
            4096,
            "Ok",
        ),
        (
            "a node of 4,097 index children",
            "index-children-sequence",
            1,
            4097,
            "Limit",
        ),
    ] {
        let case = TestCase::new(
            comment,
            &["NodeFanout"],
            expect,
            vec![
                ("kind", Input::text("index")),
                ("level", Input::Int(level)),
                ("pattern", Input::text(pattern)),
                ("count", Input::Int(int(count))),
            ],
        );
        tests.push(if expect == "Ok" {
            case.with_outputs(vec![("count", Input::Int(int(count)))])
        } else {
            case
        });
    }
    // A node of exactly 2 MiB and one byte more (10.5), padded with an unknown key 1.
    let leaf = leaf_cbor(&[map(&dir_fields(b"a")), map(&dir_fields(b"b"))]);
    for (comment, over) in [
        ("an index node of exactly 2,097,152 bytes", false),
        ("an index node of 2,097,153 bytes", true),
    ] {
        tests.push(crate::split::padded_node(
            "index",
            0,
            &leaf,
            comment,
            over,
            Some(2),
        ));
    }
    tests
}

// ----------------------------------------------------------------------------------------------
// The index root of the signed vault root

/// A reference to a tree node, `{-1 blob_id, -2 blob_hash, -3 epoch}`.
fn node_ref(n: u8) -> Vec<u8> {
    map(&[(-1, b(n, 32)), (-2, b(n ^ 0x20, 32)), (-3, uint(2))])
}

fn root_fields(level: u64, count: u64) -> Fields {
    vec![(-1, node_ref(1)), (-2, uint(level)), (-3, uint(count))]
}

fn root_case(
    comment: &'static str,
    flag: &'static str,
    cbor: Vec<u8>,
    expect: &'static str,
    reads: Option<(u64, i64)>,
) -> TestCase {
    let case = TestCase::new(
        comment,
        &[flag],
        expect,
        vec![
            ("structure", Input::text("index-root")),
            ("cbor", Input::Bytes(cbor)),
        ],
    );
    match reads {
        Some((level, count)) => case.with_outputs(vec![
            (
                "level",
                Input::Int(int(usize::try_from(level).expect("small"))),
            ),
            ("leafCount", Input::Int(count)),
        ]),
        None => case,
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
pub(crate) fn root_tests() -> Vec<TestCase> {
    let ok = |comment, flag, fields: &Fields, level, count| {
        root_case(comment, flag, map(fields), "Ok", Some((level, count)))
    };
    let bad = |comment, flag, fields: &Fields, expect| {
        root_case(comment, flag, map(fields), expect, None)
    };
    let base = root_fields(3, 123_456);
    let mut tests = vec![
        ok(
            "a root of one empty leaf",
            "RootRule",
            &root_fields(0, 0),
            0,
            0,
        ),
        ok("a root of level 3", "RootRule", &base, 3, 123_456),
        ok(
            "a root of level 14",
            "RootLimit",
            &root_fields(14, 1),
            14,
            1,
        ),
        ok(
            "a root of level 15, the deepest tree",
            "RootLimit",
            &root_fields(15, 1),
            15,
            1,
        ),
        bad(
            "a root of level 16",
            "RootLimit",
            &root_fields(16, 1),
            "Limit",
        ),
        bad(
            "a root of level 17",
            "RootLimit",
            &root_fields(17, 1),
            "Limit",
        ),
        bad(
            "a root of level 255",
            "RootLimit",
            &root_fields(255, 1),
            "Limit",
        ),
        bad(
            "a root of level 256",
            "RootLimit",
            &root_fields(256, 1),
            "Limit",
        ),
        bad(
            "a root of level 2^64 − 1",
            "RootLimit",
            &root_fields(u64::MAX, 1),
            "Limit",
        ),
        ok(
            "a leaf count of 2^53",
            "RootRule",
            &root_fields(2, 1 << 53),
            2,
            1 << 53,
        ),
    ];
    for key in [-1, -2, -3] {
        tests.push(bad(
            "a root without one of its fields",
            "RootRule",
            &without(&base, key),
            "Schema",
        ));
    }
    // The short form of a located ref (FS-58) has no meaning in a root: its child's reference is
    // a blob reference, and a located ref has a map where the blob ID is.
    let short = map(&[
        (-1, map(&[(-1, b(1, 32)), (-2, b(2, 32)), (-3, uint(2))])),
        (-3, uint(0)),
        (-4, uint(200)),
    ]);
    tests.push(bad(
        "a root whose reference is the short form of a located ref",
        "RootRule",
        &with(&base, -1, short),
        "Schema",
    ));
    tests.extend([
        bad(
            "a reference without its epoch: it must name a tree node",
            "RootRule",
            &with(&base, -1, map(&[(-1, b(1, 32)), (-2, b(2, 32))])),
            "Schema",
        ),
        bad(
            "a reference with an all-zero blob ID",
            "RootRule",
            &with(
                &base,
                -1,
                map(&[(-1, b(0, 32)), (-2, b(2, 32)), (-3, uint(2))]),
            ),
            "ZeroValue",
        ),
        bad(
            "a reference with an all-zero blob hash",
            "RootRule",
            &with(
                &base,
                -1,
                map(&[(-1, b(1, 32)), (-2, b(0, 32)), (-3, uint(2))]),
            ),
            "ZeroValue",
        ),
        bad(
            "a reference with epoch 0",
            "RootRule",
            &with(
                &base,
                -1,
                map(&[(-1, b(1, 32)), (-2, b(2, 32)), (-3, uint(0))]),
            ),
            "ZeroValue",
        ),
        bad(
            "a reference with an epoch over 32 bits",
            "RootRule",
            &with(
                &base,
                -1,
                map(&[(-1, b(1, 32)), (-2, b(2, 32)), (-3, uint(1 << 32))]),
            ),
            "Schema",
        ),
        bad(
            "a reference that is a byte string",
            "RootRule",
            &with(&base, -1, b(1, 32)),
            "Schema",
        ),
        bad(
            "a level that is text",
            "RootRule",
            &with(&base, -2, vec![0x61, b'3']),
            "Schema",
        ),
        bad(
            "a leaf count that is null",
            "RootRule",
            &with(&base, -3, null()),
            "Schema",
        ),
        bad(
            "a reference without an epoch and a level of 16: the reference comes first",
            "RootRule",
            &with(
                &with(&base, -1, map(&[(-1, b(1, 32)), (-2, b(2, 32))])),
                -2,
                uint(16),
            ),
            "Schema",
        ),
        bad(
            "a level of 16 and no leaf count: the level comes first",
            "RootRule",
            &without(&with(&base, -2, uint(16)), -3),
            "Limit",
        ),
        bad(
            "an unknown critical key",
            "RootRule",
            &with(&base, -4, uint(1)),
            "UnknownCritical",
        ),
    ]);
    for (k, comment) in [
        (0, "key 0 is ignored"),
        (4095, "key 4,095 is ignored"),
        (4096, "key 4,096 is ignored"),
        (0x0a0a, "a GREASE key is ignored"),
        (-0x0a0a, "a negative GREASE key is ignored"),
    ] {
        tests.push(ok(
            comment,
            "RootRule",
            &with(&base, k, uint(1)),
            3,
            123_456,
        ));
    }
    // The encoding of the document is checked before the rules of the root.
    let mut longer_level = map(&base);
    let at = longer_level
        .windows(2)
        .position(|w| w == [0x21, 0x03])
        .expect("key -2 and level 3");
    longer_level.splice(at + 1..at + 2, [0x18, 0x03]);
    tests.push(root_case(
        "a level 3 written in two bytes",
        "RootRule",
        longer_level,
        "NonCanonical",
        None,
    ));
    tests.push(root_case(
        "a root followed by a byte",
        "RootRule",
        [map(&base), vec![0]].concat(),
        "TrailingBytes",
        None,
    ));
    tests.push(root_case(
        "a root cut short",
        "RootRule",
        map(&base)[..map(&base).len() - 1].to_vec(),
        "Truncated",
        None,
    ));
    tests
}

// ----------------------------------------------------------------------------------------------
// Trees of sealed nodes

/// The root reference of a test, as the vault root would carry it.
struct Root {
    id: [u8; 32],
    hash: [u8; 32],
    epoch: u32,
    level: u64,
    count: String,
}

impl Root {
    fn of(node: &Sealed, level: u64) -> Self {
        Self {
            id: node.id,
            hash: node.hash(),
            epoch: 2,
            level,
            count: node.count.to_string(),
        }
    }
}

/// Seals a leaf of `entries`, kind 0x03, epoch 2.
fn leaf(forest: &mut Forest, entries: &[E]) -> Sealed {
    let cbors: Vec<Vec<u8>> = entries.iter().map(|e| e.cbor.clone()).collect();
    forest.seal_as(
        &leaf_cbor(&cbors),
        3,
        2,
        &entries[0].path,
        entries.len() as u64,
    )
}

fn inner(
    forest: &mut Forest,
    level: u64,
    children: &[Vec<u8>],
    first: &[u8],
    count: u64,
) -> Sealed {
    forest.seal_as(&inner_cbor(level, children), 3, 2, first, count)
}

/// What a tree test asks: a mode and its argument.
#[derive(Clone, Copy)]
struct Query<'a> {
    mode: &'static str,
    arg: Option<(&'static str, &'a [u8])>,
}

impl<'a> Query<'a> {
    fn get(path: &'a [u8]) -> Self {
        Self {
            mode: "get",
            arg: Some(("path", path)),
        }
    }

    fn children(directory: &'a [u8]) -> Self {
        Self {
            mode: "children",
            arg: Some(("directory", directory)),
        }
    }

    fn walk(directory: &'a [u8]) -> Self {
        Self {
            mode: "walk",
            arg: Some(("directory", directory)),
        }
    }

    fn iterate() -> Self {
        Self {
            mode: "iterate",
            arg: None,
        }
    }
}

fn tree_case(
    forest: &Forest,
    (comment, flag): (&'static str, &'static str),
    root: &Root,
    blobs: &[Sealed],
    query: Query<'_>,
    expect: &'static str,
    outputs: Vec<(&'static str, Input)>,
) -> TestCase {
    let Query { mode, arg } = query;
    let mut inputs = vec![
        ("kek", Input::bytes(&forest.kek)),
        ("vaultId", Input::bytes(&forest.vault)),
        ("rootBlobId", Input::bytes(&root.id)),
        ("rootBlobHash", Input::bytes(&root.hash)),
        ("rootEpoch", Input::Int(i64::from(root.epoch))),
        (
            "rootLevel",
            Input::Int(int(usize::try_from(root.level).expect("small"))),
        ),
        ("rootCount", Input::text(&root.count)),
        (
            "blobIds",
            Input::Bytes(blobs.iter().flat_map(|s| s.id).collect()),
        ),
        (
            "blobLens",
            Input::Ints(blobs.iter().map(|s| int(s.bytes.len())).collect()),
        ),
        (
            "blobs",
            Input::Bytes(blobs.iter().flat_map(|s| s.bytes.clone()).collect()),
        ),
        ("mode", Input::text(mode)),
    ];
    if let Some((name, value)) = arg {
        inputs.push((name, Input::bytes(value)));
    }
    let case = TestCase::new(comment, &[flag], expect, inputs);
    if expect == "Ok" {
        case.with_outputs(outputs)
    } else {
        case
    }
}

fn text_lines(lines: &[String]) -> Input {
    Input::Text(lines.join("\n"))
}

/// The prefix every path below `directory` starts with.
fn prefix(directory: &str) -> String {
    if directory.is_empty() {
        String::new()
    } else {
        format!("{directory}/")
    }
}

/// Every path below `directory`, in byte order.
fn model_walk(all: &[E], directory: &str) -> Vec<String> {
    let prefix = prefix(directory);
    let mut paths: Vec<String> = all
        .iter()
        .map(|e| String::from_utf8(e.path.clone()).expect("text"))
        .filter(|p| p.starts_with(&prefix) && p.len() > prefix.len())
        .collect();
    paths.sort();
    paths
}

/// The entries one component below `directory`, in byte order, as `E path`.
fn model_children(all: &[E], directory: &str) -> Vec<String> {
    let prefix = prefix(directory);
    model_walk(all, directory)
        .into_iter()
        .filter(|p| !p[prefix.len()..].contains('/'))
        .map(|p| format!("E {p}"))
        .collect()
}

fn found(all: &[E], path: &str) -> Vec<(&'static str, Input)> {
    match all.iter().find(|e| e.path == path.as_bytes()) {
        Some(entry) => vec![
            ("found", Input::Int(1)),
            ("kind", Input::Int(i64::from(entry.kind))),
        ],
        None => vec![("found", Input::Int(0))],
    }
}

fn standard() -> Vec<E> {
    vec![
        de("a"),
        fe("a-b", 1),
        fe("a.txt", 2),
        de("a/b"),
        fe("a/b-x", 3),
        fe("a/b/c", 4),
        fe("a/c", 5),
        fe("a0", 6),
        le("b", "../a"),
        de("e"),
    ]
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
pub(crate) fn tree_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut forest = Forest::labelled(seed, "index-tree");
    let mut tests = Vec::new();
    let all = standard();
    // Three leaves under a root of level 1: the children of `a` start in the second.
    let (l1, l2, l3) = (
        leaf(&mut forest, &all[..3]),
        leaf(&mut forest, &all[3..6]),
        leaf(&mut forest, &all[6..]),
    );
    let top = inner(
        &mut forest,
        1,
        &[l1.child(), l2.child(), l3.child()],
        &l1.first_key,
        10,
    );
    let blobs = [l1.clone(), l2.clone(), l3.clone(), top.clone()];
    let root = Root::of(&top, 1);
    let get =
        |tests: &mut Vec<TestCase>, forest: &Forest, comment, flag, path: &str, expect, outputs| {
            tests.push(tree_case(
                forest,
                (comment, flag),
                &root,
                &blobs,
                Query::get(path.as_bytes()),
                expect,
                outputs,
            ));
        };
    for (path, comment) in [
        ("a", "a directory"),
        ("a-b", "a file whose name sorts before the slash"),
        ("a.txt", "a file whose name sorts before the slash too"),
        ("a/b", "a directory in the second leaf"),
        ("a/b-x", "a name between a/b and what lies below it"),
        ("a/b/c", "a file below it"),
        ("a0", "a file whose name sorts after the slash"),
        ("b", "a symlink"),
        ("e", "the last entry"),
    ] {
        get(
            &mut tests,
            &forest,
            comment,
            "Lookup",
            path,
            "Ok",
            found(&all, path),
        );
    }
    for (path, comment) in [
        ("a/d", "a name between two entries"),
        ("a/b/d", "a name below a file's sibling"),
        ("A", "a name before every entry"),
        ("zz", "a name after every entry"),
        ("a-", "a prefix of an entry that is not an entry"),
        ("a/b/c/d", "a name below a leaf entry"),
    ] {
        get(
            &mut tests,
            &forest,
            comment,
            "NotFound",
            path,
            "Ok",
            found(&all, path),
        );
    }
    for (path, comment) in [
        (&b""[..], "a lookup of the empty path"),
        (b"a//b", "a lookup of a path with an empty component"),
        (b"/a", "a lookup of an absolute path"),
        (b"a/", "a lookup of a path with a trailing slash"),
        (b"a/../b", "a lookup of a path with a dot-dot"),
        (b"a\0", "a lookup of a path with a NUL"),
        (&[b'a'; 256], "a lookup of a component of 256 bytes"),
        (&long_path(4097), "a lookup of a path of 4,097 bytes"),
    ] {
        tests.push(tree_case(
            &forest,
            (comment, "BadLookup"),
            &root,
            &blobs,
            Query::get(path),
            "Path",
            Vec::new(),
        ));
    }
    tests.push(tree_case(
        &forest,
        (
            "a lookup of a path of 4,096 bytes finds nothing",
            "BadLookup",
        ),
        &root,
        &blobs,
        Query::get(&long_path(4096)),
        "Ok",
        vec![("found", Input::Int(0))],
    ));
    for directory in ["", "a", "a/b", "a/c", "a-b", "e", "zz", "a/b/c"] {
        tests.push(tree_case(
            &forest,
            ("the direct children of a directory", "ByteOrder"),
            &root,
            &blobs,
            Query::children(directory.as_bytes()),
            "Ok",
            vec![("children", text_lines(&model_children(&all, directory)))],
        ));
    }
    for directory in ["", "a", "a/b", "b", "a0"] {
        tests.push(tree_case(
            &forest,
            ("everything below a directory", "ByteOrder"),
            &root,
            &blobs,
            Query::walk(directory.as_bytes()),
            "Ok",
            vec![("paths", text_lines(&model_walk(&all, directory)))],
        ));
    }
    tests.push(tree_case(
        &forest,
        ("every path in order", "ByteOrder"),
        &root,
        &blobs,
        Query::iterate(),
        "Ok",
        vec![("paths", text_lines(&model_walk(&all, "")))],
    ));
    for query in [
        Query::children(b"a//b"),
        Query::walk(b"/a"),
        Query::children(b"a/"),
        Query::walk(b"a/.."),
    ] {
        tests.push(tree_case(
            &forest,
            ("a listing of a bad directory path", "BadLookup"),
            &root,
            &blobs,
            query,
            "Path",
            Vec::new(),
        ));
    }

    // Shapes: a tree of one leaf, an empty tree, and parents that are not entries.
    let one = leaf(&mut forest, &all);
    tests.push(tree_case(
        &forest,
        ("a tree of one leaf, every path in order", "TreeShape"),
        &Root::of(&one, 0),
        std::slice::from_ref(&one),
        Query::iterate(),
        "Ok",
        vec![("paths", text_lines(&model_walk(&all, "")))],
    ));
    let empty = forest.seal_as(&leaf_cbor(&[]), 3, 2, &[], 0);
    for query in [Query::iterate(), Query::get(b"a"), Query::children(b"")] {
        let outputs = match query.mode {
            "get" => vec![("found", Input::Int(0))],
            "children" => vec![("children", text_lines(&[]))],
            _ => vec![("paths", text_lines(&[]))],
        };
        tests.push(tree_case(
            &forest,
            ("an empty index", "TreeShape"),
            &Root::of(&empty, 0),
            std::slice::from_ref(&empty),
            query,
            "Ok",
            outputs,
        ));
    }
    let orphans = vec![fe("x-1", 1), fe("x/k", 2), fe("x/y/w", 3), fe("x/y/z", 4)];
    let orphan_leaf = leaf(&mut forest, &orphans);
    let orphan_root = Root::of(&orphan_leaf, 0);
    for (directory, lines) in [
        ("", vec!["E x-1", "I x"]),
        ("x", vec!["E x/k", "I x/y"]),
        ("x/y", vec!["E x/y/w", "E x/y/z"]),
    ] {
        let lines: Vec<String> = lines.into_iter().map(str::to_owned).collect();
        tests.push(tree_case(
            &forest,
            (
                "a directory with entries below it and none of its own is listed as implied",
                "ImpliedParent",
            ),
            &orphan_root,
            std::slice::from_ref(&orphan_leaf),
            Query::children(directory.as_bytes()),
            "Ok",
            vec![("children", text_lines(&lines))],
        ));
    }
    tests.push(tree_case(
        &forest,
        (
            "a walk below a directory that has no entry",
            "ImpliedParent",
        ),
        &orphan_root,
        std::slice::from_ref(&orphan_leaf),
        Query::walk(b"x"),
        "Ok",
        vec![("paths", text_lines(&model_walk(&orphans, "x")))],
    ));
    let under_file = vec![fe("f", 1), fe("f/g", 2)];
    let under_leaf = leaf(&mut forest, &under_file);
    tests.push(tree_case(
        &forest,
        ("a file with an entry below it is read", "ImpliedParent"),
        &Root::of(&under_leaf, 0),
        std::slice::from_ref(&under_leaf),
        Query::walk(b"f"),
        "Ok",
        vec![("paths", text_lines(&["f/g".to_owned()]))],
    ));

    // An entry removed: the second leaf lacks "a/b-x" but its parent still counts 3.
    let thin = leaf(&mut forest, &[all[3].clone(), all[5].clone()]);
    let dropped_top = inner(
        &mut forest,
        1,
        &[l1.child(), thin.child_with(&thin.first_key, 3), l3.child()],
        &l1.first_key,
        10,
    );
    let dropped = [l1.clone(), thin.clone(), l3.clone(), dropped_top.clone()];
    let dropped_root = Root::of(&dropped_top, 1);
    let flag = "EntryRemoved";
    for path in ["a/b-x", "a/b/c", "a/b0"] {
        tests.push(tree_case(
            &forest,
            ("a lookup in a leaf that lost an entry is not a miss", flag),
            &dropped_root,
            &dropped,
            Query::get(path.as_bytes()),
            "Merkle",
            Vec::new(),
        ));
    }
    tests.push(tree_case(
        &forest,
        ("a lookup in a leaf that is intact still answers", flag),
        &dropped_root,
        &dropped,
        Query::get(b"a0"),
        "Ok",
        found(&all, "a0"),
    ));
    tests.push(tree_case(
        &forest,
        ("a walk over a leaf that lost an entry", flag),
        &dropped_root,
        &dropped,
        Query::walk(b""),
        "Merkle",
        Vec::new(),
    ));
    tests.push(tree_case(
        &forest,
        (
            "a listing of a directory held in a leaf that lost an entry",
            flag,
        ),
        &dropped_root,
        &dropped,
        Query::children(b"a"),
        "Merkle",
        Vec::new(),
    ));
    tests.push(tree_case(
        &forest,
        ("every path in order over a leaf that lost an entry", flag),
        &dropped_root,
        &dropped,
        Query::iterate(),
        "Merkle",
        Vec::new(),
    ));
    let short = leaf(&mut forest, &all[..2]);
    tests.push(tree_case(
        &forest,
        ("a root leaf that lost an entry the root still counts", flag),
        &Root {
            count: "3".to_owned(),
            ..Root::of(&short, 0)
        },
        std::slice::from_ref(&short),
        Query::get(b"a.txt"),
        "Merkle",
        Vec::new(),
    ));
    // A whole leaf removed from the parent, whose count is cut by the same amount: the total no longer matches the root.
    let two = inner(&mut forest, 1, &[l1.child(), l3.child()], &l1.first_key, 7);
    tests.push(tree_case(
        &forest,
        (
            "a leaf removed from its parent while the root keeps its count",
            flag,
        ),
        &Root {
            count: "10".to_owned(),
            ..Root::of(&two, 1)
        },
        &[l1.clone(), l3.clone(), two.clone()],
        Query::iterate(),
        "Merkle",
        Vec::new(),
    ));

    // A path pointed at another object: the sealed leaf is another one, under the old ID.
    let forged = leaf(
        &mut forest,
        &[all[3].clone(), fe("a/b-x", 99), all[5].clone()],
    );
    let swapped = Sealed {
        bytes: forged.bytes.clone(),
        ..l2.clone()
    };
    let swapped_blobs = [l1.clone(), swapped, l3.clone(), top.clone()];
    let flag = "PointedElsewhere";
    for path in ["a/b-x", "a/b"] {
        tests.push(tree_case(
            &forest,
            (
                "a leaf swapped for one that points a path at another object",
                flag,
            ),
            &root,
            &swapped_blobs,
            Query::get(path.as_bytes()),
            "Binding",
            Vec::new(),
        ));
    }
    tests.push(tree_case(
        &forest,
        ("a walk over the swapped leaf", flag),
        &root,
        &swapped_blobs,
        Query::walk(b"a"),
        "Binding",
        Vec::new(),
    ));
    let swapped_root = Sealed {
        bytes: forged.bytes.clone(),
        ..top.clone()
    };
    tests.push(tree_case(
        &forest,
        ("a root node swapped", flag),
        &root,
        &[l1.clone(), l2.clone(), l3.clone(), swapped_root],
        Query::iterate(),
        "Binding",
        Vec::new(),
    ));
    let mut flipped = l2.clone();
    flipped.bytes[30] ^= 1;
    tests.push(tree_case(
        &forest,
        ("a leaf with one flipped byte", flag),
        &root,
        &[l1.clone(), flipped, l3.clone(), top.clone()],
        Query::get(b"a/b/c"),
        "Binding",
        Vec::new(),
    ));

    // The first key of a child is a path, and is checked as one.
    let flag = "BadFirstKey";
    for (bad, comment) in [
        (
            &b"a//b"[..],
            "a child whose first key has an empty component",
        ),
        (b"", "a child whose first key is empty"),
        (b"/a", "a child whose first key is absolute"),
        (b"a/..", "a child whose first key has a dot-dot"),
        (&long_path(4097), "a child whose first key is 4,097 bytes"),
    ] {
        let spec = map(&[(-1, bstr(bad)), (-2, l1.reference(Some(2))), (-3, uint(3))]);
        let broken = inner(&mut forest, 1, &[spec], bad, 3);
        let root = Root::of(&broken, 1);
        tests.push(tree_case(
            &forest,
            (comment, flag),
            &root,
            &[l1.clone(), broken.clone()],
            Query::get(b"a"),
            "Path",
            Vec::new(),
        ));
    }
    let deep = long_path(4096);
    let deep_leaf = leaf(
        &mut forest,
        &[de(std::str::from_utf8(&deep).expect("text")), fe("zzz", 1)],
    );
    let deep_top = inner(&mut forest, 1, &[deep_leaf.child()], &deep, 2);
    tests.push(tree_case(
        &forest,
        (
            "a child whose first key is 4,096 bytes and a path of that length",
            flag,
        ),
        &Root::of(&deep_top, 1),
        &[deep_leaf.clone(), deep_top.clone()],
        Query::get(&deep),
        "Ok",
        vec![("found", Input::Int(1)), ("kind", Input::Int(2))],
    ));
    let bad_leaf = forest.seal_as(&leaf_cbor(&[map(&dir_fields(b"a//b"))]), 3, 2, b"a//b", 1);
    tests.push(tree_case(
        &forest,
        ("a leaf entry with a bad path is read as one", flag),
        &Root::of(&bad_leaf, 0),
        std::slice::from_ref(&bad_leaf),
        Query::get(b"a"),
        "Path",
        Vec::new(),
    ));

    // The checks of the tree itself, with paths for keys.
    let flag = "TreeChecks";
    let unordered = inner(&mut forest, 1, &[l2.child(), l1.child()], &l2.first_key, 6);
    tests.push(tree_case(
        &forest,
        ("children whose first keys decrease", flag),
        &Root::of(&unordered, 1),
        &[l1.clone(), l2.clone(), unordered.clone()],
        Query::iterate(),
        "Merkle",
        Vec::new(),
    ));
    let wrong_first = inner(
        &mut forest,
        1,
        &[l1.child_with(b"a-b", 3), l2.child(), l3.child()],
        b"a-b",
        10,
    );
    tests.push(tree_case(
        &forest,
        ("a first key that is not the child's first path", flag),
        &Root::of(&wrong_first, 1),
        &[l1.clone(), l2.clone(), l3.clone(), wrong_first.clone()],
        Query::get(b"a"),
        "Merkle",
        Vec::new(),
    ));
    let wrong_level = Root::of(&top, 2);
    tests.push(tree_case(
        &forest,
        ("a root that claims a level above its node's", flag),
        &wrong_level,
        &blobs,
        Query::iterate(),
        "Merkle",
        Vec::new(),
    ));
    let bad_count = Root {
        count: "11".to_owned(),
        ..Root::of(&top, 1)
    };
    tests.push(tree_case(
        &forest,
        ("a root that counts one more than its tree", flag),
        &bad_count,
        &blobs,
        Query::get(b"a"),
        "Merkle",
        Vec::new(),
    ));
    tests.push(tree_case(
        &forest,
        ("a root of level 16", flag),
        &Root::of(&top, 16),
        &blobs,
        Query::iterate(),
        "Limit",
        Vec::new(),
    ));
    // A chain of 16 nodes, one child each, the deepest tree there is: a root of level 15.
    let only = fe("a", 9);
    let mut chain = vec![leaf(&mut forest, std::slice::from_ref(&only))];
    for level in 1..=15u64 {
        let below = chain.last().expect("a node").clone();
        chain.push(inner(&mut forest, level, &[below.child()], b"a", 1));
    }
    let deepest = Root::of(chain.last().expect("a node"), 15);
    tests.push(tree_case(
        &forest,
        ("a tree of 16 levels, a root of level 15", "TreeDepth"),
        &deepest,
        &chain,
        Query::get(b"a"),
        "Ok",
        found(std::slice::from_ref(&only), "a"),
    ));
    tests.push(tree_case(
        &forest,
        (
            "a tree of 16 levels that says its root is level 16",
            "TreeDepth",
        ),
        &Root::of(chain.last().expect("a node"), 16),
        &chain,
        Query::get(b"a"),
        "Limit",
        Vec::new(),
    ));
    let missing = [l1.clone(), l3.clone(), top.clone()];
    tests.push(tree_case(
        &forest,
        ("a lookup that does not need the missing leaf", flag),
        &root,
        &missing,
        Query::get(b"e"),
        "Ok",
        found(&all, "e"),
    ));
    tests.push(tree_case(
        &forest,
        ("a root of an epoch the reader holds no key for", flag),
        &Root {
            epoch: 5,
            ..Root::of(&top, 1)
        },
        &blobs,
        Query::iterate(),
        "MissingKey",
        Vec::new(),
    ));
    tests.push(tree_case(
        &forest,
        ("a root reference without an epoch", flag),
        &Root {
            epoch: 0,
            ..Root::of(&top, 1)
        },
        &blobs,
        Query::iterate(),
        "Schema",
        Vec::new(),
    ));
    tests
}

// ----------------------------------------------------------------------------------------------
// Entry against manifest

struct Pair {
    object: u8,
    dek: u8,
    version: i64,
    class: i64,
    blob: u8,
    hash: u8,
}

const SAME: Pair = Pair {
    object: 3,
    dek: 4,
    version: 2,
    class: 1,
    blob: 5,
    hash: 6,
};

fn manifest_case(
    comment: &'static str,
    flag: &'static str,
    manifest: &Pair,
    expect: &'static str,
) -> TestCase {
    TestCase::new(
        comment,
        &[flag],
        expect,
        vec![
            ("entryObjectId", Input::bytes(&[SAME.object; 16])),
            ("entryVersion", Input::Int(SAME.version)),
            ("entryDekId", Input::bytes(&[SAME.dek; 16])),
            ("entryClass", Input::Int(SAME.class)),
            ("entryBlobId", Input::bytes(&[SAME.blob; 32])),
            ("entryBlobHash", Input::bytes(&[SAME.hash; 32])),
            ("manifestObjectId", Input::bytes(&[manifest.object; 16])),
            ("manifestVersion", Input::Int(manifest.version)),
            ("manifestDekId", Input::bytes(&[manifest.dek; 16])),
            ("manifestClass", Input::Int(manifest.class)),
            ("manifestBlobId", Input::bytes(&[manifest.blob; 32])),
            ("manifestBlobHash", Input::bytes(&[manifest.hash; 32])),
        ],
    )
}

pub(crate) fn manifest_tests() -> Vec<TestCase> {
    let same = || Pair { ..SAME };
    vec![
        manifest_case(
            "an entry that agrees with its manifest",
            "ManifestCheck",
            &same(),
            "Ok",
        ),
        manifest_case(
            "another object",
            "ManifestCheck",
            &Pair {
                object: 9,
                ..same()
            },
            "Binding",
        ),
        manifest_case(
            "another DEK",
            "ManifestCheck",
            &Pair { dek: 9, ..same() },
            "Binding",
        ),
        manifest_case(
            "the next version",
            "ManifestCheck",
            &Pair {
                version: SAME.version + 1,
                ..same()
            },
            "Binding",
        ),
        manifest_case(
            "the previous version",
            "ManifestCheck",
            &Pair {
                version: SAME.version - 1,
                ..same()
            },
            "Binding",
        ),
        manifest_case(
            "another class",
            "ManifestCheck",
            &Pair { class: 0, ..same() },
            "Binding",
        ),
        manifest_case(
            "a manifest read from another blob",
            "ManifestCheck",
            &Pair { blob: 9, ..same() },
            "Binding",
        ),
        manifest_case(
            "a manifest whose sealed bytes hash to another value",
            "ManifestCheck",
            &Pair { hash: 9, ..same() },
            "Binding",
        ),
        manifest_case(
            "everything differs",
            "ManifestCheck",
            &Pair {
                object: 9,
                dek: 9,
                version: 9,
                class: 0,
                blob: 9,
                hash: 9,
            },
            "Binding",
        ),
    ]
}

#[allow(clippy::too_many_lines, reason = "one table of notes")]
pub(crate) fn index_notes() -> Vec<(&'static str, &'static [&'static str], &'static str)> {
    vec![
        (
            "UnknownCap",
            &["FS-20", "FS-11", "T-39"],
            "the unknown keys 0 to 4,095 of an entry take at most 1,024 bytes, the same on read and write, so an entry that reads is written back; the check comes first, since these keys sort before the known ones",
        ),
        (
            "LargestEntry",
            &["FS-73", "FS-11", "T-39"],
            "the largest valid entry of the index, which a node must hold twice over",
        ),
        (
            "NodeSize",
            &["FS-11", "FS-72", "T-39"],
            "a node of at most 2,097,152 bytes: the size is decided from the length, before the node is read",
        ),
        (
            "SplitNatural",
            &["FS-72", "FS-11", "FS-95", "M-50", "T-98"],
            "a node ends after a candidate item (a keyed word with its leading bits zero) that comes at least the minimum of items after the last candidate: the cuts depend on the keys alone, never on the values or sizes, and the same content gives the same nodes",
        ),
        (
            "SplitMinItems",
            &["FS-72", "FS-11", "FS-95", "M-50", "T-98"],
            "a natural cut needs the minimum of items since the last candidate, so every node it closes holds at least that many and each level shrinks by that factor whatever the keys are; a key with a candidate at every item cuts at the bounds only",
        ),
        (
            "SplitGap",
            &["FS-72", "FS-11", "FS-95", "M-50", "T-98"],
            "the count of items runs from the last candidate and not from the last cut, so a cut is decided by the items around it and an edit moves only the cuts near it",
        ),
        (
            "SplitMixed",
            &["FS-72", "FS-11", "FS-95", "M-50", "T-98"],
            "a forced cut (the count or the size bound) and a natural cut in one level: a forced cut does not reset the count of items since the last candidate, so each natural cut is still decided by the items around it, and a node ends at whichever comes first",
        ),
        (
            "SplitByCount",
            &["FS-72", "FS-11", "T-86"],
            "with no natural cut a node takes the next entry unless it would pass 4,096 entries (a forced cut): the last node takes the remainder",
        ),
        (
            "SplitBySize",
            &["FS-72", "FS-11", "T-39", "T-86"],
            "a node also stops before it would pass the size bound (a forced cut), so valid entries of any size can always be written",
        ),
        (
            "SplitExact",
            &["FS-72", "FS-11", "T-86"],
            "the size counts the array head that grows with the number of items: a node of exactly the bound holds, one byte less splits",
        ),
        (
            "SplitLimit",
            &["FS-11", "T-39"],
            "an entry that does not fit a node alone is Limit",
        ),
        (
            "Entry",
            &["FS-73", "M-40", "T-86"],
            "a leaf entry of each kind reads as the table of FS-73 says",
        ),
        (
            "SymlinkData",
            &["FS-73", "T-09"],
            "a symlink target is stored bytes of at most 4,096: no rule of FS-71 applies, and it is never followed",
        ),
        (
            "SymlinkLimit",
            &["FS-73", "T-39"],
            "a symlink target of at most 4,096 bytes",
        ),
        (
            "PathLimit",
            &["FS-71", "T-83"],
            "the limits of a path hold in an entry, at the value and one above",
        ),
        (
            "PathRule",
            &["FS-71", "T-83"],
            "the path rules hold wherever an entry is read",
        ),
        (
            "Presence",
            &["FS-73", "FS-10", "M-40"],
            "a field is present exactly for the kinds that have it, and never null",
        ),
        (
            "Ranges",
            &["FS-73", "FS-10", "T-39"],
            "types, sizes and ranges of every field",
        ),
        (
            "ZeroValues",
            &["FS-03", "FS-04", "FS-73", "M-40"],
            "an all-zero ID or hash and a counter of 0 are refused",
        ),
        (
            "UnknownKeys",
            &["FS-20", "FS-09", "FS-22", "T-83"],
            "an unknown critical key is refused; any other unknown key is ignored",
        ),
        (
            "UnknownCopy",
            &["FS-20", "FS-22", "M-40", "T-86"],
            "an entry that is rewritten keeps the unknown keys 0 to 4,095 as they were and drops the rest, so a writer that does not know a key does not erase authenticated data",
        ),
        (
            "TreeDepth",
            &["FS-11", "FS-72", "T-39"],
            "a tree of 16 levels is read, one that says it has more is refused before a node is fetched",
        ),
        (
            "RootRule",
            &["FS-72", "FS-11", "M-40", "T-86"],
            "the index field of the signed root: a reference to a tree node with its epoch, a level of at most 15 and the number of entries",
        ),
        (
            "RootLimit",
            &["FS-11", "FS-72", "T-39"],
            "a root's level is at most 15: 16 levels of nodes are the most a tree has",
        ),
        (
            "NodeFanout",
            &["FS-11", "FS-72", "T-39"],
            "a node holds at most 4,096 entries or children, decided from the head of its array",
        ),
        (
            "Precedence",
            &["FS-93", "T-39"],
            "the first key in key order that breaks a rule decides the error",
        ),
        (
            "Encoding",
            &["FS-08", "FS-93", "T-83"],
            "the encoding of the document is checked before any rule of the entry",
        ),
        (
            "NodeOrder",
            &["FS-72", "M-40", "T-86"],
            "paths in a leaf strictly increase as bytes, so the dash and dot names come before the slash names",
        ),
        (
            "NodePath",
            &["FS-71", "FS-72", "T-83"],
            "a path in a leaf is checked as it is read, in item order",
        ),
        (
            "NodeFirstKey",
            &["FS-71", "FS-72", "T-83"],
            "a child's first key is a path and is checked as one, before the rest of the child",
        ),
        (
            "Lookup",
            &["FS-72", "M-40", "T-86"],
            "a lookup finds the entry through checked nodes",
        ),
        (
            "NotFound",
            &["FS-72", "M-40", "T-86"],
            "a path that is not in the index is an ordinary result, proven by a checked leaf",
        ),
        (
            "BadLookup",
            &["FS-71", "T-83"],
            "a path that breaks FS-71 is refused when it is looked up or listed",
        ),
        (
            "ByteOrder",
            &["FS-72", "T-86"],
            "listings and walks are right where byte order puts other names between a directory and its children",
        ),
        (
            "TreeShape",
            &["FS-72", "M-40"],
            "a tree of one leaf, an empty one and the same listings over them",
        ),
        (
            "ImpliedParent",
            &["FS-73", "T-86"],
            "format 0 does not say a parent must exist: a reader shows what lies below a directory that has no entry and tolerates a file with entries below it",
        ),
        (
            "EntryRemoved",
            &["FS-72", "M-40", "T-86"],
            "a dropped entry changes a count, so a lookup of it is an error and never a miss",
        ),
        (
            "PointedElsewhere",
            &["FS-72", "FS-58", "M-40", "T-86"],
            "a node swapped for one that points a path at another object changes a signed hash",
        ),
        (
            "BadFirstKey",
            &["FS-71", "FS-72", "T-83"],
            "a path that is only a child's first key is checked as a path",
        ),
        (
            "TreeChecks",
            &["FS-72", "FS-11", "M-40", "T-86"],
            "levels, counts, first keys, key order, depth, epochs and missing nodes",
        ),
        (
            "ManifestCheck",
            &["FS-65", "FS-73", "M-40", "T-86"],
            "a file entry agrees with its opened manifest in object, DEK, version, class, blob ID and blob hash",
        ),
    ]
}

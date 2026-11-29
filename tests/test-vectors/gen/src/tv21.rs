//! TV-21: the path index (format spec 12, FS-70 to FS-73).
//!
//! Six groups. `Path` holds the path rules of FS-71: a short path is `path` in hex, a long one
//! is `pathPattern` repeated to `pathLength` bytes, and the expected result comes from reading
//! FS-71 once more here, as a rule per component, never from `crypthix-core`. `EntryParse` is
//! the leaf entry of FS-73 (`cbor`, with the `kind`, `path` and `target` it must read as).
//! `NodeParse` is one index node on its own (the `kind` is `index`). `IndexTree` is a tree of
//! sealed index nodes read from the root reference down, by lookup (`get`), listing of a
//! directory's children (`children`), walk of everything below a directory (`walk`) or
//! iteration of all (`iterate`); the sealing, the CBOR and the expected listings are this
//! crate's own, with the model of a sorted map for the listings. `ManifestCheck` is the check
//! of a file entry against its opened manifest (FS-65, FS-73). `RootParse` is the `index` field of
//! the signed vault root (14.1): `{-1 ref, -2 level, -3 leaf_count}`.

use crate::test_case::{Input, TestCase};
use crate::tv10::Forest;
use crate::tv21_index::{
    entry_tests, index_notes, manifest_tests, node_tests, root_tests, tree_tests,
};
use crate::vector_set::VectorSet;

fn seed() -> [u8; 32] {
    *blake3::hash(b"crypthix-vector-gen TV-21").as_bytes()
}

fn case(comment: &'static str, flags: &[&'static str], path: &[u8], ok: bool) -> TestCase {
    let expect = if ok { "Ok" } else { "Path" };
    TestCase::new(comment, flags, expect, vec![("path", Input::bytes(path))])
}

/// A path of `n` components of `len` bytes each, joined by `/`.
fn components(n: usize, len: usize) -> Vec<u8> {
    vec![vec![b'a'; len]; n].join(&b'/')
}

/// A long path as a pattern repeated to a length.
fn long(comment: &'static str, flags: &[&'static str], path: &[u8], ok: bool) -> TestCase {
    // The pattern is the shortest period of the path, so the file stays small.
    let period = (1..=path.len())
        .find(|p| path.iter().enumerate().all(|(i, b)| *b == path[i % p]))
        .expect("a path is its own period");
    let expect = if ok { "Ok" } else { "Path" };
    TestCase::new(
        comment,
        flags,
        expect,
        vec![
            ("pathPattern", Input::bytes(&path[..period])),
            (
                "pathLength",
                Input::Int(i64::try_from(path.len()).expect("small")),
            ),
        ],
    )
}

fn tests() -> Vec<TestCase> {
    // 16 components of 250 bytes and one of 80, with 16 slashes: 4,096 bytes.
    let mut longest = components(16, 250);
    longest.push(b'/');
    longest.extend_from_slice(&[b'b'; 80]);
    assert_eq!(longest.len(), 4096);
    let mut one_over = longest.clone();
    one_over.push(b'b');
    // Three-byte characters: 85 of them are 255 bytes, so the limit counts bytes.
    let euro = "€".repeat(85).into_bytes();
    let mut euro_over = euro.clone();
    euro_over.push(b'x');
    // Every byte but NUL and '/' in three components, so a validator that refuses any other
    // byte (a control byte, 0x0b, 0x80, 0xff) fails here.
    let every_byte = [
        (0x01u8..=0x2e).collect::<Vec<u8>>(),
        (0x30..=0x7f).collect(),
        (0x80..=0xff).collect(),
    ]
    .join(&b'/');
    #[rustfmt::skip]
    let tests = vec![
        case("every byte except NUL and the slash, in three components", &["EveryByte", "BytesNotCharacters"], &every_byte, true),
        case("one component", &["Normal"], b"file.txt", true),
        case("nested components", &["Normal"], b"a/b/c.txt", true),
        case("a component of 255 bytes", &["ComponentLimit"], &components(1, 255), true),
        case("a component of 256 bytes", &["ComponentLimit"], &components(1, 256), false),
        case("255 and 256 bytes after another component", &["ComponentLimit"], &[&b"d/"[..], &components(1, 256)].concat(), false),
        case("85 three-byte characters are 255 bytes", &["ComponentLimit", "BytesNotCharacters"], &euro, true),
        case("255 bytes of characters and one more byte", &["ComponentLimit", "BytesNotCharacters"], &euro_over, false),
        long("a path of exactly 4,096 bytes", &["TotalLimit"], &longest, true),
        long("a path of 4,097 bytes", &["TotalLimit"], &one_over, false),
        case("an empty path", &["EmptyComponent"], b"", false),
        case("a lone slash", &["EmptyComponent", "Absolute"], b"/", false),
        case("an absolute path", &["EmptyComponent", "Absolute"], b"/etc/passwd", false),
        case("a trailing slash", &["EmptyComponent", "TrailingSlash"], b"a/b/", false),
        case("two slashes in a row", &["EmptyComponent"], b"a//b", false),
        case("a dot component", &["DotComponent"], b".", false),
        case("a dot in the middle", &["DotComponent"], b"a/./b", false),
        case("a dot at the end", &["DotComponent"], b"a/.", false),
        case("a dot-dot component", &["DotDotComponent"], b"..", false),
        case("a dot-dot that escapes", &["DotDotComponent"], b"../x", false),
        case("a dot-dot in the middle", &["DotDotComponent"], b"a/../b", false),
        case("a dot-dot at the end", &["DotDotComponent"], b"a/b/..", false),
        case("three dots are a name", &["NotDots"], b"...", true),
        case("a name that starts with two dots", &["NotDots"], b"..a/b..", true),
        case("a hidden file", &["NotDots"], b".hidden/.config", true),
        case("a NUL byte in a component", &["Nul"], b"a\0b", false),
        case("a NUL byte at the end", &["Nul"], b"a/b\0", false),
        case("a lone NUL byte", &["Nul"], b"\0", false),
        case("a backslash is an ordinary byte", &["OrdinaryBytes"], b"a\\b/c:d", true),
        case("control characters other than NUL are ordinary bytes", &["OrdinaryBytes"], b"a\x01\n\x7f/b\t", true),
        case("a bidirectional control character is an ordinary byte", &["OrdinaryBytes"], "a\u{202e}b".as_bytes(), true),
        case("bytes that are not UTF-8 are a valid path", &["OrdinaryBytes"], &[0xff, 0xfe, b'/', 0xc0, 0xaf], true),
        case("an overlong encoding of a dot is not a dot", &["OrdinaryBytes"], &[0xc0, 0xae], true),
        case("precomposed i with diaeresis", &["NoNormalisation"], "na\u{ef}ve".as_bytes(), true),
        case("decomposed i with diaeresis: another path", &["NoNormalisation"], "nai\u{308}ve".as_bytes(), true),
        case("a space is an ordinary byte", &["OrdinaryBytes"], b" a / b ", true),
        case("sixteen components of 255 bytes, 4,095 bytes in all", &["TotalLimit"], &components(16, 255), true),
    ];
    tests
}

#[allow(clippy::too_many_lines, reason = "one table of notes")]
fn notes() -> Vec<(&'static str, &'static [&'static str], &'static str)> {
    vec![
        (
            "SealedSize",
            &["FS-95", "FS-58", "FS-93", "T-39"],
            "a sealed node is checked in this order: its hash (Binding), its length against 2,097,152 plus the 72 bytes of a seal (Limit), then the seal (Decrypt)",
        ),
        ("Normal", &["FS-71", "M-37"], "a path that keeps every rule"),
        (
            "ComponentLimit",
            &["FS-71", "T-83"],
            "a component of at most 255 bytes",
        ),
        (
            "BytesNotCharacters",
            &["FS-71", "T-83"],
            "limits count bytes, not characters",
        ),
        (
            "EveryByte",
            &["FS-71", "T-83"],
            "no byte but NUL and the slash is refused: no normalisation or character filter is applied",
        ),
        (
            "TotalLimit",
            &["FS-71", "T-83"],
            "a path of at most 4,096 bytes",
        ),
        (
            "EmptyComponent",
            &["FS-71", "T-83"],
            "no empty component, which covers the empty path, a leading slash and a doubled slash",
        ),
        (
            "Absolute",
            &["FS-71", "T-83"],
            "paths are relative to the vault root",
        ),
        ("TrailingSlash", &["FS-71", "T-83"], "no trailing slash"),
        ("DotComponent", &["FS-71", "T-83"], "no `.` component"),
        ("DotDotComponent", &["FS-71", "T-83"], "no `..` component"),
        (
            "NotDots",
            &["FS-71", "T-83"],
            "names that only look like dot components are valid",
        ),
        ("Nul", &["FS-71", "T-83"], "no NUL byte anywhere"),
        (
            "OrdinaryBytes",
            &["FS-71", "T-83"],
            "every other byte is allowed: a path is bytes, never text",
        ),
        (
            "NoNormalisation",
            &["FS-71", "T-83"],
            "no Unicode normalisation: two byte strings are two paths",
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    let seed = seed();
    let mut notes = notes();
    notes.extend(index_notes());
    VectorSet {
        file: "tv-21-path-index.json",
        set: "TV-21",
        structure: "path-index",
        seed: Some(seed),
        extra: Vec::new(),
        notes,
        groups: vec![
            ("Path", tests()),
            ("EntryParse", entry_tests()),
            ("NodeParse", node_tests()),
            ("Split", crate::tv21_split::split_tests()),
            ("IndexTree", index_tree_tests(&seed)),
            ("ManifestCheck", manifest_tests()),
            ("RootParse", root_tests()),
        ],
    }
}

/// `IndexTree`: the trees of sealed nodes and the sealed-size cases of FS-95.
fn index_tree_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut tests = tree_tests(seed);
    let forest = Forest::labelled(seed, "index-sealed-size");
    tests.extend(crate::split::sealed_size_cases(
        &forest.kek,
        &forest.vault,
        None,
    ));
    tests
}

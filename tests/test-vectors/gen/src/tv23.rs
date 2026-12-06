//! TV-23: snapshots (format spec 10.4, 14.1 and 20, v0.53): the signed record of a snapshot
//! (file type 0x0C), a node of the snapshot tree (kind 0x07) and the set a root counts.
//!
//! Written from the spec: the CBOR writer, the preamble and the signature input of FS-13 of this
//! crate and `ed25519-dalek`, never the code of `crypthix-snapshot`. A `SnapshotRecord` test is a
//! whole record file with the key the verifier is given and what a read answers, in the order of
//! FS-93 (size, preamble, envelope, signer, signature, body, binding); a `SnapshotNode` test is a
//! node's CBOR at a level; a `SnapshotSet` test is the node and the count the root names for it.

use ed25519_dalek::{Signer, SigningKey};

use crate::cbor::{array, bstr, map, map_in_order, uint};
use crate::cx;
use crate::labels::full;
use crate::pre::Pre;
use crate::seed::{Seed, SeedTarget};
use crate::test_case::{Input, TestCase};
use crate::tv10::{child, inner_of, leaf_of};
use crate::vector_set::VectorSet;

const VAULT: [u8; 16] = [0x23; 16];
const DEVICE: [u8; 16] = [0x24; 16];
const SIGNER_SEED: [u8; 32] = [0x25; 32];
const OTHER_SEED: [u8; 32] = [0x26; 32];
const ROOT_HASH: [u8; 32] = [0x27; 32];
/// The most bytes a record file may have, and the most snapshots a set lists.
const FILE_LIMIT: usize = 4096;

fn public(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// `key_id = H(hash/key-id, public key)`.
fn key_id(seed: &[u8; 32]) -> [u8; 32] {
    cx::h(full("hash", "key-id"), &public(seed))
}

/// The signature input of FS-13: `u8 len(label) ‖ label ‖ ctx ‖ signer ‖ u64be(len) ‖ body`,
/// with the first 16 bytes of the preamble of a file of type `typ` as the context.
fn sign(seed: &[u8; 32], label: &str, typ: u8, body: &[u8]) -> [u8; 64] {
    let ctx = Pre {
        typ,
        body_len: 0,
        ..Pre::KEYRING
    }
    .bytes()[..16]
        .to_vec();
    let input = [
        cx::prefix(label),
        ctx,
        key_id(seed).to_vec(),
        (body.len() as u64).to_be_bytes().to_vec(),
        body.to_vec(),
    ]
    .concat();
    SigningKey::from_bytes(seed).sign(&input).to_bytes()
}

/// The fields of a record's body.
#[derive(Clone)]
struct Fields {
    vault: Vec<u8>,
    seq: u64,
    root_seq: u64,
    root_hash: Vec<u8>,
    created_at: u64,
    device: Vec<u8>,
    /// The origin code: 0 timer, 1 pin, 2 hand-made.
    origin: u64,
}

impl Fields {
    fn good() -> Self {
        Self {
            vault: VAULT.to_vec(),
            seq: 7,
            root_seq: 12,
            root_hash: ROOT_HASH.to_vec(),
            created_at: 1_700_000_000,
            device: DEVICE.to_vec(),
            origin: 0,
        }
    }

    fn entries(&self) -> Vec<(i64, Vec<u8>)> {
        vec![
            (-1, bstr(&self.vault)),
            (-2, uint(self.seq)),
            (-3, uint(self.root_seq)),
            (-4, bstr(&self.root_hash)),
            (-5, uint(self.created_at)),
            (-6, bstr(&self.device)),
            (-7, uint(self.origin)),
        ]
    }
}

/// How a record file is made wrong, besides its fields.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    FlipBody,
    FlipSignature,
    /// Signed under the manifest label.
    Label,
    /// Signed with the context of a root file (0x09).
    Context,
    /// Signed by another key under the certified key's ID.
    OtherKey,
    /// Signed by another key under its own ID, which the lookup does not know.
    Stranger,
    /// The lookup knows no key at all.
    NoLookup,
    TwoItems,
    FourItems,
    BodyNotBytes,
    Trailing,
    Short,
    Padded,
    Magic,
    Type(u8),
    Flags,
    /// A format version the reader does not know.
    Format,
    /// A suite other than the pinned one.
    Suite,
    /// A struct version the reader does not know.
    StructVersion,
}

/// A record: its fields, extra keys in the signed map, the map written in the given order, and
/// what is wrong with the file.
#[derive(Clone)]
struct Record {
    fields: Fields,
    extra: Vec<(i64, Vec<u8>)>,
    unsorted: bool,
    body: Option<Vec<u8>>,
    fault: Fault,
}

impl Record {
    fn good() -> Self {
        Self::of(Fields::good())
    }

    fn of(fields: Fields) -> Self {
        Self {
            fields,
            extra: Vec::new(),
            unsorted: false,
            body: None,
            fault: Fault::None,
        }
    }

    fn edit(edit: impl FnOnce(&mut Fields)) -> Self {
        let mut fields = Fields::good();
        edit(&mut fields);
        Self::of(fields)
    }

    fn faulty(fault: Fault) -> Self {
        let mut record = Self::good();
        record.fault = fault;
        record
    }

    /// The record file.
    fn file(&self) -> Vec<u8> {
        let mut entries = self.fields.entries();
        entries.extend(self.extra.clone());
        let body = match (&self.body, self.unsorted) {
            (Some(body), _) => body.clone(),
            (None, true) => {
                entries.reverse();
                map_in_order(&entries)
            }
            (None, false) => map(&entries),
        };
        let (seed, label, typ) = match self.fault {
            Fault::Label => (SIGNER_SEED, full("sig", "manifest"), 0x0C),
            Fault::Context => (SIGNER_SEED, full("sig", "snapshot"), 0x09),
            Fault::OtherKey | Fault::Stranger => (OTHER_SEED, full("sig", "snapshot"), 0x0C),
            _ => (SIGNER_SEED, full("sig", "snapshot"), 0x0C),
        };
        let mut signature = sign(&seed, label, typ, &body);
        if self.fault == Fault::FlipSignature {
            signature[40] ^= 1;
        }
        let mut shown = body.clone();
        if self.fault == Fault::FlipBody {
            let at = shown.len() - 3;
            shown[at] ^= 1;
        }
        let signer = if self.fault == Fault::OtherKey {
            key_id(&SIGNER_SEED)
        } else {
            key_id(&seed)
        };
        let first = if self.fault == Fault::BodyNotBytes {
            uint(5)
        } else {
            bstr(&shown)
        };
        let mut items = vec![first, bstr(&signer), bstr(&signature)];
        match self.fault {
            Fault::TwoItems => {
                items.pop();
            }
            Fault::FourItems => items.push(bstr(&[0])),
            _ => {}
        }
        let envelope = array(&items);
        let mut preamble = Pre {
            typ: if let Fault::Type(typ) = self.fault {
                typ
            } else {
                0x0C
            },
            body_len: u32::try_from(envelope.len()).expect("small"),
            flags: u16::from(self.fault == Fault::Flags),
            fmt: u16::from(self.fault == Fault::Format),
            suite: if self.fault == Fault::Suite { 2 } else { 1 },
            sv: if self.fault == Fault::StructVersion {
                2
            } else {
                1
            },
        }
        .bytes();
        if self.fault == Fault::Magic {
            preamble[0] ^= 1;
        }
        let mut file = [preamble, envelope].concat();
        match self.fault {
            Fault::Trailing => file.push(0),
            Fault::Short => {
                file.pop();
            }
            Fault::Padded => file.resize(FILE_LIMIT + 1, 0),
            _ => {}
        }
        file
    }
}

fn record_case(
    comment: &'static str,
    flags: &[&'static str],
    expect: &'static str,
    record: &Record,
) -> TestCase {
    record_case_for(comment, flags, expect, record, &VAULT, &DEVICE)
}

fn record_case_for(
    comment: &'static str,
    flags: &[&'static str],
    expect: &'static str,
    record: &Record,
    vault: &[u8; 16],
    device: &[u8; 16],
) -> TestCase {
    let lookup = if matches!(record.fault, Fault::Stranger | Fault::NoLookup) {
        "none"
    } else {
        "certified"
    };
    let case = TestCase::new(
        comment,
        flags,
        expect,
        vec![
            ("file", Input::Bytes(record.file())),
            ("vaultId", Input::bytes(vault)),
            ("signerKey", Input::Bytes(public(&SIGNER_SEED).to_vec())),
            ("deviceId", Input::bytes(device)),
            ("lookup", Input::text(lookup)),
        ],
    );
    if expect != "Ok" {
        return case;
    }
    let f = &record.fields;
    case.with_outputs(vec![
        ("seq", Input::Text(f.seq.to_string())),
        ("rootSeq", Input::Text(f.root_seq.to_string())),
        ("rootHash", Input::Bytes(f.root_hash.clone())),
        ("createdAt", Input::Text(f.created_at.to_string())),
        (
            "origin",
            Input::Int(i64::try_from(f.origin).expect("small")),
        ),
    ])
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn record_tests() -> Vec<TestCase> {
    let ok = |comment, flags: &[&'static str], record: &Record| {
        record_case(comment, flags, "Ok", record)
    };
    let with_extra = |key: i64| {
        let mut record = Record::good();
        record.extra.push((key, uint(1)));
        record
    };
    let body_of = |entries: Vec<(i64, Vec<u8>)>| {
        let mut record = Record::good();
        record.body = Some(map(&entries));
        record
    };
    let without = |key: i64| {
        body_of(
            Fields::good()
                .entries()
                .into_iter()
                .filter(|(k, _)| *k != key)
                .collect(),
        )
    };
    let retyped = |key: i64, value: Vec<u8>| {
        body_of(
            Fields::good()
                .entries()
                .into_iter()
                .map(|(k, v)| if k == key { (k, value.clone()) } else { (k, v) })
                .collect(),
        )
    };
    let mut tests = vec![
        ok("a snapshot", &["Valid"], &Record::good()),
        ok(
            "a pinned snapshot",
            &["Valid"],
            &Record::edit(|f| f.origin = 1),
        ),
        ok(
            "a snapshot made by hand",
            &["Valid"],
            &Record::edit(|f| f.origin = 2),
        ),
        ok(
            "the largest numbers, 2^64 - 1, and time 0",
            &["Valid"],
            &Record::edit(|f| {
                f.seq = u64::MAX;
                f.root_seq = u64::MAX;
                f.created_at = 0;
            }),
        ),
        ok(
            "an unknown non-critical key in the signed map",
            &["Critical"],
            &with_extra(9),
        ),
        record_case(
            "an unknown critical key in the signed map",
            &["Critical"],
            "UnknownCritical",
            &with_extra(-8),
        ),
        // The size, then the preamble, in the order of FS-07.
        record_case(
            "a file of 4,097 bytes",
            &["Size"],
            "Limit",
            &Record::faulty(Fault::Padded),
        ),
        record_case(
            "a wrong magic",
            &["Preamble"],
            "Magic",
            &Record::faulty(Fault::Magic),
        ),
        record_case(
            "a log segment's type, 0x0B",
            &["Preamble"],
            "NameMismatch",
            &Record::faulty(Fault::Type(0x0B)),
        ),
        record_case(
            "a root file's type, 0x09",
            &["Preamble"],
            "NameMismatch",
            &Record::faulty(Fault::Type(0x09)),
        ),
        record_case(
            "a format version the reader does not know",
            &["Preamble"],
            "UnsupportedFormat",
            &Record::faulty(Fault::Format),
        ),
        record_case(
            "a suite other than the pinned one",
            &["Preamble"],
            "UnsupportedSuite",
            &Record::faulty(Fault::Suite),
        ),
        record_case(
            "a struct version the reader does not know",
            &["Preamble"],
            "UnsupportedStruct",
            &Record::faulty(Fault::StructVersion),
        ),
        record_case(
            "non-zero flags",
            &["Preamble"],
            "Flags",
            &Record::faulty(Fault::Flags),
        ),
        record_case(
            "a byte too many after the body",
            &["Preamble"],
            "TrailingBytes",
            &Record::faulty(Fault::Trailing),
        ),
        record_case(
            "a file one byte short",
            &["Preamble"],
            "Truncated",
            &Record::faulty(Fault::Short),
        ),
        // The envelope.
        record_case(
            "an envelope of two items",
            &["Envelope"],
            "Schema",
            &Record::faulty(Fault::TwoItems),
        ),
        record_case(
            "an envelope of four items",
            &["Envelope"],
            "Schema",
            &Record::faulty(Fault::FourItems),
        ),
        record_case(
            "an envelope whose first item is a number",
            &["Envelope"],
            "Schema",
            &Record::faulty(Fault::BodyNotBytes),
        ),
        // The signer, then the signature on the raw body, before the body is read.
        record_case(
            "a signer the lookup does not know",
            &["Signer"],
            "CertChain",
            &Record::faulty(Fault::Stranger),
        ),
        record_case(
            "no certified key at all",
            &["Signer"],
            "CertChain",
            &Record::faulty(Fault::NoLookup),
        ),
        record_case(
            "a bit of the body changed",
            &["Signature"],
            "Signature",
            &Record::faulty(Fault::FlipBody),
        ),
        record_case(
            "a bit of the signature changed",
            &["Signature"],
            "Signature",
            &Record::faulty(Fault::FlipSignature),
        ),
        record_case(
            "signed under the manifest label",
            &["Signature", "Confusion"],
            "Signature",
            &Record::faulty(Fault::Label),
        ),
        record_case(
            "signed with the context of a root file",
            &["Signature", "Confusion"],
            "Signature",
            &Record::faulty(Fault::Context),
        ),
        record_case(
            "another key's signature under the certified key's ID",
            &["Signature"],
            "Signature",
            &Record::faulty(Fault::OtherKey),
        ),
    ];
    // A body that is signed, so that the signature passes and only the body is wrong.
    let mut unsorted = Record::good();
    unsorted.unsorted = true;
    tests.push(record_case(
        "a signed body whose keys are not in order",
        &["Body"],
        "NonCanonical",
        &unsorted,
    ));
    for (comment, key) in [
        ("a signed body with no vault", -1),
        ("a signed body with no sequence number", -2),
        ("a signed body with no root sequence number", -3),
        ("a signed body with no root hash", -4),
        ("a signed body with no time", -5),
        ("a signed body with no device", -6),
        ("a signed body with no origin", -7),
    ] {
        tests.push(record_case(comment, &["Body"], "Schema", &without(key)));
    }
    tests.extend([
        record_case(
            "an origin of 3",
            &["Body"],
            "Schema",
            &Record::edit(|f| f.origin = 3),
        ),
        record_case(
            "a vault ID of 15 bytes",
            &["Body"],
            "Schema",
            &Record::edit(|f| f.vault = vec![0x23; 15]),
        ),
        record_case(
            "a root hash of 31 bytes",
            &["Body"],
            "Schema",
            &Record::edit(|f| f.root_hash = vec![0x27; 31]),
        ),
        record_case(
            "a sequence number that is a byte string",
            &["Body"],
            "Schema",
            &retyped(-2, bstr(&[7])),
        ),
        record_case("a body that is an array", &["Body"], "Schema", &{
            let mut record = Record::good();
            record.body = Some(array(&[uint(1)]));
            record
        }),
        record_case(
            "sequence number 0",
            &["Body", "Zero"],
            "ZeroValue",
            &Record::edit(|f| f.seq = 0),
        ),
        record_case(
            "root sequence number 0",
            &["Body", "Zero"],
            "ZeroValue",
            &Record::edit(|f| f.root_seq = 0),
        ),
        record_case(
            "a root hash of zeros",
            &["Body", "Zero"],
            "ZeroValue",
            &Record::edit(|f| f.root_hash = vec![0; 32]),
        ),
        record_case(
            "a device of zeros",
            &["Body", "Zero"],
            "ZeroValue",
            &Record::edit(|f| f.device = vec![0; 16]),
        ),
        record_case(
            "a vault of zeros",
            &["Body", "Zero"],
            "ZeroValue",
            &Record::edit(|f| f.vault = vec![0; 16]),
        ),
        record_case_for(
            "a record of another vault",
            &["Binding"],
            "Binding",
            &Record::good(),
            &[0x99; 16],
            &DEVICE,
        ),
        record_case_for(
            "a record whose signer certifies another device",
            &["Binding"],
            "Binding",
            &Record::good(),
            &VAULT,
            &[0x98; 16],
        ),
    ]);
    tests
}

/// `[seq, record_hash, created_at, origin]`.
fn entry(seq: u64, hash: &[u8], created_at: u64, origin: u64) -> Vec<u8> {
    array(&[uint(seq), bstr(hash), uint(created_at), uint(origin)])
}

fn good_entry(seq: u64) -> Vec<u8> {
    let byte = u8::try_from(seq % 250).expect("small") + 1;
    entry(
        seq,
        &[byte; 32],
        1_700_000_000 + seq,
        u64::from(seq.is_multiple_of(5)),
    )
}

fn node_case(
    comment: &'static str,
    expect: &'static str,
    level: u64,
    cbor: Vec<u8>,
    count: Option<usize>,
) -> TestCase {
    let case = TestCase::new(
        comment,
        &["Node"],
        expect,
        vec![
            ("level", Input::Int(i64::try_from(level).expect("small"))),
            ("cbor", Input::Bytes(cbor)),
        ],
    );
    match count {
        Some(count) => case.with_outputs(vec![(
            "count",
            Input::Int(i64::try_from(count).expect("small")),
        )]),
        None => case,
    }
}

/// A node of `count` entries of the pattern `snapshot-sequence`, which the runner builds: entry
/// `i` is `[i, [i % 250 + 1; 32], 1700000000 + i, i % 5 == 0]` (a node of 4,096 entries is too
/// large for a vector file).
fn pattern_case(comment: &'static str, expect: &'static str, count: usize) -> TestCase {
    let case = TestCase::new(
        comment,
        &["Node", "Cap"],
        expect,
        vec![
            ("level", Input::Int(0)),
            ("pattern", Input::text("snapshot-sequence")),
            ("count", Input::Int(i64::try_from(count).expect("small"))),
        ],
    );
    if expect == "Ok" {
        case.with_outputs(vec![(
            "count",
            Input::Int(i64::try_from(count).expect("small")),
        )])
    } else {
        case
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn node_tests() -> Vec<TestCase> {
    let hash = [9u8; 32];
    let leaf = |entries: &[Vec<u8>]| leaf_of(entries);
    let schema =
        |comment, entries: &[Vec<u8>]| node_case(comment, "Schema", 0, leaf(entries), None);
    vec![
        node_case("a leaf of one", "Ok", 0, leaf(&[good_entry(1)]), Some(1)),
        node_case(
            "a leaf of three",
            "Ok",
            0,
            leaf(&[good_entry(1), good_entry(2), good_entry(5)]),
            Some(3),
        ),
        node_case(
            "the largest number, 2^64 - 1, pinned",
            "Ok",
            0,
            leaf(&[entry(u64::MAX, &hash, u64::MAX, 1)]),
            Some(1),
        ),
        node_case(
            "numbers 1 and 2^63, in order of their 8 big-endian bytes",
            "Ok",
            0,
            leaf(&[good_entry(1), good_entry(1 << 63)]),
            Some(2),
        ),
        node_case(
            "an inner node of two children, counted by theirs",
            "Ok",
            1,
            inner_of(
                1,
                &[
                    child(&1u64.to_be_bytes(), 1, 5),
                    child(&300u64.to_be_bytes(), 2, 7),
                ],
            ),
            Some(12),
        ),
        pattern_case("a node of exactly 4,096 snapshots", "Ok", 4096),
        pattern_case("a node of 4,097 snapshots", "Limit", 4097),
        node_case(
            "a number that is not above the one before",
            "Merkle",
            0,
            leaf(&[good_entry(2), good_entry(1)]),
            None,
        ),
        node_case(
            "the same number twice",
            "Merkle",
            0,
            leaf(&[good_entry(3), good_entry(3)]),
            None,
        ),
        node_case(
            "children whose first numbers are not increasing",
            "Merkle",
            1,
            inner_of(
                1,
                &[
                    child(&300u64.to_be_bytes(), 1, 5),
                    child(&1u64.to_be_bytes(), 2, 7),
                ],
            ),
            None,
        ),
        node_case(
            "a node that says level 1 where level 0 is expected",
            "Merkle",
            0,
            inner_of(1, &[child(&1u64.to_be_bytes(), 1, 5)]),
            None,
        ),
        node_case(
            "a leaf read as level 1",
            "Merkle",
            1,
            leaf(&[good_entry(1)]),
            None,
        ),
        node_case(
            "number 0",
            "ZeroValue",
            0,
            leaf(&[entry(0, &hash, 5, 0)]),
            None,
        ),
        node_case(
            "a record hash of zeros",
            "ZeroValue",
            0,
            leaf(&[entry(1, &[0; 32], 5, 0)]),
            None,
        ),
        node_case(
            "an origin of 2, by hand",
            "Ok",
            0,
            leaf(&[entry(1, &hash, 5, 2)]),
            Some(1),
        ),
        schema("an origin of 3", &[entry(1, &hash, 5, 3)]),
        schema("a record hash of 31 bytes", &[entry(1, &[9; 31], 5, 0)]),
        schema(
            "an entry of three items",
            &[array(&[uint(1), bstr(&hash), uint(5)])],
        ),
        schema(
            "an entry of five items",
            &[array(&[uint(1), bstr(&hash), uint(5), uint(0), uint(0)])],
        ),
        schema(
            "an entry that is a map",
            &[map(&[(-1, uint(1)), (-2, bstr(&hash))])],
        ),
        schema(
            "a number that is a byte string",
            &[array(&[bstr(&[1]), bstr(&hash), uint(5), uint(0)])],
        ),
        node_case(
            "the first bad entry decides: a zero number before a bad origin",
            "ZeroValue",
            0,
            leaf(&[entry(0, &hash, 5, 0), entry(1, &hash, 5, 3)]),
            None,
        ),
    ]
}

fn set_case(
    comment: &'static str,
    expect: &'static str,
    entries: &[Vec<u8>],
    root_count: u64,
) -> TestCase {
    TestCase::new(
        comment,
        &["Set"],
        expect,
        vec![
            ("level", Input::Int(0)),
            ("cbor", Input::Bytes(leaf_of(entries))),
            ("rootCount", Input::Text(root_count.to_string())),
        ],
    )
}

/// The count of a root's `snapshot_set` against its tree: the count is 1 to 4,096 (`ZeroValue`,
/// `Limit`) before anything is read, and the entries read must be exactly that many (`Merkle`).
fn set_tests() -> Vec<TestCase> {
    let three = [good_entry(1), good_entry(2), good_entry(3)];
    vec![
        set_case("a count that is the entries'", "Ok", &three, 3),
        set_case("a count one above the entries'", "Merkle", &three, 4),
        set_case("a count one below the entries'", "Merkle", &three, 2),
        set_case("a count of zero", "ZeroValue", &three, 0),
        set_case("a count of 4,097", "Limit", &three, 4097),
        set_case("a count of 2^64 - 1", "Limit", &three, u64::MAX),
        set_case("a count of 4,096 for three entries", "Merkle", &three, 4096),
    ]
}

/// A record file as a snapshot tree lists it: the number in its name and the entry's hash, time
/// and origin, which are the good record's unless a case changes them.
struct Listing {
    name: u64,
    hash: Vec<u8>,
    created_at: u64,
    origin: u64,
}

fn file_hash(file: &[u8]) -> Vec<u8> {
    cx::h(full("hash", "file"), file).to_vec()
}

fn file_case(
    comment: &'static str,
    flags: &[&'static str],
    expect: &'static str,
    record: &Record,
    edit: impl FnOnce(&mut Listing),
) -> TestCase {
    let file = record.file();
    let f = &record.fields;
    let mut listing = Listing {
        name: f.seq,
        hash: file_hash(&file),
        created_at: f.created_at,
        origin: f.origin,
    };
    edit(&mut listing);
    TestCase::new(
        comment,
        flags,
        expect,
        vec![
            ("file", Input::Bytes(file)),
            ("name", Input::Text(listing.name.to_string())),
            ("recordHash", Input::Bytes(listing.hash)),
            (
                "entryCreatedAt",
                Input::Text(listing.created_at.to_string()),
            ),
            (
                "entryOrigin",
                Input::Int(i64::try_from(listing.origin).expect("small")),
            ),
            ("vaultId", Input::bytes(&VAULT)),
            ("signerKey", Input::Bytes(public(&SIGNER_SEED).to_vec())),
            ("deviceId", Input::bytes(&DEVICE)),
            ("lookup", Input::text("certified")),
        ],
    )
}

/// A record file against the entry of the snapshot tree that lists it (format spec 14.1): the
/// file's hash before anything is decoded, then the opening of FS-93, then the number in the
/// name, then the entry's time and origin.
fn file_tests() -> Vec<TestCase> {
    let good = Record::good();
    let none = |_: &mut Listing| {};
    let preamble = |comment, expect, fault| {
        file_case(comment, &["Listed"], expect, &Record::faulty(fault), none)
    };
    vec![
        file_case("a record the entry lists", &["Listed"], "Ok", &good, none),
        file_case(
            "the name has another number than the record",
            &["Listed"],
            "NameMismatch",
            &good,
            |l| l.name = 8,
        ),
        file_case(
            "a hash of another file",
            &["Listed"],
            "Binding",
            &good,
            |l| l.hash = file_hash(b"another file"),
        ),
        file_case(
            "a time that is not the record's",
            &["Listed"],
            "Binding",
            &good,
            |l| l.created_at += 1,
        ),
        file_case(
            "an origin that is not the record's",
            &["Listed"],
            "Binding",
            &good,
            |l| l.origin = 1,
        ),
        file_case(
            "a hand-made record listed as a pin",
            &["Listed"],
            "Binding",
            &Record::edit(|f| f.origin = 2),
            |l| l.origin = 1,
        ),
        file_case(
            "the name and the time both wrong: the name decides",
            &["Listed"],
            "NameMismatch",
            &good,
            |l| {
                l.name = 8;
                l.created_at += 1;
            },
        ),
        file_case(
            "a bad hash and a changed body: the hash decides, before the signature",
            &["Listed"],
            "Binding",
            &Record::faulty(Fault::FlipBody),
            |l| l.hash = file_hash(&good.file()),
        ),
        file_case(
            "a bad hash and non-zero flags: the hash decides, before the preamble",
            &["Listed"],
            "Binding",
            &Record::faulty(Fault::Flags),
            |l| l.hash = file_hash(&good.file()),
        ),
        preamble("a wrong magic under its own hash", "Magic", Fault::Magic),
        preamble("non-zero flags under their own hash", "Flags", Fault::Flags),
        preamble(
            "a byte too many under its own hash",
            "TrailingBytes",
            Fault::Trailing,
        ),
        preamble(
            "a file one byte short under its own hash",
            "Truncated",
            Fault::Short,
        ),
        preamble(
            "a file of 4,097 bytes under its own hash",
            "Limit",
            Fault::Padded,
        ),
        preamble(
            "a log segment's type under its own hash",
            "NameMismatch",
            Fault::Type(0x0B),
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    VectorSet {
        file: "tv-23-snapshots.json",
        set: "TV-23",
        structure: "snapshot",
        seed: None,
        extra: vec![(
            "limits",
            "a record file of at most 4,096 bytes; a snapshot tree of at most 4,096 snapshots; the verifier is given the public key its lookup certified for the signer's key ID",
        )],
        notes: vec![
            (
                "Valid",
                &["FS-13", "FS-93", "M-80", "T-130"],
                "A record that opens, with the numbers it names.",
            ),
            (
                "Critical",
                &["FS-20", "FS-93", "T-39"],
                "An unknown negative key of the signed map is refused, an unknown positive one is ignored.",
            ),
            (
                "Size",
                &["FS-11", "FS-93", "T-39"],
                "A record file over 4,096 bytes is refused before anything is decoded.",
            ),
            (
                "Preamble",
                &["FS-06", "FS-07", "FS-93", "T-39"],
                "The preamble of a record: magic, type 0x0C, flags, length, in the order of FS-07.",
            ),
            (
                "Envelope",
                &["FS-13", "FS-93", "T-130"],
                "The envelope is exactly [body, signer, signature].",
            ),
            (
                "Signer",
                &["FS-13", "FS-76", "FS-93", "M-80", "T-130"],
                "The signer's key ID must be one the verifier is given a certified key for.",
            ),
            (
                "Signature",
                &["FS-13", "FS-14", "FS-93", "M-80", "T-130"],
                "The signature is checked on the raw body, under the snapshot label and the file's context, before the body is read.",
            ),
            (
                "Confusion",
                &["FS-02", "FS-13", "T-130"],
                "A signature made for another label or another file type is not valid for a record.",
            ),
            (
                "Body",
                &["FS-08", "FS-09", "FS-93", "T-83"],
                "The signed body: canonical CBOR, keys -1 to -7 each once, the right types and sizes.",
            ),
            (
                "Zero",
                &["FS-03", "FS-04", "T-39"],
                "A zero number or hash in the body is refused.",
            ),
            (
                "Binding",
                &["FS-93", "M-80", "T-130", "T-131"],
                "A record is this vault's and the certified signer's device's, or it is refused.",
            ),
            (
                "Node",
                &["FS-58", "FS-72", "T-86", "M-81", "T-131"],
                "A node of the snapshot tree: entries [seq, record hash, time, origin: 0 timer, 1 pin, 2 by hand] strictly increasing by the 8 big-endian bytes of the number, at most 4,096, at the level the parent says.",
            ),
            (
                "Cap",
                &["FS-11", "T-39"],
                "A node of exactly 4,096 entries reads, one of 4,097 is refused from the head of its array.",
            ),
            (
                "Listed",
                &["FS-07", "FS-92", "FS-93", "M-80", "M-81"],
                "A record file read as the snapshot tree lists it: the hash of the file before anything is decoded, the opening of the record, the number in the name, and the entry's time and origin.",
            ),
            (
                "Set",
                &["FS-21", "M-81", "T-131"],
                "The count a root names for the snapshot tree is 1 to 4,096, and the tree holds exactly that many entries.",
            ),
        ],
        groups: vec![
            ("SnapshotRecord", record_tests()),
            ("SnapshotNode", node_tests()),
            ("SnapshotSet", set_tests()),
            ("SnapshotFile", file_tests()),
        ],
    }
}

/// The body of a record file: the first item of its envelope.
fn body_of(file: &[u8]) -> Option<&[u8]> {
    let envelope = file.get(20..)?;
    let (head, rest) = envelope.split_first()?;
    if *head != 0x83 {
        return None;
    }
    match rest {
        [0x58, len, tail @ ..] => tail.get(..usize::from(*len)),
        [0x59, hi, lo, tail @ ..] => tail.get(..usize::from(u16::from_be_bytes([*hi, *lo]))),
        _ => None,
    }
}

/// The fuzz seeds of the snapshot parsers: every record file of the set (mode 0) and its signed
/// body (mode 1), every node of the set for `tree_node` (kind 5), and a few entries (mode 2).
pub(crate) fn seeds() -> Vec<Seed> {
    let set = set();
    let mut out = Vec::new();
    for (index, (group, test)) in set.tests().enumerate() {
        for (key, input) in &test.inputs {
            let Input::Bytes(bytes) = input else {
                continue;
            };
            match (group, *key) {
                ("SnapshotRecord", "file") => {
                    out.push(Seed {
                        target: SeedTarget::SnapshotOpen,
                        name: format!("tv-23-{:04}-record", index + 1),
                        bytes: [&[0u8][..], bytes].concat(),
                    });
                    if let Some(body) = body_of(bytes) {
                        out.push(Seed {
                            target: SeedTarget::SnapshotOpen,
                            name: format!("tv-23-{:04}-signed", index + 1),
                            bytes: [&[1u8][..], body].concat(),
                        });
                    }
                }
                ("SnapshotNode" | "SnapshotSet", "cbor") => {
                    let level = test.inputs.iter().find_map(|(k, v)| match v {
                        Input::Int(level) if *k == "level" => u8::try_from(*level).ok(),
                        _ => None,
                    });
                    out.push(Seed {
                        target: SeedTarget::TreeNode,
                        name: format!("tv-23-{:04}-treenode", index + 1),
                        bytes: [&[5u8, level.unwrap_or(0)][..], bytes].concat(),
                    });
                }
                _ => {}
            }
        }
    }
    let hash = [9u8; 32];
    let entries = [
        ("entry", entry(1, &hash, 5, 0)),
        ("pinned", entry(2, &hash, 1_700_000_000, 1)),
        ("largest", entry(u64::MAX, &hash, u64::MAX, 1)),
        ("zero-number", entry(0, &hash, 5, 0)),
        ("zero-hash", entry(1, &[0; 32], 5, 0)),
        ("origin-2", entry(1, &hash, 5, 2)),
        ("origin-3", entry(1, &hash, 5, 3)),
        ("short-hash", entry(1, &[9; 31], 5, 0)),
        ("three-items", array(&[uint(1), bstr(&hash), uint(5)])),
        (
            "five-items",
            array(&[uint(1), bstr(&hash), uint(5), uint(0), uint(0)]),
        ),
    ];
    for (name, entry) in entries {
        out.push(Seed {
            target: SeedTarget::SnapshotOpen,
            name: format!("tv-23-entry-{name}"),
            bytes: [&[2u8][..], &entry].concat(),
        });
    }
    out
}

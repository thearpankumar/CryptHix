//! TV-11: packs and pack headers (FS-59, FS-60).
//!
//! Every byte comes from this crate's own reading of format spec 10.6: the header CBOR from
//! [`cbor`], the keys, AADs, nonces and seals from [`cx`]. A pack is
//! `body ‖ fill ‖ sealed header ‖ u32be hdr_len`; the fill is random and not part of a vector,
//! so `PackBuild` pins what a writer must produce around it (class, offsets, header length) and
//! `PackHeaderOpen` gives the pieces of a pack to read: `body`, the sealed `header`, `packLen`
//! and the trailer `hdrLen`, with zeros in place of the fill.

use crypthix_crypto::test_rng::Stream;

use crate::cbor;
use crate::cx;
use crate::labels;
use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

fn seed() -> [u8; 32] {
    *blake3::hash(b"crypthix-vector-gen TV-11").as_bytes()
}

/// The pack's key and the IDs its header keys and AAD name.
#[derive(Clone)]
pub(crate) struct PackCtx {
    pub(crate) pack_key: [u8; 32],
    pub(crate) vault_id: [u8; 16],
    pub(crate) pack_id: [u8; 16],
}

impl PackCtx {
    pub(crate) fn draw(stream: &mut Stream) -> Self {
        Self {
            pack_key: stream.bytes(),
            vault_id: stream.bytes(),
            pack_id: stream.bytes(),
        }
    }

    fn derive(&self, purpose: &str) -> [u8; 32] {
        let context = [&self.vault_id[..], &self.pack_id].concat();
        cx::kdf(&self.pack_key, None, labels::full("kdf", purpose), &context)
    }

    /// `K_ph` (FS-38).
    fn header_key(&self) -> [u8; 32] {
        self.derive("pack-header-key")
    }

    /// `K_sh` (FS-38).
    pub(crate) fn shard_key(&self) -> [u8; 32] {
        self.derive("shard-header-key")
    }

    /// `K_shn` (FS-38).
    pub(crate) fn shard_nonce_key(&self) -> [u8; 32] {
        self.derive("shard-nonce")
    }

    pub(crate) fn inputs(&self) -> Vec<(&'static str, Input)> {
        vec![
            ("packKey", Input::bytes(&self.pack_key)),
            ("vaultId", Input::bytes(&self.vault_id)),
            ("packId", Input::bytes(&self.pack_id)),
        ]
    }

    /// `aad/pack-header ‖ fmt ‖ suite ‖ vault_id ‖ pack_id ‖ u8 pack_kind` (FS-60).
    fn aad(&self, kind: u8) -> Vec<u8> {
        cx::aad(
            labels::full("aad", "pack-header"),
            &[&self.vault_id, &self.pack_id, &[kind]],
        )
    }
}

fn int(value: usize) -> i64 {
    i64::try_from(value).expect("small")
}

fn int64(value: u64) -> i64 {
    i64::try_from(value).expect("small")
}

/// 2^24 − 4,100: the most blob bytes a pack holds with the smallest header and the trailer.
const SMALL_HEADER_FREE: u64 = (1 << 24) - 4096 - 4;

/// A location key: data keys are 49 bytes (`0x01 ‖ object_id ‖ blob_id`), meta keys 33.
fn loc(kind: u8, n: u8) -> Vec<u8> {
    let first = blake3::hash(&[0x10, n]);
    let second = blake3::hash(&[0x20, n]);
    if kind == 1 {
        [&[1u8][..], &first.as_bytes()[..16], second.as_bytes()].concat()
    } else {
        [&[2u8][..], second.as_bytes()].concat()
    }
}

/// One header entry: where a blob lies.
#[derive(Clone)]
pub(crate) struct Entry {
    pub(crate) loc: Vec<u8>,
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

/// Entries of the given lengths from offset 0, back to back, with keys `loc(kind, i)`.
fn entries(kind: u8, lengths: &[u64]) -> Vec<Entry> {
    let mut offset = 0;
    lengths
        .iter()
        .enumerate()
        .map(|(i, length)| {
            let entry = Entry {
                loc: loc(kind, u8::try_from(i % 250).expect("small")),
                offset,
                length: *length,
            };
            offset += length;
            entry
        })
        .collect()
}

fn entry_cbor(entry: &Entry) -> Vec<u8> {
    cbor::array(&[
        cbor::bstr(&entry.loc),
        cbor::uint(entry.offset),
        cbor::uint(entry.length),
    ])
}

/// The header CBOR `{-1: pack_id, -2: pack_kind, -3: [entry…]}`.
pub(crate) fn header_cbor(pack_id: &[u8], kind: u64, entries: &[Entry]) -> Vec<u8> {
    let list: Vec<Vec<u8>> = entries.iter().map(entry_cbor).collect();
    cbor::map(&[
        (-1, cbor::bstr(pack_id)),
        (-2, cbor::uint(kind)),
        (-3, cbor::array(&list)),
    ])
}

/// The sealed header's length: a power of two of at least 4,096 that holds the CBOR and the
/// 72 bytes of seal (FS-60).
pub(crate) fn hdr_len_for(cbor_len: usize) -> usize {
    (cbor_len + 72).next_power_of_two().max(4096)
}

fn uint_len(n: u64) -> usize {
    cbor::uint(n).len()
}

/// Entries of 72 bytes, the first `k` of them of 256, with an exact header CBOR length of
/// `target`, found by arithmetic and checked by encoding.
fn entries_with_cbor_len(kind: u8, target: usize) -> Vec<Entry> {
    for n in 1..600usize {
        for k in 0..=n {
            let lengths: Vec<u64> = (0..n).map(|i| if i < k { 256 } else { 72 }).collect();
            let list = entries(kind, &lengths);
            // map head, key -1, bstr 16, key -2, kind, key -3, array head, entries.
            let estimate: usize = 1
                + 1
                + 17
                + 1
                + 1
                + 1
                + uint_len(n as u64)
                + list
                    .iter()
                    .map(|e| {
                        1 + uint_len(e.loc.len() as u64)
                            + e.loc.len()
                            + uint_len(e.offset)
                            + uint_len(e.length)
                    })
                    .sum::<usize>();
            if estimate == target && header_cbor(&[0; 16], 1, &list).len() == target {
                return list;
            }
        }
    }
    panic!("no entries give a header CBOR of {target} bytes");
}

/// The header plaintext: `cbor`, a 1 at `pad_at` if given, zeros to `hdr_len − 72` bytes.
pub(crate) fn plaintext(cbor: &[u8], pad_at: Option<usize>, hdr_len: usize) -> Vec<u8> {
    let mut out = cbor.to_vec();
    out.resize(hdr_len - 72, 0);
    if let Some(at) = pad_at {
        assert!(at >= cbor.len(), "the stray byte lies after the item");
        out[at] = 1;
    }
    out
}

/// Seals a header plaintext under `ctx` for `kind` with the hedged nonce of `rand`.
pub(crate) fn seal_header(ctx: &PackCtx, kind: u8, plaintext: &[u8], rand: &[u8; 32]) -> Vec<u8> {
    let key = ctx.header_key();
    let aad = ctx.aad(kind);
    let nonce = cx::hedged_nonce(&key, &aad, plaintext, rand);
    cx::seal(&key, &aad, plaintext, &nonce)
}

// ----------------------------------------------------------------------------------------------
// Writer

fn build_case(
    comment: &'static str,
    flag: &'static str,
    ctx: &PackCtx,
    kind: u8,
    lengths: &[u64],
) -> TestCase {
    let list = entries(kind, lengths);
    let keys: Vec<u8> = list.iter().flat_map(|e| e.loc.clone()).collect();
    let key_len = if kind == 1 { 49 } else { 33 };
    build_with_keys(comment, flag, ctx, kind, key_len, &keys, lengths)
}

fn build_with_keys(
    comment: &'static str,
    flag: &'static str,
    ctx: &PackCtx,
    kind: u8,
    key_len: usize,
    keys: &[u8],
    lengths: &[u64],
) -> TestCase {
    let mut inputs = ctx.inputs();
    inputs.extend([
        ("packKind", Input::Int(i64::from(kind))),
        ("locKeyLen", Input::Int(int(key_len))),
        ("locKeys", Input::Bytes(keys.to_vec())),
        (
            "blobLens",
            Input::Ints(lengths.iter().map(|l| int64(*l)).collect()),
        ),
    ]);
    // Smallest class that holds the blobs, the header and the trailer (FS-59); the header is
    // sized from the real entries.
    let total: u64 = lengths.iter().sum();
    let list = entries(kind, lengths);
    let hdr_len = hdr_len_for(header_cbor(&[0; 16], u64::from(kind), &list).len());
    let needed = total + hdr_len as u64 + 4;
    let class = (18u8..=24).find(|class| needed <= 1u64 << class);
    // A key with an all-zero ID is refused when the key is made, before the pack is built.
    let zero_id = keys.chunks(key_len).any(|key| {
        let (object_id, blob_id) = key[1..].split_at(key.len() - 33);
        let zero = |id: &[u8]| id.iter().all(|byte| *byte == 0);
        zero(blob_id) || (!object_id.is_empty() && zero(object_id))
    });
    let expected_error = if zero_id {
        Some("ZeroValue")
    } else if lengths.iter().any(|l| *l < 72) {
        Some("Layout")
    } else if key_len != if kind == 1 { 49 } else { 33 } {
        Some("Schema")
    } else if class.is_none() {
        Some("Limit")
    } else {
        None
    };
    match (expected_error, class) {
        (Some(error), _) => TestCase::new(comment, &[flag], error, inputs),
        (None, Some(class)) => {
            let offsets: Vec<i64> = list.iter().map(|e| int64(e.offset)).collect();
            TestCase::new(comment, &[flag], "Ok", inputs).with_outputs(vec![
                ("sizeClass", Input::Int(i64::from(class))),
                ("hdrLen", Input::Int(int(hdr_len))),
                ("offsets", Input::Ints(offsets)),
            ])
        }
        (None, None) => unreachable!("a missing class is the Limit error"),
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn build_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "pack-build");
    let ctx = PackCtx::draw(&mut stream);
    let mut tests = vec![
        build_case("no blobs: the smallest class", "SizeClass", &ctx, 1, &[]),
        build_case(
            "one blob of 72 bytes, the least a seal is",
            "SizeClass",
            &ctx,
            1,
            &[72],
        ),
        build_case("three data blobs", "SizeClass", &ctx, 1, &[100, 200, 300]),
        build_case("a meta pack", "SizeClass", &ctx, 2, &[500, 72]),
    ];
    // The classes at their edges: exactly full, and one byte more.
    let comments: [(&'static str, &'static str); 7] = [
        (
            "blobs fill the 2^18 class exactly",
            "one byte more than the 2^18 class holds",
        ),
        (
            "blobs fill the 2^19 class exactly",
            "one byte more than the 2^19 class holds",
        ),
        (
            "blobs fill the 2^20 class exactly",
            "one byte more than the 2^20 class holds",
        ),
        (
            "blobs fill the 2^21 class exactly",
            "one byte more than the 2^21 class holds",
        ),
        (
            "blobs fill the 2^22 class exactly",
            "one byte more than the 2^22 class holds",
        ),
        (
            "blobs fill the 2^23 class exactly",
            "one byte more than the 2^23 class holds",
        ),
        (
            "blobs fill the 2^24 class exactly",
            "one byte more than the largest class holds",
        ),
    ];
    for (class, (exact, over)) in (18u32..=24).zip(comments) {
        let free = (1u64 << class) - 4100;
        tests.push(build_case(exact, "SizeClass", &ctx, 1, &[100, free - 100]));
        tests.push(build_case(
            over,
            "SizeClass",
            &ctx,
            1,
            &[100, free - 100 + 1],
        ));
    }
    tests.push(build_case(
        "a single blob of the most a pack holds",
        "SizeClass",
        &ctx,
        1,
        &[SMALL_HEADER_FREE],
    ));
    // The header's size classes: CBOR plus the seal's 72 bytes exactly 4,096, then one more.
    for (comment, target) in [
        ("a header that fills 4,096 bytes exactly", 4096 - 72),
        (
            "a header one byte over 4,096, so 8,192 bytes",
            4096 - 72 + 1,
        ),
        ("a header that fills 8,192 bytes exactly", 8192 - 72),
        (
            "a header one byte over 8,192, so 16,384 bytes",
            8192 - 72 + 1,
        ),
    ] {
        let list = entries_with_cbor_len(1, target);
        let lengths: Vec<u64> = list.iter().map(|e| e.length).collect();
        tests.push(build_case(comment, "HeaderSize", &ctx, 1, &lengths));
    }
    // With an 8,192-byte header the 2^24 class holds 4,096 bytes fewer: a writer that sized the
    // class for the smallest header would overrun.
    let list = entries_with_cbor_len(1, 4096 - 72 + 1);
    let mut lengths: Vec<u64> = list.iter().map(|e| e.length).collect();
    let used: u64 = lengths.iter().sum();
    let free = (1u64 << 24) - 8192 - 4;
    *lengths.last_mut().expect("entries") += free - used;
    let grown = header_cbor(&[0; 16], 1, &entries(1, &lengths)).len();
    assert_eq!(hdr_len_for(grown), 8192, "the header stays 8,192 bytes");
    tests.push(build_case(
        "blobs fill the 2^24 class exactly beside an 8,192-byte header",
        "HeaderSize",
        &ctx,
        1,
        &lengths,
    ));
    *lengths.last_mut().expect("entries") += 1;
    tests.push(build_case(
        "one byte more beside an 8,192-byte header",
        "HeaderSize",
        &ctx,
        1,
        &lengths,
    ));
    // Writers refuse what readers reject.
    tests.push(build_case(
        "a blob of 71 bytes, one short of a seal",
        "WriterRefuses",
        &ctx,
        1,
        &[71],
    ));
    tests.push(build_with_keys(
        "a meta key in a data pack",
        "WriterRefuses",
        &ctx,
        1,
        33,
        &loc(2, 0),
        &[100],
    ));
    tests.push(build_with_keys(
        "a data key with a zero blob ID",
        "WriterRefuses",
        &ctx,
        1,
        49,
        &[&[1u8][..], &loc(1, 0)[1..17], &[0; 32]].concat(),
        &[100],
    ));
    tests.push(build_with_keys(
        "a data key with a zero object ID",
        "WriterRefuses",
        &ctx,
        1,
        49,
        &[&[1u8][..], &[0; 16], &loc(1, 0)[17..]].concat(),
        &[100],
    ));
    tests.push(build_with_keys(
        "a meta key with a zero blob ID",
        "WriterRefuses",
        &ctx,
        2,
        33,
        &[&[2u8][..], &[0; 32]].concat(),
        &[100],
    ));
    tests.push(build_with_keys(
        "a data key in a meta pack",
        "WriterRefuses",
        &ctx,
        2,
        49,
        &loc(1, 0),
        &[100],
    ));
    tests
}

// ----------------------------------------------------------------------------------------------
// Header sealing

fn seal_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "pack-header-seal");
    let ctx = PackCtx::draw(&mut stream);
    let mut tests = Vec::new();
    let big = entries_with_cbor_len(1, 4096 - 72 + 1);
    let cases: [(&'static str, u8, Vec<Entry>); 3] = [
        (
            "a data pack header of two entries",
            1,
            entries(1, &[100, 200]),
        ),
        ("a meta pack header of one entry", 2, entries(2, &[300])),
        ("a header that needs 8,192 bytes", 1, big),
    ];
    for (comment, kind, list) in cases {
        let cbor_bytes = header_cbor(&ctx.pack_id, u64::from(kind), &list);
        let hdr_len = hdr_len_for(cbor_bytes.len());
        let plain = plaintext(&cbor_bytes, None, hdr_len);
        let rand: [u8; 32] = stream.bytes();
        let key = ctx.header_key();
        let aad = ctx.aad(kind);
        let nonce = cx::hedged_nonce(&key, &aad, &plain, &rand);
        let mut inputs = ctx.inputs();
        inputs.extend([
            ("packKind", Input::Int(i64::from(kind))),
            ("cbor", Input::Bytes(cbor_bytes)),
            ("hdrLen", Input::Int(int(hdr_len))),
            ("rand", Input::bytes(&rand)),
        ]);
        tests.push(
            TestCase::new(comment, &["HeaderSeal"], "Ok", inputs).with_outputs(vec![
                ("nonce", Input::bytes(&nonce)),
                ("sealed", Input::Bytes(cx::seal(&key, &aad, &plain, &nonce))),
            ]),
        );
    }
    tests
}

// ----------------------------------------------------------------------------------------------
// Header opening

/// One `PackHeaderOpen` test, built up field by field.
struct Open<'a> {
    ctx: &'a PackCtx,
    /// The kind the reader expects.
    kind: u8,
    class: u8,
    pack_len: Option<u64>,
    hdr_len_field: Option<u64>,
    /// The header CBOR, or none for a header that is only the bytes in `header`.
    cbor: Vec<u8>,
    pad_at: Option<usize>,
    /// The sealed bytes, when not made from `cbor` under `ctx` and `kind`.
    header: Option<Vec<u8>>,
    /// Entries the reader must return, for an `Ok` test.
    entries: Vec<Entry>,
    rand: [u8; 32],
}

impl<'a> Open<'a> {
    fn new(ctx: &'a PackCtx, kind: u8, list: &[Entry], rand: [u8; 32]) -> Self {
        Self {
            ctx,
            kind,
            class: 18,
            pack_len: None,
            hdr_len_field: None,
            cbor: header_cbor(&ctx.pack_id, u64::from(kind), list),
            pad_at: None,
            header: None,
            entries: list.to_vec(),
            rand,
        }
    }

    fn cbor(mut self, cbor: Vec<u8>) -> Self {
        self.cbor = cbor;
        self.entries.clear();
        self
    }

    fn class(mut self, class: u8) -> Self {
        self.class = class;
        self
    }

    /// A header sealed some other way; it is not the plaintext of `cbor`, which is left out.
    fn header(mut self, header: Vec<u8>) -> Self {
        self.header = Some(header);
        self
    }

    /// No header bytes at all: the test fails before the header is read, so nothing there may
    /// matter. The trailer says 4,096 unless the test sets it.
    fn blank(mut self) -> Self {
        self.header = Some(Vec::new());
        self.hdr_len_field.get_or_insert(4096);
        self
    }

    fn case(self, comment: &'static str, flag: &'static str, expect: &'static str) -> TestCase {
        let own = self.header.is_none();
        let header = if let Some(header) = self.header {
            header
        } else {
            let plain = plaintext(&self.cbor, self.pad_at, hdr_len_for(self.cbor.len()));
            seal_header(self.ctx, self.kind, &plain, &self.rand)
        };
        let pack_len = self.pack_len.unwrap_or(1u64 << self.class);
        let trailer = self
            .hdr_len_field
            .unwrap_or_else(|| u64::try_from(header.len()).expect("small"));
        let body_len = self
            .entries
            .iter()
            .map(|e| e.offset.saturating_add(e.length))
            .max()
            .unwrap_or(0);
        let mut body = Vec::new();
        if expect == "Ok" && body_len <= 2_000 {
            body = vec![0u8; usize::try_from(body_len).expect("small")];
            for (i, e) in self.entries.iter().enumerate() {
                let at = usize::try_from(e.offset).expect("small");
                let len = usize::try_from(e.length).expect("small");
                body[at..at + len].fill(u8::try_from(i % 250 + 1).expect("small"));
            }
        }
        let mut inputs = self.ctx.inputs();
        inputs.extend([
            ("packKind", Input::Int(i64::from(self.kind))),
            ("sizeClass", Input::Int(i64::from(self.class))),
            ("packLen", Input::Int(int64(pack_len))),
            ("hdrLen", Input::Int(int64(trailer))),
            (
                "locKeyLen",
                Input::Int(if self.kind == 1 { 49 } else { 33 }),
            ),
            ("body", Input::Bytes(body)),
            ("header", Input::Bytes(header)),
        ]);
        if own {
            inputs.push(("cbor", Input::Bytes(self.cbor)));
            if let Some(at) = self.pad_at {
                inputs.push(("padAt", Input::Int(int(at))));
            }
        }
        let test = TestCase::new(comment, &[flag], expect, inputs);
        if expect == "Ok" {
            test.with_outputs(vec![
                (
                    "offsets",
                    Input::Ints(self.entries.iter().map(|e| int64(e.offset)).collect()),
                ),
                (
                    "lengths",
                    Input::Ints(self.entries.iter().map(|e| int64(e.length)).collect()),
                ),
                (
                    "locKeys",
                    Input::Bytes(self.entries.iter().flat_map(|e| e.loc.clone()).collect()),
                ),
            ])
        } else {
            test
        }
    }
}

/// `body_end` of a 2^class pack with a 4,096-byte header.
fn body_end(class: u32) -> u64 {
    (1u64 << class) - 4 - 4096
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn open_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "pack-header-open");
    let ctx = PackCtx::draw(&mut stream);
    let other = PackCtx::draw(&mut stream);
    let mut rands = std::iter::repeat_with(|| stream.bytes::<32>());
    let mut rand = || rands.next().expect("endless");
    let r = &ctx;
    let one = entries(1, &[100]);
    let three = entries(1, &[100, 200, 300]);
    let id = &ctx.pack_id;
    let wrong_id = [0x5a; 16];

    let mut tests = Vec::new();
    // Headers that open.
    tests.push(Open::new(r, 1, &three, rand()).case("a data pack of three blobs", "Opens", "Ok"));
    tests.push(Open::new(r, 2, &entries(2, &[100, 72]), rand()).case(
        "a meta pack of two blobs",
        "Opens",
        "Ok",
    ));
    tests.push(Open::new(r, 1, &[], rand()).case("a pack with no blobs", "Opens", "Ok"));
    let gaps = vec![
        Entry {
            loc: loc(1, 1),
            offset: 10,
            length: 72,
        },
        Entry {
            loc: loc(1, 2),
            offset: 500,
            length: 100,
        },
    ];
    tests.push(Open::new(r, 1, &gaps, rand()).case("blobs with gaps between them", "Opens", "Ok"));
    let at_end = Entry {
        loc: loc(1, 1),
        offset: body_end(18) - 72,
        length: 72,
    };
    tests.push(Open::new(r, 1, &[at_end], rand()).case(
        "the last blob ends exactly where the header starts",
        "BodyBounds",
        "Ok",
    ));
    let at_start = Entry {
        loc: loc(1, 1),
        offset: 0,
        length: body_end(18),
    };
    tests.push(Open::new(r, 1, &[at_start], rand()).case(
        "one blob that is the whole body",
        "BodyBounds",
        "Ok",
    ));
    for (comment, length) in [
        ("a last length of 256, which ends in a zero byte", 256u64),
        (
            "a last length of 65,536, which ends in two zero bytes",
            65_536,
        ),
        ("a last length of 2^20", 1 << 20),
    ] {
        let list = entries(1, &[100, length]);
        tests.push(
            Open::new(r, 1, &list, rand())
                .class(22)
                .case(comment, "ZeroTail", "Ok"),
        );
    }
    for (comment, target) in [
        ("a header of 4,096 bytes with no padding at all", 4096 - 72),
        ("a header that needs 8,192 bytes", 4096 - 72 + 1),
        ("a header of 8,192 bytes with no padding at all", 8192 - 72),
    ] {
        let list = entries_with_cbor_len(1, target);
        tests.push(Open::new(r, 1, &list, rand()).case(comment, "HeaderSize", "Ok"));
    }
    let big = entries(1, &[72; 3]);
    let mut with_extra = Open::new(r, 1, &big, rand());
    with_extra.cbor = cbor::map(&[
        (5, cbor::bstr(&[0; 8])),
        (-1, cbor::bstr(id)),
        (-2, cbor::uint(1)),
        (
            -3,
            cbor::array(&big.iter().map(entry_cbor).collect::<Vec<_>>()),
        ),
    ]);
    tests.push(with_extra.case(
        "an unknown non-critical key is ignored",
        "UnknownKeys",
        "Ok",
    ));
    tests.push(Open::new(r, 1, &one, rand()).class(24).case(
        "a pack of the largest class",
        "SizeClass",
        "Ok",
    ));

    // Pack length and header length, before anything is decrypted.
    let mut wrong_len = Open::new(r, 1, &one, rand());
    wrong_len.pack_len = Some((1 << 18) + 1);
    tests.push(
        wrong_len
            .blank()
            .case("a pack one byte over its class", "PackLength", "Layout"),
    );
    let mut short = Open::new(r, 1, &one, rand());
    short.pack_len = Some((1 << 18) - 1);
    tests.push(
        short
            .blank()
            .case("a pack one byte under its class", "PackLength", "Layout"),
    );
    let mut doubled = Open::new(r, 1, &one, rand());
    doubled.pack_len = Some(1 << 19);
    tests.push(doubled.blank().case(
        "a pack of the next class named as the smaller one",
        "PackLength",
        "Layout",
    ));
    let mut below = Open::new(r, 1, &one, rand()).class(17);
    below.pack_len = Some(1 << 17);
    tests.push(below.blank().case(
        "a size class of 17, below the least",
        "PackLength",
        "Layout",
    ));
    let mut above = Open::new(r, 1, &one, rand()).class(25);
    above.pack_len = Some(1 << 25);
    tests.push(
        above
            .blank()
            .case("a size class of 25, above the most", "PackLength", "Layout"),
    );
    for (comment, field) in [
        ("hdr_len of 4,097, not a power of two", 4097u64),
        ("hdr_len of 12,288, not a power of two", 12_288),
        ("hdr_len of 2,048, a power of two below 4,096", 2048),
        ("hdr_len of 0", 0),
        ("hdr_len of 2^32 − 1", u64::from(u32::MAX)),
        (
            "hdr_len of 2^18, a power of two that leaves no room for the trailer",
            1 << 18,
        ),
        ("hdr_len of 2^31, far past the pack", 1 << 31),
    ] {
        let mut hdr = Open::new(r, 1, &one, rand());
        hdr.hdr_len_field = Some(field);
        tests.push(hdr.blank().case(comment, "HeaderLength", "Layout"));
    }

    // The seal.
    let plain = plaintext(&Open::new(r, 1, &one, rand()).cbor, None, 4096);
    let good = seal_header(r, 1, &plain, &rand());
    let tamper = |at: usize| {
        let mut bytes = good.clone();
        bytes[at] ^= 1;
        bytes
    };
    let mut zero_nonce = good.clone();
    zero_nonce[..24].fill(0);
    let mut resealed = |sealer: &PackCtx, kind: u8| seal_header(sealer, kind, &plain, &rand());
    let mut wrong_vault = r.clone();
    wrong_vault.vault_id = other.vault_id;
    let mut wrong_pack = r.clone();
    wrong_pack.pack_id = other.pack_id;
    let mut wrong_key = r.clone();
    wrong_key.pack_key = other.pack_key;
    let seals = [
        (
            "a header sealed under another pack key",
            "Decrypt",
            resealed(&wrong_key, 1),
        ),
        (
            "a header sealed for another pack ID",
            "Decrypt",
            resealed(&wrong_pack, 1),
        ),
        (
            "a header sealed for another vault",
            "Decrypt",
            resealed(&wrong_vault, 1),
        ),
        (
            "a header sealed as a meta pack's, read as a data pack's",
            "Decrypt",
            resealed(r, 2),
        ),
        ("a nonce byte changed", "Decrypt", tamper(0)),
        ("a commitment byte changed", "Decrypt", tamper(30)),
        ("a ciphertext byte changed", "Decrypt", tamper(100)),
        (
            "the last tag byte changed",
            "Decrypt",
            tamper(good.len() - 1),
        ),
        ("an all-zero nonce", "ZeroValue", zero_nonce),
    ];
    for (comment, expect, header) in seals {
        tests.push(
            Open::new(r, 1, &one, rand())
                .header(header)
                .case(comment, "Seal", expect),
        );
    }

    // After the seal: the padding, then the CBOR, then the schema and what the header names.
    let mut stray = Open::new(r, 1, &one, rand());
    stray.pad_at = Some(stray.cbor.len() + 5);
    tests.push(stray.case("a non-zero byte in the padding", "Padding", "Padding"));
    let mut stray_last = Open::new(r, 1, &one, rand());
    stray_last.pad_at = Some(4096 - 72 - 1);
    tests.push(stray_last.case(
        "a non-zero byte in the last padding byte",
        "Padding",
        "Padding",
    ));
    let mut all_zero = |comment: &'static str, flag, expect| {
        let mut open = Open::new(r, 1, &one, rand());
        open.cbor = Vec::new();
        open.case(comment, flag, expect)
    };
    tests.push(all_zero(
        "a header plaintext of zeros only: the item 0, not a map",
        "Schema",
        "Schema",
    ));

    let list_cbor = cbor::array(&one.iter().map(entry_cbor).collect::<Vec<_>>());
    let cases: Vec<(&'static str, &'static str, &'static str, Vec<u8>)> = vec![
        (
            "keys out of order",
            "Cbor",
            "NonCanonical",
            [
                vec![0xa3],
                cbor::key(-2),
                cbor::uint(1),
                cbor::key(-1),
                cbor::bstr(id),
                cbor::key(-3),
                list_cbor.clone(),
            ]
            .concat(),
        ),
        (
            "a non-minimal integer for the kind",
            "Cbor",
            "NonCanonical",
            [
                vec![0xa3],
                cbor::key(-1),
                cbor::bstr(id),
                cbor::key(-2),
                vec![0x18, 0x01],
                cbor::key(-3),
                list_cbor.clone(),
            ]
            .concat(),
        ),
        (
            "an indefinite-length entry list",
            "Cbor",
            "NonCanonical",
            [
                vec![0xa3],
                cbor::key(-1),
                cbor::bstr(id),
                cbor::key(-2),
                cbor::uint(1),
                cbor::key(-3),
                vec![0x9f],
                entry_cbor(&one[0]),
                vec![0xff],
            ]
            .concat(),
        ),
        (
            "an entry list longer than the bytes left",
            "Cbor",
            "Limit",
            [
                vec![0xa3],
                cbor::key(-1),
                cbor::bstr(id),
                cbor::key(-2),
                cbor::uint(1),
                cbor::key(-3),
                vec![0x9a, 0x00, 0x10, 0x00, 0x01],
            ]
            .concat(),
        ),
        (
            "an unknown critical key",
            "Schema",
            "UnknownCritical",
            cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(1)),
                (-3, list_cbor.clone()),
                (-4, cbor::uint(0)),
            ]),
        ),
        (
            "the entry list missing",
            "Schema",
            "Schema",
            cbor::map(&[(-1, cbor::bstr(id)), (-2, cbor::uint(1))]),
        ),
        (
            "a pack kind of 3",
            "Schema",
            "Schema",
            cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(3)),
                (-3, list_cbor.clone()),
            ]),
        ),
        (
            "a pack kind of 0",
            "Schema",
            "Schema",
            cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(0)),
                (-3, list_cbor.clone()),
            ]),
        ),
        (
            "a pack ID of 15 bytes",
            "Schema",
            "Schema",
            cbor::map(&[
                (-1, cbor::bstr(&id[..15])),
                (-2, cbor::uint(1)),
                (-3, list_cbor.clone()),
            ]),
        ),
        (
            "an entry of two items",
            "Schema",
            "Schema",
            cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(1)),
                (
                    -3,
                    cbor::array(&[cbor::array(&[cbor::bstr(&one[0].loc), cbor::uint(0)])]),
                ),
            ]),
        ),
        (
            "an entry of four items",
            "Schema",
            "Schema",
            cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(1)),
                (
                    -3,
                    cbor::array(&[cbor::array(&[
                        cbor::bstr(&one[0].loc),
                        cbor::uint(0),
                        cbor::uint(100),
                        cbor::uint(0),
                    ])]),
                ),
            ]),
        ),
        (
            "an entry list that is a map",
            "Schema",
            "Schema",
            cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(1)),
                (-3, cbor::map(&[])),
            ]),
        ),
        (
            "a pack ID of zeros",
            "Schema",
            "ZeroValue",
            cbor::map(&[
                (-1, cbor::bstr(&[0; 16])),
                (-2, cbor::uint(1)),
                (-3, list_cbor.clone()),
            ]),
        ),
        (
            "a location key of 33 bytes in a data pack",
            "Schema",
            "Schema",
            header_cbor(id, 1, &entries(2, &[100])),
        ),
        (
            "a location key of 34 bytes",
            "Schema",
            "Schema",
            cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(1)),
                (
                    -3,
                    cbor::array(&[cbor::array(&[
                        cbor::bstr(&[2; 34]),
                        cbor::uint(0),
                        cbor::uint(100),
                    ])]),
                ),
            ]),
        ),
        (
            "a location key of 49 bytes that starts with a meta kind",
            "Schema",
            "Schema",
            cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(1)),
                (
                    -3,
                    cbor::array(&[cbor::array(&[
                        cbor::bstr(&[2; 49]),
                        cbor::uint(0),
                        cbor::uint(100),
                    ])]),
                ),
            ]),
        ),
        (
            "the header names another pack ID",
            "Binding",
            "Binding",
            header_cbor(&wrong_id, 1, &one),
        ),
        (
            "the header names the other pack kind",
            "Binding",
            "Binding",
            header_cbor(id, 2, &entries(2, &[100])),
        ),
    ];
    for (comment, flag, expect, cbor_bytes) in cases {
        tests.push(
            Open::new(r, 1, &[], rand())
                .cbor(cbor_bytes)
                .case(comment, flag, expect),
        );
    }

    // Location keys against the pack kind and FS-03: shape first, then the IDs inside.
    let id_a = &loc(1, 1)[1..17];
    let id_b = &loc(1, 1)[17..];
    let with_key = |pack_kind: u64, key: &[u8], length: u64| {
        cbor::map(&[
            (-1, cbor::bstr(id)),
            (-2, cbor::uint(pack_kind)),
            (
                -3,
                cbor::array(&[cbor::array(&[
                    cbor::bstr(key),
                    cbor::uint(0),
                    cbor::uint(length),
                ])]),
            ),
        ])
    };
    let key_cases: Vec<(u8, &'static str, &'static str, Vec<u8>)> = vec![
        (
            1,
            "a location key of 49 bytes that starts with 0x07",
            "Schema",
            [&[7u8][..], id_a, id_b].concat(),
        ),
        (
            1,
            "a location key of 49 bytes that starts with 0x00",
            "Schema",
            [&[0u8][..], id_a, id_b].concat(),
        ),
        (
            1,
            "a data key whose object ID is zero",
            "ZeroValue",
            [&[1u8][..], &[0; 16], id_b].concat(),
        ),
        (
            1,
            "a data key whose blob ID is zero",
            "ZeroValue",
            [&[1u8][..], id_a, &[0; 32]].concat(),
        ),
        (
            2,
            "a location key of 49 bytes that starts with 0x01 in a meta pack",
            "Schema",
            loc(1, 1),
        ),
        (
            2,
            "a location key of 33 bytes that starts with 0x00",
            "Schema",
            [&[0u8][..], id_a, id_a].concat(),
        ),
        (
            2,
            "a location key of 33 bytes that starts with 0x01",
            "Schema",
            [&[1u8][..], id_a, id_a].concat(),
        ),
        (
            1,
            "a location key of 33 bytes that starts with 0x07 in a data pack",
            "Schema",
            [&[7u8][..], id_a, id_a].concat(),
        ),
        (
            2,
            "a location key of 33 bytes that starts with 0x09",
            "Schema",
            [&[9u8][..], id_a, id_a].concat(),
        ),
        (
            1,
            "a location key of 33 bytes that starts with 0x08 in a data pack",
            "Schema",
            [&[8u8][..], id_a, id_a].concat(),
        ),
        (
            2,
            "a location key of 49 bytes that starts with 0x08 in a meta pack",
            "Schema",
            [&[8u8][..], id_a, id_b].concat(),
        ),
        (
            2,
            "a meta key whose blob ID is zero",
            "ZeroValue",
            [&[2u8][..], &[0; 32]].concat(),
        ),
    ];
    for (kind, comment, expect, key) in key_cases {
        let flag = if expect == "ZeroValue" {
            "LocKeyZero"
        } else {
            "LocKeyShape"
        };
        tests.push(
            Open::new(r, kind, &[], rand())
                .cbor(with_key(u64::from(kind), &key, 100))
                .case(comment, flag, expect),
        );
    }
    // The edges of the meta kinds 0x02 to 0x06 are accepted (and 0x08, below).
    let edge = |lead: u8, n: u8| Entry {
        loc: [&[lead][..], blake3::hash(&[0x30, n]).as_bytes()].concat(),
        offset: u64::from(n) * 100,
        length: 100,
    };
    tests.push(Open::new(r, 2, &[edge(2, 0), edge(6, 1)], rand()).case(
        "meta keys of kind 0x02 and 0x06, the edges of the range",
        "LocKeyShape",
        "Ok",
    ));
    // Kind 0x08, a garbage-collection candidate node, is a meta kind since v0.25, and 0x07, a
    // snapshot node, since v0.53.
    tests.push(Open::new(r, 2, &[edge(6, 0), edge(8, 1)], rand()).case(
        "a meta key of kind 0x08, a candidate node, in a meta pack",
        "LocKeyShape",
        "Ok",
    ));

    tests.push(Open::new(r, 2, &[edge(6, 0), edge(7, 1)], rand()).case(
        "a meta key of kind 0x07, a snapshot node, in a meta pack",
        "LocKeyShape",
        "Ok",
    ));

    // Two faults at once: the first failing check in the order of FS-60 and FS-93 decides.
    let mut both = Open::new(r, 1, &one, rand());
    both.hdr_len_field = Some(4097);
    tests.push(both.header(good.clone()).case(
        "hdr_len not a power of two, and a header that does not open",
        "Order",
        "Layout",
    ));
    let mut both = Open::new(r, 1, &one, rand());
    both.hdr_len_field = Some(4097);
    tests.push(both.header(tamper(100)).case(
        "hdr_len not a power of two, and a header with a changed byte",
        "Order",
        "Layout",
    ));
    let mut bad_order = Open::new(r, 1, &[], rand()).cbor(
        [
            vec![0xa3],
            cbor::key(-2),
            cbor::uint(1),
            cbor::key(-1),
            cbor::bstr(id),
            cbor::key(-3),
            list_cbor.clone(),
        ]
        .concat(),
    );
    bad_order.pad_at = Some(bad_order.cbor.len() + 5);
    tests.push(bad_order.case(
        "keys out of order, and a non-zero byte in the padding",
        "Order",
        "NonCanonical",
    ));
    let mut bad_schema = Open::new(r, 1, &[], rand()).cbor(cbor::map(&[
        (-1, cbor::bstr(id)),
        (-2, cbor::uint(3)),
        (-3, list_cbor.clone()),
    ]));
    bad_schema.pad_at = Some(bad_schema.cbor.len() + 5);
    tests.push(bad_schema.case(
        "a pack kind of 3, and a non-zero byte in the padding",
        "Order",
        "Padding",
    ));
    tests.push(
        Open::new(r, 1, &[], rand())
            .cbor(cbor::map(&[
                (-1, cbor::bstr(&wrong_id)),
                (-2, cbor::uint(3)),
                (-3, list_cbor.clone()),
            ]))
            .case("a pack kind of 3 and another pack ID", "Order", "Schema"),
    );
    let out_of_bounds = |key: &[u8], length: u64| {
        cbor::array(&[cbor::array(&[
            cbor::bstr(key),
            cbor::uint(0),
            cbor::uint(length),
        ])])
    };
    tests.push(
        Open::new(r, 1, &[], rand())
            .cbor(cbor::map(&[
                (-1, cbor::bstr(&wrong_id)),
                (-2, cbor::uint(1)),
                (-3, out_of_bounds(&one[0].loc, 71)),
            ]))
            .case(
                "another pack ID, and an entry of 71 bytes",
                "Order",
                "Binding",
            ),
    );
    tests.push(
        Open::new(r, 1, &[], rand())
            .cbor(cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(1)),
                (-3, out_of_bounds(&[2; 34], 71)),
            ]))
            .case(
                "a location key of 34 bytes, and an entry of 71 bytes",
                "Order",
                "Schema",
            ),
    );
    tests.push(
        Open::new(r, 1, &[], rand())
            .cbor(cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(1)),
                (
                    -3,
                    out_of_bounds(&[&[1u8][..], id_a, &[0; 32]].concat(), 71),
                ),
            ]))
            .case(
                "a data key with a zero blob ID, and an entry of 71 bytes",
                "Order",
                "ZeroValue",
            ),
    );
    let first_bad = cbor::array(&[
        cbor::array(&[cbor::bstr(&one[0].loc), cbor::uint(0), cbor::uint(71)]),
        cbor::array(&[cbor::bstr(&[2; 34]), cbor::uint(100), cbor::uint(100)]),
    ]);
    tests.push(
        Open::new(r, 1, &[], rand())
            .cbor(cbor::map(&[
                (-1, cbor::bstr(id)),
                (-2, cbor::uint(1)),
                (-3, first_bad),
            ]))
            .case(
                "an entry of 71 bytes, then an entry with a key of 34 bytes",
                "Order",
                "Layout",
            ),
    );

    // The entries against the pack (all in u64 arithmetic).
    let end = body_end(18);
    let entry = |n: u8, offset: u64, length: u64| Entry {
        loc: loc(1, n),
        offset,
        length,
    };
    let layouts: Vec<(&'static str, Vec<Entry>)> = vec![
        (
            "a blob of 71 bytes, one short of a seal",
            vec![entry(1, 0, 71)],
        ),
        ("a blob of 0 bytes", vec![entry(1, 0, 0)]),
        (
            "a blob that ends one byte past the body",
            vec![entry(1, end - 71, 72)],
        ),
        (
            "a blob that starts where the header does",
            vec![entry(1, end, 72)],
        ),
        ("a blob in the header", vec![entry(1, end + 100, 72)]),
        (
            "a blob whose end overflows 64 bits",
            vec![entry(1, u64::MAX - 10, 72)],
        ),
        (
            "a blob with the largest offset and length",
            vec![entry(1, u64::MAX, u64::MAX)],
        ),
        (
            "a blob of 2^24, longer than any pack's body",
            vec![entry(1, 0, 1 << 24)],
        ),
        ("a blob of 2^32", vec![entry(1, 0, 1 << 32)]),
        (
            "two blobs that overlap by one byte",
            vec![entry(1, 0, 100), entry(2, 99, 72)],
        ),
        (
            "two blobs at one offset",
            vec![entry(1, 0, 100), entry(2, 0, 100)],
        ),
        (
            "blobs out of order",
            vec![entry(1, 100, 72), entry(2, 0, 72)],
        ),
        (
            "a good blob then one past the body",
            vec![entry(1, 0, 100), entry(2, end, 72)],
        ),
    ];
    for (comment, list) in layouts {
        tests.push(Open::new(r, 1, &list, rand()).case(comment, "EntryBounds", "Layout"));
    }
    tests
}

#[allow(clippy::too_many_lines, reason = "one table of notes")]
fn notes() -> Vec<(&'static str, &'static [&'static str], &'static str)> {
    vec![
        (
            "SizeClass",
            &["FS-59", "M-39", "T-84"],
            "the smallest class that holds the blobs, the header and the trailer; unused space is random",
        ),
        (
            "HeaderSize",
            &["FS-60", "M-39", "T-84"],
            "the sealed header is a power of two of at least 4,096 bytes and fixes how much of the class the blobs can take",
        ),
        (
            "WriterRefuses",
            &["FS-60", "FS-59", "T-39"],
            "a writer returns the error a reader would give for the same bytes",
        ),
        (
            "HeaderSeal",
            &["FS-60", "FS-29", "M-36"],
            "the pack header is sealed under K_ph with a hedged nonce and the AAD of FS-60",
        ),
        (
            "Opens",
            &["FS-60", "M-39", "T-47"],
            "a header that passes every check returns its entries",
        ),
        (
            "BodyBounds",
            &["FS-60", "T-39"],
            "an entry may end exactly where the header starts",
        ),
        (
            "ZeroTail",
            &["FS-60", "T-39"],
            "the item is decoded whole and only then is the rest required to be zero, so a length whose encoding ends in zero bytes is not padding",
        ),
        (
            "UnknownKeys",
            &["FS-60", "FS-20", "T-83"],
            "an unknown non-critical key is ignored",
        ),
        (
            "PackLength",
            &["FS-60", "T-39"],
            "the pack length equals 2^size_class and the class is 18 to 24",
        ),
        (
            "HeaderLength",
            &["FS-60", "T-39"],
            "hdr_len is a power of two of at least 4,096 and hdr_len + 4 fits the pack, checked before the header is read",
        ),
        (
            "Seal",
            &["FS-60", "FS-28", "M-8", "T-35"],
            "the header opens only under its own key, vault, pack, kind and bytes",
        ),
        (
            "Padding",
            &["FS-60", "T-39"],
            "everything after the one CBOR item is zero",
        ),
        (
            "Cbor",
            &["FS-60", "FS-08", "FS-11", "T-83"],
            "the header is deterministic CBOR within the limits",
        ),
        (
            "Schema",
            &["FS-60", "FS-09", "FS-10", "T-83"],
            "the header has the keys and types of the CDDL",
        ),
        (
            "Binding",
            &["FS-60", "FS-58", "M-8", "T-35"],
            "the header names this pack and this kind",
        ),
        (
            "LocKeyShape",
            &["FS-60", "FS-58", "T-39"],
            "a location key is 49 bytes starting 0x01 in a data pack or 33 bytes starting 0x02 to 0x08 in a meta pack",
        ),
        (
            "LocKeyZero",
            &["FS-03", "FS-60", "T-39"],
            "an all-zero object ID or blob ID inside a location key is a zero value, after the key's shape",
        ),
        (
            "Order",
            &["FS-93", "FS-60", "T-39"],
            "a header that breaks two rules gives the error of the first in the order of FS-60: pack length and hdr_len, seal, CBOR item, padding, schema, binding, then each entry in turn",
        ),
        (
            "EntryBounds",
            &["FS-60", "T-39", "T-84"],
            "every entry is at least a seal long, lies in the body, is sorted and does not overlap, in u64 arithmetic",
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    let seed = seed();
    VectorSet {
        file: "tv-11-pack.json",
        set: "TV-11",
        structure: "pack",
        seed: Some(seed),
        extra: Vec::new(),
        notes: notes(),
        groups: vec![
            ("PackBuild", build_tests(&seed)),
            ("PackHeaderSeal", seal_tests(&seed)),
            ("PackHeaderOpen", open_tests(&seed)),
        ],
    }
}

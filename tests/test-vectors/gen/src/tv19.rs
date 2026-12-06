//! TV-19: the genome log chain (format spec section 15, FS-84, FS-85).
//!
//! Written from the spec: the CBOR writer, the preamble, the BLAKE3, HKDF and CX-AEAD code of
//! this crate and `ed25519-dalek`, never the code of `crypthix-log`. Each test is a store (some
//! segment files with their names), the head a root commits to and the head a device saw, and
//! what a walk of the whole chain answers, with the number of the entry it names.

use crypthix_crypto::test_rng::Stream;
use ed25519_dalek::{Signer, SigningKey};

use crate::cbor::{array, bstr, map, null, uint};
use crate::cx;
use crate::labels::full;
use crate::pre::Pre;
use crate::test_case::{Input, TestCase};
use crate::tv20_vault::hex;
use crate::vector_set::VectorSet;

const SEED: [u8; 32] = [0x19; 32];
const VAULT: [u8; 16] = [0x99; 16];
const DEVICE: [u8; 16] = [0x44; 16];
const LOG_KEY: [u8; 32] = [0x19; 32];
const OTHER_LOG_KEY: [u8; 32] = [0x20; 32];
const SIGNER_SEED: [u8; 32] = [0x91; 32];
const OTHER_SEED: [u8; 32] = [0x92; 32];
/// The quotas of format spec 15 and M-31.
const ORDINARY_QUOTA: u64 = 256 << 20;
const PROTECTED_QUOTA: u64 = 16 << 20;

fn public(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// `key_id = H(hash/key-id, public key)`.
fn key_id(seed: &[u8; 32]) -> [u8; 32] {
    cx::h(full("hash", "key-id"), &public(seed))
}

/// How an entry's previous hash is written.
#[derive(Clone, Copy)]
enum Prev {
    Hash([u8; 32]),
    Null,
}

#[derive(Clone, Copy)]
enum Sig {
    Good,
    FlipBit,
    Label(&'static str),
    Typ(u8),
    /// Signed by another key under the certified key's ID.
    OtherKey,
    /// Signed by another key under its own ID, which no certificate holds.
    Stranger,
}

#[derive(Clone, Copy)]
enum Seal {
    Good,
    OtherKey,
    ForSeq(u64),
}

/// One entry to build: the fields a test may set to a wrong value.
#[derive(Clone)]
struct Spec {
    seq: u64,
    prev: Prev,
    vault: [u8; 16],
    device: [u8; 16],
    kind: u64,
    details: Vec<u8>,
    used: [u64; 2],
    sig: Sig,
    seal: Seal,
    body_extra: Option<(i64, Vec<u8>)>,
    plain: Option<Vec<u8>>,
    /// Bytes in the place of the sealed body, whatever they are.
    raw_sealed: Option<Vec<u8>>,
    envelope_items: usize,
}

impl Spec {
    fn new(seq: u64, prev: Prev, used: [u64; 2]) -> Self {
        Self {
            seq,
            prev,
            vault: VAULT,
            device: DEVICE,
            kind: 1,
            details: put_details(seq),
            used,
            sig: Sig::Good,
            seal: Seal::Good,
            body_extra: None,
            plain: None,
            raw_sealed: None,
            envelope_items: 3,
        }
    }
}

/// `{-1 object_id, -2 object_version}`.
fn put_details(n: u64) -> Vec<u8> {
    map(&[
        (-1, bstr(&[u8::try_from(n % 200).expect("small") + 1; 16])),
        (-2, uint(1)),
    ])
}

fn plain_of(kind: u64, details: &[u8], used: [u64; 2]) -> Vec<u8> {
    map(&[
        (-1, uint(kind)),
        (-2, details.to_vec()),
        (-3, array(&[uint(used[0]), uint(used[1])])),
    ])
}

/// An entry built: its envelope, its hash and its length.
#[derive(Clone)]
struct Built {
    seq: u64,
    /// The signed body, the map of keys -1 to -7.
    body: Vec<u8>,
    envelope: Vec<u8>,
    hash: [u8; 32],
    kind: u64,
    used: [u64; 2],
}

impl Built {
    /// What is used after this entry (format spec 15: the bytes of entries by class).
    fn used_after(&self) -> [u64; 2] {
        let len = self.envelope.len() as u64;
        let mut used = self.used;
        if self.kind == 15 || self.kind == 18 {
            used[1] += len;
        } else {
            used[0] += len;
        }
        used
    }
}

/// The signature input of FS-13: `u8 len(label) ‖ label ‖ ctx ‖ signer ‖ u64be(len) ‖ body`.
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

fn build(spec: &Spec, stream: &mut Stream) -> Built {
    let plain = spec
        .plain
        .clone()
        .unwrap_or_else(|| plain_of(spec.kind, &spec.details, spec.used));
    let (key, seal_seq) = match spec.seal {
        Seal::Good => (LOG_KEY, spec.seq),
        Seal::OtherKey => (OTHER_LOG_KEY, spec.seq),
        Seal::ForSeq(n) => (LOG_KEY, n),
    };
    let aad = cx::aad(
        full("aad", "log-details"),
        &[&spec.vault, &seal_seq.to_be_bytes()],
    );
    let rand: [u8; 32] = stream.bytes();
    let nonce = cx::hedged_nonce(&key, &aad, &plain, &rand);
    let sealed = spec
        .raw_sealed
        .clone()
        .unwrap_or_else(|| cx::seal(&key, &aad, &plain, &nonce));
    let prev = match spec.prev {
        Prev::Null => null(),
        Prev::Hash(hash) => bstr(&hash),
    };
    let mut entries = vec![
        (-1, uint(spec.seq)),
        (-2, prev),
        (-3, bstr(&spec.vault)),
        (-4, bstr(&spec.device)),
        (-5, uint(1_700_000_000 + spec.seq)),
        (-6, uint(spec.seq)),
        (-7, bstr(&sealed)),
    ];
    if let Some((key, value)) = &spec.body_extra {
        entries.push((*key, value.clone()));
    }
    let body = map(&entries);
    let (seed, label, typ) = match spec.sig {
        Sig::Label(label) => (SIGNER_SEED, label, 0x21),
        Sig::Typ(typ) => (SIGNER_SEED, full("sig", "log-entry"), typ),
        Sig::OtherKey | Sig::Stranger => (OTHER_SEED, full("sig", "log-entry"), 0x21),
        Sig::Good | Sig::FlipBit => (SIGNER_SEED, full("sig", "log-entry"), 0x21),
    };
    let mut signature = sign(&seed, label, typ, &body);
    if matches!(spec.sig, Sig::FlipBit) {
        signature[40] ^= 1;
    }
    let signer = if matches!(spec.sig, Sig::OtherKey) {
        key_id(&SIGNER_SEED)
    } else {
        key_id(&seed)
    };
    let mut items = vec![bstr(&body), bstr(&signer), bstr(&signature)];
    match spec.envelope_items {
        2 => {
            items.pop();
        }
        4 => items.push(bstr(&[0])),
        _ => {}
    }
    let envelope = array(&items);
    let hash = cx::h(full("hash", "log-chain"), &envelope);
    Built {
        seq: spec.seq,
        body,
        envelope,
        hash,
        kind: spec.kind,
        used: spec.used,
    }
}

/// `n` good entries, each a Put, one after the other.
fn chain(n: u64, stream: &mut Stream) -> Vec<Built> {
    let mut out: Vec<Built> = Vec::new();
    for seq in 1..=n {
        let (prev, used) = match out.last() {
            None => (Prev::Null, [0, 0]),
            Some(last) => (Prev::Hash(last.hash), last.used_after()),
        };
        let mut spec = Spec::new(seq, prev, used);
        if seq == 1 {
            spec.prev = Prev::Null;
        }
        out.push(build(&spec, stream));
    }
    out
}

/// The entry after `last` with `edit` applied to its spec.
fn next(last: &Built, stream: &mut Stream, edit: impl FnOnce(&mut Spec)) -> Built {
    let mut spec = Spec::new(last.seq + 1, Prev::Hash(last.hash), last.used_after());
    edit(&mut spec);
    build(&spec, stream)
}

/// The segment file of `envelopes`: the preamble of type 0x0B and a CBOR array.
fn segment_of(envelopes: &[&Built]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = envelopes.iter().map(|b| b.envelope.clone()).collect();
    framed(&array(&items), 0x0B)
}

fn framed(body: &[u8], typ: u8) -> Vec<u8> {
    let mut file = Pre {
        typ,
        body_len: u32::try_from(body.len()).expect("small"),
        ..Pre::KEYRING
    }
    .bytes();
    file.extend_from_slice(body);
    file
}

fn name_of(seq: u64, hash: &[u8; 32]) -> String {
    format!("log/{seq:020}-{}.chx", hex(hash))
}

/// A store of segments and the heads a walk is given.
struct World {
    segments: Vec<(String, Vec<u8>)>,
    head: (u64, [u8; 32]),
    seen: Option<(u64, [u8; 32])>,
    certified: bool,
}

impl World {
    /// Every entry in a segment of its own, the last one the head.
    fn of(built: &[Built]) -> Self {
        Self {
            segments: built
                .iter()
                .map(|b| (name_of(b.seq, &b.hash), segment_of(&[b])))
                .collect(),
            head: built.last().map_or((1, [0; 32]), |b| (b.seq, b.hash)),
            seen: None,
            certified: true,
        }
    }

    fn without(mut self, seq: u64) -> Self {
        let prefix = format!("log/{seq:020}-");
        self.segments.retain(|(name, _)| !name.starts_with(&prefix));
        self
    }

    fn seen(mut self, seq: u64, hash: [u8; 32]) -> Self {
        self.seen = Some((seq, hash));
        self
    }

    fn uncertified(mut self) -> Self {
        self.certified = false;
        self
    }
}

/// The names of the inputs that hold a segment's name and its file.
const NAMES: [(&str, &str); 8] = [
    ("name1", "segment1"),
    ("name2", "segment2"),
    ("name3", "segment3"),
    ("name4", "segment4"),
    ("name5", "segment5"),
    ("name6", "segment6"),
    ("name7", "segment7"),
    ("name8", "segment8"),
];

fn head_text(seq: u64, hash: &[u8; 32]) -> String {
    format!("{seq}:{}", hex(hash))
}

fn case(
    comment: &'static str,
    flags: &[&'static str],
    expect: &'static str,
    world: World,
    number: i64,
) -> TestCase {
    let mut inputs = vec![
        ("logKey", Input::bytes(&LOG_KEY)),
        ("vaultId", Input::bytes(&VAULT)),
        ("signerKey", Input::bytes(&public(&SIGNER_SEED))),
        ("deviceId", Input::bytes(&DEVICE)),
        (
            "lookup",
            Input::text(if world.certified { "certified" } else { "none" }),
        ),
        ("head", Input::Text(head_text(world.head.0, &world.head.1))),
    ];
    if let Some((seq, hash)) = &world.seen {
        inputs.push(("seen", Input::Text(head_text(*seq, hash))));
    }
    assert!(
        world.segments.len() <= NAMES.len(),
        "more segments than input names"
    );
    for ((name_key, file_key), (name, file)) in NAMES.iter().zip(world.segments) {
        inputs.push((name_key, Input::Text(name)));
        inputs.push((file_key, Input::Bytes(file)));
    }
    let output = if expect == "Ok" {
        "entries"
    } else {
        "failedAt"
    };
    TestCase::new(comment, flags, expect, inputs).with_extra_output(output, Input::Int(number))
}

/// A store of one file under the name of an entry 1 with hash `hash`, whatever the file holds.
fn one_file(hash: [u8; 32], file: Vec<u8>) -> World {
    World {
        segments: vec![(name_of(1, &hash), file)],
        head: (1, hash),
        seen: None,
        certified: true,
    }
}

/// A store of entry 1 and an entry 2 built by `edit` after it; the head is entry 2.
fn two(first: &Built, second: &Built) -> World {
    World::of(&[first.clone(), second.clone()])
}

#[rustfmt::skip]
fn chain_tests(stream: &mut Stream) -> Vec<TestCase> {
    let three = chain(3, stream);
    let two_in_one = {
        let one = chain(1, stream);
        let second = next(&one[0], stream, |_| {});
        let third = next(&second, stream, |_| {});
        let fourth = next(&third, stream, |_| {});
        (one[0].clone(), second, third, fourth)
    };
    let mut tests = Vec::new();
    tests.push(case("one entry, the head of a log of one", &["ChainLink"], "Ok", World::of(&three[..1]), 1));
    tests.push(case("three entries in three segments", &["ChainLink"], "Ok", World::of(&three), 3));
    {
        let (one, second, third, fourth) = &two_in_one;
        let mut world = World::of(std::slice::from_ref(one));
        world.segments.push((name_of(fourth.seq, &fourth.hash), segment_of(&[second, third, fourth])));
        world.head = (fourth.seq, fourth.hash);
        tests.push(case("a segment of three entries after a segment of one", &["ChainLink", "SegmentFile"], "Ok", world, 4));
    }
    tests.push(case("the head a device saw is the head", &["ChainLink", "HeadSeen"], "Ok", World::of(&three).seen(3, three[2].hash), 3));
    tests.push(case("the head a device saw is an older entry of the chain", &["ChainLink", "HeadSeen"], "Ok", World::of(&three).seen(2, three[1].hash), 3));
    {
        let grease = next(&three[1], stream, |s| { s.kind = 0x1A1A; s.details = map(&[]); });
        let unknown = next(&grease, stream, |s| { s.kind = 22; s.details = map(&[]); });
        let approval = next(&unknown, stream, |s| { s.kind = 18; s.details = map(&[]); });
        let policy = next(&approval, stream, |s| { s.kind = 15; s.details = map(&[]); });
        let mut all = three[..2].to_vec();
        all.extend([grease, unknown, approval, policy]);
        tests.push(case("a GREASE kind, an unknown kind, an approval and a policy change are read and counted", &["KindGrease", "Quota"], "Ok", World::of(&all), 6));
    }
    // A log that has been cut.
    tests.push(case("the head has no segment", &["ChainBroken"], "Rollback", World::of(&three).without(3), 3));
    tests.push(case("a segment in the middle is missing", &["ChainBroken"], "Rollback", World::of(&three).without(2), 2));
    tests.push(case("the first segment is missing", &["ChainBroken"], "Rollback", World::of(&three).without(1), 1));
    {
        let gap = next(&three[1], stream, |s| s.seq = 4);
        let mut world = World::of(&three[..1]);
        world.segments.push((name_of(4, &gap.hash), segment_of(&[&three[0], &gap])));
        world.head = (4, gap.hash);
        tests.push(case("two entries in one segment whose sequence numbers skip one", &["ChainBroken", "SegmentFile"], "Rollback", world, 4));
    }
    {
        let bad = next(&three[0], stream, |s| s.prev = Prev::Hash([0x77; 32]));
        let mut world = World::of(&three[..1]);
        world.segments = vec![(name_of(2, &bad.hash), segment_of(&[&three[0], &bad]))];
        world.head = (2, bad.hash);
        tests.push(case("an entry whose previous hash is not the hash of the entry before it", &["ChainBroken", "SegmentFile"], "Rollback", world, 2));
        let mut world = World::of(&three[..1]);
        world.segments.push((name_of(2, &bad.hash), segment_of(&[&bad])));
        world.head = (2, bad.hash);
        tests.push(case("an entry that names a previous entry the store does not hold", &["ChainBroken"], "Rollback", world, 1));
    }
    // Freshness against what a device saw.
    tests.push(case("the log ends below the head a device saw", &["HeadSeen"], "Rollback", World::of(&three[..2]).seen(3, three[2].hash), 2));
    tests.push(case("another entry at the sequence number a device saw", &["HeadSeen", "Fork"], "Fork", World::of(&three).seen(2, [0x55; 32]), 2));
    {
        let other = next(&three[0], stream, |s| s.details = put_details(99));
        let mut world = World::of(&three[..1]);
        world.segments.push((name_of(2, &other.hash), segment_of(&[&other])));
        world.head = (2, other.hash);
        world = world.seen(2, three[1].hash);
        tests.push(case("two valid histories that branch after entry 1, the device saw the other", &["Fork", "HeadSeen"], "Fork", world, 2));
    }
    tests
}

/// A store of one entry built from `spec`, named for sequence number 1 whatever the entry says.
fn alone(spec: &Spec, stream: &mut Stream) -> World {
    let built = build(spec, stream);
    one_file(built.hash, segment_of(&[&built]))
}

#[rustfmt::skip]
#[expect(clippy::vec_init_then_push, reason = "one test after the other, each with its comment")]
fn entry_tests(stream: &mut Stream) -> Vec<TestCase> {
    let first = chain(1, stream).remove(0);
    let spec1 = |edit: fn(&mut Spec)| { let mut s = Spec::new(1, Prev::Null, [0, 0]); edit(&mut s); s };
    let mut tests = Vec::new();
    // The signature, over the raw body, under the label and context of an entry.
    tests.push(case("a changed bit of the signature", &["Signature"], "Signature", alone(&spec1(|s| s.sig = Sig::FlipBit), stream), 1));
    tests.push(case("a signature made under the manifest label", &["Signature", "Confusion"], "Signature", alone(&spec1(|s| s.sig = Sig::Label("crypthix/v0/sig/manifest")), stream), 1));
    tests.push(case("a signature made under the context of a manifest (0x20)", &["Signature", "Confusion"], "Signature", alone(&spec1(|s| s.sig = Sig::Typ(0x20)), stream), 1));
    tests.push(case("a signature made under the context of a root file (0x09)", &["Signature", "Confusion"], "Signature", alone(&spec1(|s| s.sig = Sig::Typ(0x09)), stream), 1));
    tests.push(case("another key's signature under the certified key's ID", &["Signature"], "Signature", alone(&spec1(|s| s.sig = Sig::OtherKey), stream), 1));
    tests.push(case("a key that no certificate with sign-log holds", &["Signer"], "CertChain", alone(&spec1(|s| s.sig = Sig::Stranger), stream), 1));
    {
        let mut world = World::of(&chain(1, stream));
        world = world.uncertified();
        tests.push(case("the lookup knows no signer at all", &["Signer"], "CertChain", world, 1));
    }
    // Who and which vault the entry names.
    tests.push(case("a device ID that is not the certified device's", &["EntryBinding", "Signer"], "Binding", alone(&spec1(|s| s.device = [0x45; 16]), stream), 1));
    tests.push(case("a vault ID that is not this vault's", &["EntryBinding"], "Binding", alone(&spec1(|s| s.vault = [0x98; 16]), stream), 1));
    // The fields.
    tests.push(case("sequence number 0", &["Fields"], "ZeroValue", alone(&spec1(|s| s.seq = 0), stream), 1));
    tests.push(case("a previous hash on entry 1", &["Fields"], "Schema", alone(&spec1(|s| s.prev = Prev::Hash([3; 32])), stream), 1));
    {
        let late = next(&first, stream, |s| s.prev = Prev::Null);
        tests.push(case("no previous hash after entry 1", &["Fields"], "Schema", two(&first, &late), 2));
        let zero = next(&first, stream, |s| s.prev = Prev::Hash([0; 32]));
        tests.push(case("a previous hash of zeros", &["Fields"], "ZeroValue", two(&first, &zero), 2));
        let wrong_used = next(&first, stream, |s| s.used = [0, 0]);
        tests.push(case("the bytes used do not add up from entry to entry", &["Quota"], "Binding", two(&first, &wrong_used), 2));
        let moved = next(&first, stream, |s| s.seal = Seal::ForSeq(3));
        tests.push(case("a body sealed for another sequence number", &["Sealed"], "Decrypt", two(&first, &moved), 2));
    }
    tests.push(case("a body sealed under another log key", &["Sealed"], "Decrypt", alone(&spec1(|s| s.seal = Seal::OtherKey), stream), 1));
    // Unknown keys of the signed map.
    tests.push(case("an unknown critical key in the signed map", &["Critical"], "UnknownCritical", alone(&spec1(|s| s.body_extra = Some((-8, uint(1)))), stream), 1));
    tests.push(case("an unknown non-critical key in the signed map", &["Critical"], "Ok", alone(&spec1(|s| s.body_extra = Some((9, uint(1)))), stream), 1));
    tests.push(case("a positive GREASE key in the signed map", &["Critical", "KindGrease"], "Ok", alone(&spec1(|s| s.body_extra = Some((0x1A1A, uint(1)))), stream), 1));
    // The sealed body.
    let plain = |edit: fn(&mut Spec)| {
        let mut s = Spec::new(1, Prev::Null, [0, 0]);
        edit(&mut s);
        s
    };
    tests.push(case("an unknown critical key in the sealed body", &["Critical", "Sealed"], "UnknownCritical", alone(&plain(|s| s.plain = Some(map(&[(-1, uint(1)), (-2, map(&[])), (-3, array(&[uint(0), uint(0)])), (-4, uint(1))]))), stream), 1));
    tests.push(case("a sealed body with no count of bytes used", &["Sealed"], "Schema", alone(&plain(|s| s.plain = Some(map(&[(-1, uint(1)), (-2, map(&[]))]))), stream), 1));
    tests.push(case("a kind written as text", &["Sealed"], "Schema", alone(&plain(|s| s.plain = Some(map(&[(-1, vec![0x61, b'1']), (-2, map(&[])), (-3, array(&[uint(0), uint(0)]))]))), stream), 1));
    tests.push(case("three counts of bytes used", &["Sealed"], "Schema", alone(&plain(|s| s.plain = Some(map(&[(-1, uint(1)), (-2, map(&[])), (-3, array(&[uint(0), uint(0), uint(0)]))]))), stream), 1));
    tests.push(case("details of exactly 4,096 bytes", &["DetailsBound"], "Ok", alone(&plain(|s| s.details = bstr(&[0; 4093])), stream), 1));
    tests.push(case("details of 4,097 bytes", &["DetailsBound"], "Limit", alone(&plain(|s| s.details = bstr(&[0; 4094])), stream), 1));
    tests.push(case("details that are not deterministic CBOR (a non-minimal integer)", &["DetailsBound", "Sealed"], "NonCanonical", alone(&plain(|s| s.details = vec![0x18, 0x01]), stream), 1));
    // Quotas (M-31): each class has its own.
    tests.push(case("an ordinary entry when the ordinary quota is used", &["Quota"], "Limit", alone(&plain(|s| s.used = [ORDINARY_QUOTA, 0]), stream), 1));
    tests.push(case("an approval when the protected quota is used", &["Quota"], "Limit", alone(&plain(|s| { s.used = [0, PROTECTED_QUOTA]; s.kind = 18; s.details = map(&[]); }), stream), 1));
    tests.push(case("an ordinary entry that starts from a count that is not zero", &["Quota"], "Binding", alone(&plain(|s| s.used = [0, PROTECTED_QUOTA]), stream), 1));
    // The envelope.
    tests.push(case("an envelope of two items", &["EntryShape"], "Schema", alone(&plain(|s| s.envelope_items = 2), stream), 1));
    tests.push(case("an envelope of four items", &["EntryShape"], "Schema", alone(&plain(|s| s.envelope_items = 4), stream), 1));
    tests.push(case("an envelope over 8,192 bytes", &["EntryShape", "DetailsBound"], "Limit", alone(&plain(|s| s.body_extra = Some((7000, bstr(&[0; 9000])))), stream), 1));
    tests
}

/// Inputs for the `log_segment` target's modes 1 (the signed body of entry 1) and 2 (the plaintext
/// of its sealed body): the target signs and seals them itself, so these start the fuzzer on
/// bodies that reach the decode and the sealed fields. `(name, mode, data)`.
pub(crate) fn fuzz_inputs() -> Vec<(&'static str, u8, Vec<u8>)> {
    let mut stream = Stream::new(&SEED, "fuzz inputs");
    let spec = |edit: &dyn Fn(&mut Spec)| {
        let mut s = Spec::new(1, Prev::Null, [0, 0]);
        edit(&mut s);
        s
    };
    let body = |s: &Spec, stream: &mut Stream| build(s, stream).body;
    let plain = |kind: u64, details: &[u8], used: [u64; 2]| plain_of(kind, details, used);
    vec![
        ("body-good", 1, body(&spec(&|_| {}), &mut stream)),
        (
            "body-critical-key",
            1,
            body(&spec(&|s| s.body_extra = Some((-8, uint(1)))), &mut stream),
        ),
        (
            "body-non-critical-key",
            1,
            body(&spec(&|s| s.body_extra = Some((9, uint(1)))), &mut stream),
        ),
        (
            "body-prev-on-one",
            1,
            body(&spec(&|s| s.prev = Prev::Hash([3; 32])), &mut stream),
        ),
        (
            "body-other-vault",
            1,
            body(&spec(&|s| s.vault = [0x98; 16]), &mut stream),
        ),
        (
            "body-other-device",
            1,
            body(&spec(&|s| s.device = [0x45; 16]), &mut stream),
        ),
        (
            "body-sealed-at-cap",
            1,
            body(
                &spec(&|s| s.raw_sealed = Some(vec![0xaa; 4096 + 160])),
                &mut stream,
            ),
        ),
        (
            "body-sealed-over-cap",
            1,
            body(
                &spec(&|s| s.raw_sealed = Some(vec![0xaa; 4096 + 161])),
                &mut stream,
            ),
        ),
        ("plain-good", 2, plain(1, &put_details(1), [0, 0])),
        (
            "plain-details-at-cap",
            2,
            plain(1, &bstr(&[0; 4093]), [0, 0]),
        ),
        (
            "plain-details-over-cap",
            2,
            plain(1, &bstr(&[0; 4094]), [0, 0]),
        ),
        (
            "plain-details-not-canonical",
            2,
            plain(1, &[0x18, 0x01], [0, 0]),
        ),
        ("plain-grease-kind", 2, plain(0x1A1A, &map(&[]), [0, 0])),
        ("plain-approval", 2, plain(18, &map(&[]), [0, 0])),
        (
            "plain-quota-full",
            2,
            plain(1, &put_details(1), [ORDINARY_QUOTA, 0]),
        ),
        (
            "plain-critical-key",
            2,
            map(&[
                (-1, uint(1)),
                (-2, map(&[])),
                (-3, array(&[uint(0), uint(0)])),
                (-4, uint(1)),
            ]),
        ),
        ("plain-no-used", 2, map(&[(-1, uint(1)), (-2, map(&[]))])),
        (
            "plain-kind-text",
            2,
            map(&[
                (-1, vec![0x61, b'1']),
                (-2, map(&[])),
                (-3, array(&[uint(0), uint(0)])),
            ]),
        ),
    ]
}

#[rustfmt::skip]
fn segment_tests(stream: &mut Stream) -> Vec<TestCase> {
    let three = chain(3, stream);
    let good = segment_of(&[&three[0]]);
    let one = &three[0];
    let mut tests = Vec::new();
    let with_pre = |typ: u8, flags: u16, fmt: u16, sv: u8, body: &[u8]| {
        let mut file = Pre { typ, body_len: u32::try_from(body.len()).expect("small"), fmt, suite: 1, sv, flags }.bytes();
        file.extend_from_slice(body);
        file
    };
    let body = array(std::slice::from_ref(&one.envelope));
    tests.push(case("a segment of the type of a shard", &["SegmentFile"], "NameMismatch", one_file(one.hash, with_pre(0x08, 0, 0, 1, &body)), 1));
    tests.push(case("a segment with non-zero preamble flags", &["SegmentFile"], "Flags", one_file(one.hash, with_pre(0x0B, 1, 0, 1, &body)), 1));
    tests.push(case("a segment of another format version", &["SegmentFile"], "UnsupportedFormat", one_file(one.hash, with_pre(0x0B, 0, 1, 1, &body)), 1));
    tests.push(case("a segment of another struct version", &["SegmentFile"], "UnsupportedStruct", one_file(one.hash, with_pre(0x0B, 0, 0, 2, &body)), 1));
    tests.push(case("a segment with a byte after its body", &["SegmentFile"], "TrailingBytes", one_file(one.hash, [good.clone(), vec![0]].concat()), 1));
    tests.push(case("a segment cut short", &["SegmentFile"], "Truncated", one_file(one.hash, good[..good.len() - 1].to_vec()), 1));
    tests.push(case("a segment with an empty array", &["SegmentFile"], "Schema", one_file(one.hash, with_pre(0x0B, 0, 0, 1, &[0x80])), 1));
    tests.push(case("a segment whose array head declares 2^20 + 1 items and holds none", &["SegmentBound"], "Limit", one_file(one.hash, with_pre(0x0B, 0, 0, 1, &[0x9a, 0x00, 0x10, 0x00, 0x01])), 1));
    {
        let mut many = vec![0x99, 0x10, 0x01];
        many.extend(std::iter::repeat_n(0x00, 4097));
        tests.push(case("a segment of 4,097 items", &["SegmentBound"], "Limit", one_file(one.hash, with_pre(0x0B, 0, 0, 1, &many)), 1));
    }
    tests.push(case("a segment whose item is a number and not an envelope", &["SegmentFile", "EntryShape"], "Schema", one_file(one.hash, with_pre(0x0B, 0, 0, 1, &array(&[uint(1)]))), 1));
    {
        let mut world = World::of(&three);
        let other = segment_of(&[&three[1]]);
        world.segments[2] = (name_of(3, &three[2].hash), other);
        tests.push(case("the file of entry 2 under the name of entry 3", &["Name"], "NameMismatch", world, 3));
    }
    {
        let mut world = World::of(&three);
        let name = name_of(3, &[0x66; 32]);
        world.segments[2].0 = name;
        world.head = (3, [0x66; 32]);
        tests.push(case("the file of entry 3 under a name with another hash", &["Name"], "NameMismatch", world, 3));
    }
    tests
}

/// The length of the envelope of the entry `spec` builds.
fn envelope_len(spec: &Spec) -> usize {
    build(spec, &mut Stream::new(&SEED, "probe")).envelope.len()
}

/// The exact value of each cap, and one above (FS-11, M-31, M-62): the sealed body, the whole
/// envelope, the count of entries in a segment and the quota of each class. A segment of 4,096
/// valid entries is too large for a vector file (about 1.4 MB), so its count is pinned by items
/// that fail on their own shape: the count passes and the first item is refused.
#[rustfmt::skip]
fn cap_tests(stream: &mut Stream) -> Vec<TestCase> {
    let spec1 = |edit: &dyn Fn(&mut Spec)| { let mut s = Spec::new(1, Prev::Null, [0, 0]); edit(&mut s); s };
    let mut tests = Vec::new();
    // The sealed body: 4,256 bytes reach the seal and fail it, 4,257 are `Limit` before it opens.
    let sealed_at = 4096 + 160;
    tests.push(case("a sealed body of exactly 4,256 bytes reaches the seal", &["CapExact"], "Decrypt", alone(&spec1(&|s| s.raw_sealed = Some(vec![0xaa; sealed_at])), stream), 1));
    tests.push(case("a sealed body of 4,257 bytes", &["CapExact"], "Limit", alone(&spec1(&|s| s.raw_sealed = Some(vec![0xaa; sealed_at + 1])), stream), 1));
    // The envelope: a valid entry of exactly 8,192 bytes reads, one of 8,193 is `Limit`.
    let padded = |extra: usize| spec1(&|s| s.body_extra = Some((7000, bstr(&vec![0; extra]))));
    let extra = 1000 + (8192 - envelope_len(&padded(1000)));
    assert_eq!(envelope_len(&padded(extra)), 8192, "the padding reaches the cap exactly");
    assert_eq!(envelope_len(&padded(extra + 1)), 8193, "one byte more");
    tests.push(case("a valid entry of exactly 8,192 bytes", &["CapExact"], "Ok", alone(&padded(extra), stream), 1));
    tests.push(case("a valid entry of 8,193 bytes", &["CapExact"], "Limit", alone(&padded(extra + 1), stream), 1));
    // The count of entries: 4,096 items pass the count (the first item is a number and not an
    // envelope).
    {
        let one = chain(1, stream).remove(0);
        let mut items = vec![0x99, 0x10, 0x00];
        items.extend(std::iter::repeat_n(0x00, 4096));
        let world = one_file(one.hash, framed(&items, 0x0B));
        tests.push(case("a segment of exactly 4,096 items passes the count, its first item is not an envelope", &["CapExact", "SegmentBound"], "Schema", world, 1));
    }
    // The quotas: an entry whose bytes end exactly at the quota passes the quota check (the
    // chain then refuses a count that is not 0 at entry 1: `Binding`), one byte more is `Limit`.
    let ordinary = envelope_len(&spec1(&|s| s.used = [ORDINARY_QUOTA - 1000, 0]));
    let ordinary_at = (ORDINARY_QUOTA - ordinary as u64, ordinary);
    tests.push(case("an ordinary entry whose bytes end exactly at the ordinary quota", &["CapExact", "Quota"], "Binding", alone(&spec1(&|s| s.used = [ordinary_at.0, 0]), stream), 1));
    tests.push(case("an ordinary entry that ends one byte past the ordinary quota", &["CapExact", "Quota"], "Limit", alone(&spec1(&|s| s.used = [ordinary_at.0 + 1, 0]), stream), 1));
    let protected = |used: u64| spec1(&|s| { s.used = [0, used]; s.kind = 18; s.details = map(&[]); });
    let protected_len = envelope_len(&protected(PROTECTED_QUOTA - 1000)) as u64;
    tests.push(case("an approval whose bytes end exactly at the protected quota", &["CapExact", "Quota"], "Binding", alone(&protected(PROTECTED_QUOTA - protected_len), stream), 1));
    tests.push(case("an approval that ends one byte past the protected quota", &["CapExact", "Quota"], "Limit", alone(&protected(PROTECTED_QUOTA - protected_len + 1), stream), 1));
    tests
}

#[rustfmt::skip]
pub(crate) fn set() -> VectorSet {
    let mut stream = Stream::new(&SEED, "log");
    let mut tests = chain_tests(&mut stream);
    tests.extend(entry_tests(&mut stream));
    tests.extend(segment_tests(&mut stream));
    tests.extend(cap_tests(&mut stream));
    VectorSet {
        file: "tv-19-log-chain.json",
        set: "TV-19",
        structure: "genome-log-chain",
        seed: Some(SEED),
        extra: vec![
            ("logKey", "32 bytes of 0x19; the vault is 16 bytes of 0x99, the device 16 bytes of 0x44"),
            ("signerSeed", "32 bytes of 0x91; its public key is the input signerKey, certified for deviceId with sign-log"),
            ("limits", "segment 4,096 entries, entry 8,192 bytes, details 4,096 bytes, quotas 256 MiB ordinary and 16 MiB protected"),
        ],
        notes: vec![
            ("ChainLink", &["FS-84", "FS-85", "M-40", "M-60", "T-41"], "Entries are hash-chained from the head a root commits to back to entry 1"),
            ("SegmentFile", &["FS-07", "FS-92", "M-62", "T-39"], "The segment file: preamble, type 0x0B, one CBOR array of envelopes"),
            ("HeadSeen", &["FS-81", "FS-85", "M-60", "T-41", "T-44"], "The head a device saw must be on the chain and not ahead of it"),
            ("KindGrease", &["FS-22", "M-33"], "A GREASE kind or an unknown kind is read, counted and kept, never refused"),
            ("Quota", &["FS-85", "M-31", "M-64", "T-76", "T-113"], "Approvals and policy changes have a quota of their own, and every entry carries the bytes used before it"),
            ("ChainBroken", &["FS-85", "M-60", "T-41", "T-110"], "A missing segment, a gap or a broken hash link is a rollback of the log"),
            ("Fork", &["FS-85", "M-60", "T-44", "T-111"], "Another entry at the sequence number a device saw is a fork"),
            ("Signature", &["FS-13", "FS-14", "M-14", "M-60", "T-34", "T-112"], "The signature is checked on the raw body before the body is read, strictly"),
            ("Confusion", &["FS-13", "M-37", "T-112"], "A signature made for another structure is never valid for an entry"),
            ("Signer", &["FS-76", "FS-84", "M-14", "T-34", "T-112"], "Only a key that a verified certificate holds with sign-log signs entries"),
            ("EntryBinding", &["FS-76", "FS-84", "M-8", "T-35"], "The entry names the vault and the device its signer is certified for"),
            ("Fields", &["FS-03", "FS-04", "FS-84", "FS-85", "T-83"], "Sequence numbers, hashes and IDs: zero values and the previous hash"),
            ("Sealed", &["FS-27", "FS-84", "M-8", "M-61", "T-35", "T-59"], "The body is sealed under the log key with the vault and the sequence number in its AAD"),
            ("Critical", &["FS-20", "FS-22", "M-33"], "Unknown critical keys are refused, unknown non-critical and GREASE keys ignored"),
            ("DetailsBound", &["FS-11", "M-62", "T-39"], "Details and entries are bounded before they are decrypted or kept"),
            ("EntryShape", &["FS-13", "M-62", "T-39"], "The envelope is an array of a body, a key ID and a signature"),
            ("SegmentBound", &["FS-11", "M-62", "T-39"], "The count of entries is decided from the array head, before anything is read"),
            ("Name", &["FS-92", "M-60", "T-86"], "A segment is named by its last entry; the file must be that entry's"),
            ("CapExact", &["FS-11", "M-31", "M-62", "T-39", "T-113"], "Each cap at exactly its value and one above: the sealed body, the entry, the count of a segment and the quota of each class"),
        ],
        groups: vec![("ChainWalk", tests)],
    }
}

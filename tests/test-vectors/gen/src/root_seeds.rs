//! Seeds for the `root_open` fuzz target: whole signed roots, clear bodies and sealed plaintexts
//! of the signed vault root (format spec 14.1), written by hand from the spec.
//!
//! They are seeds, not a vector set: TV-15 comes with the key hierarchy and the local backend
//! (E6 and the store), and keeps its own rows. These use the same independent code as the
//! vectors (the CBOR writer, `H`, `KDF`, CX-AEAD, Padmé and the signature input of FS-13), so
//! the target starts from roots that open, and from each rule broken once.
//!
//! The input of the target is `mode ‖ last ‖ data` (see its documentation): `last` 0 is no state,
//! 1 root 1 (hash `[0x21; 32]`), 2 root 5 (`[0x25; 32]`), 3 root 2 (`[0x22; 32]`).

use ed25519_dalek::SigningKey;
use ed25519_dalek::ed25519::signature::Signer;

use crate::pre::{Pre, pre};
use crate::seed::{Seed, SeedTarget};
use crate::{cbor, cx, labels, padme};

pub(crate) type Entries = Vec<(i64, Vec<u8>)>;

const VAULT: [u8; 16] = [1; 16];
const KEK: [u8; 32] = [5; 32];
const SEED: [u8; 32] = [8; 32];

pub(crate) fn with(entries: &Entries, key: i64, value: Vec<u8>) -> Entries {
    let mut out: Entries = entries.iter().filter(|e| e.0 != key).cloned().collect();
    out.push((key, value));
    out
}

pub(crate) fn without(entries: &Entries, key: i64) -> Entries {
    entries.iter().filter(|e| e.0 != key).cloned().collect()
}

pub(crate) fn blob_ref(n: u8) -> Vec<u8> {
    cbor::map(&[
        (-1, cbor::bstr(&[n; 32])),
        (-2, cbor::bstr(&[n; 32])),
        (-3, cbor::uint(2)),
    ])
}

fn record(n: u8) -> Vec<u8> {
    cbor::map(&[
        (-1, cbor::bstr(&[7; 16])),
        (-2, cbor::uint(u64::from(n))),
        (-3, cbor::uint(18)),
        (-4, cbor::uint(1)),
        (-5, cbor::uint(0)),
        (-6, cbor::array(&[cbor::bstr(&[8; 32])])),
        (-7, cbor::bstr(&[9; 32])),
        (-8, cbor::uint(2)),
        (-9, cbor::bstr(&[6; 104])),
        (-10, cbor::uint(2)),
    ])
}

fn located(n: u8) -> Vec<u8> {
    cbor::map(&[
        (-1, blob_ref(n)),
        (-2, record(n)),
        (-3, cbor::uint(0)),
        (-4, cbor::uint(200)),
    ])
}

pub(crate) fn tree_root(reference: Vec<u8>, level: u64, count: u64) -> Vec<u8> {
    cbor::map(&[
        (-1, reference),
        (-2, cbor::uint(level)),
        (-3, cbor::uint(count)),
    ])
}

/// An epoch set of `count` entries: epoch 2 is the active one (the world's file hash), the others
/// are retired, so a set of up to 64 entries is a root that opens.
fn epochs_n(count: u64) -> Vec<u8> {
    cbor::array(
        &(1..=count)
            .map(|n| match n {
                2 => epoch_entry(2, 12, 1),
                _ => epoch_entry(n, 11, 5),
            })
            .collect::<Vec<_>>(),
    )
}

fn epoch_entry(epoch: u64, hash: u8, state: u64) -> Vec<u8> {
    cbor::map(&[
        (-1, cbor::uint(epoch)),
        (-2, cbor::bstr(&[hash; 32])),
        (-3, cbor::uint(state)),
    ])
}

fn text(s: &str) -> Vec<u8> {
    let mut out = vec![0x60 | u8::try_from(s.len()).expect("short")];
    out.extend_from_slice(s.as_bytes());
    out
}

pub(crate) fn name(id: u8, s: &str) -> Vec<u8> {
    cbor::map(&[(-1, cbor::bstr(&[id; 16])), (-2, text(s))])
}

/// The sealed map of a root whose epoch 2 is active.
pub(crate) fn content() -> Entries {
    vec![
        (-1, tree_root(blob_ref(1), 2, 10)),
        (-2, tree_root(blob_ref(2), 1, 5)),
        (-3, tree_root(located(3), 0, 7)),
        (-4, tree_root(located(4), 0, 2)),
        (
            -5,
            cbor::array(&[epoch_entry(1, 11, 2), epoch_entry(2, 12, 1)]),
        ),
        (-6, cbor::uint(3)),
        (-7, tree_root(blob_ref(5), 0, 4)),
        (1, cbor::array(&[name(1, "laptop"), name(2, "")])),
        (
            5,
            cbor::array(&[cbor::map(&[
                (-1, cbor::bstr(&[9; 16])),
                (-2, cbor::uint(5)),
            ])]),
        ),
    ]
}

pub(crate) fn padded(map: &[u8]) -> Vec<u8> {
    let mut out = map.to_vec();
    out.resize(
        usize::try_from(padme::padme(map.len() as u64)).expect("small"),
        0,
    );
    out
}

/// `plaintext` sealed as the sealed part of root `seq`: `K_root_s` and the AAD of 14.1.
pub(crate) fn seal(seq: u64, plaintext: &[u8]) -> Vec<u8> {
    let key = cx::kdf(
        &KEK,
        None,
        labels::full("kdf", "root-seal"),
        &[VAULT.as_slice(), &seq.to_be_bytes()].concat(),
    );
    let aad = cx::aad(
        labels::full("aad", "root-seal"),
        &[&VAULT, &seq.to_be_bytes()],
    );
    let nonce = cx::hedged_nonce(&key, &aad, plaintext, &[0x42; 32]);
    cx::seal(&key, &aad, plaintext, &nonce)
}

pub(crate) fn features(compat: u64, ro_compat: u64, incompat: u64) -> Vec<u8> {
    cbor::map(&[
        (-1, cbor::uint(compat)),
        (-2, cbor::uint(ro_compat)),
        (-3, cbor::uint(incompat)),
    ])
}

/// The clear fields of root `seq`, with its sealed part under `K_root_s` of `seq`.
pub(crate) fn clear(seq: u64, prev: Option<u8>, sealed: &[u8]) -> Entries {
    vec![
        (-1, cbor::bstr(&VAULT)),
        (-2, cbor::uint(seq)),
        (-3, prev.map_or_else(cbor::null, |n| cbor::bstr(&[n; 32]))),
        (-4, cbor::uint(0)),
        (-5, cbor::uint(0)),
        (-6, cbor::uint(1)),
        (-7, features(0, 0, 0)),
        (-8, cbor::array(&[cbor::uint(2), cbor::bstr(&[12; 32])])),
        (-9, cbor::bstr(&[5; 32])),
        (-10, cbor::array(&[cbor::uint(6), cbor::bstr(&[7; 32])])),
        (
            -11,
            cbor::array(&[cbor::bstr(&[8; 16]), cbor::bstr(&[9; 32])]),
        ),
        (-12, cbor::uint(1_700_000_000)),
        (-13, cbor::bstr(sealed)),
    ]
}

pub(crate) fn genuine(seq: u64, prev: Option<u8>) -> Entries {
    clear(seq, prev, &seal(seq, &padded(&cbor::map(&content()))))
}

fn key_id() -> [u8; 32] {
    let public = SigningKey::from_bytes(&SEED).verifying_key().to_bytes();
    cx::h(labels::full("hash", "key-id"), &public)
}

/// The envelope signature of `body` (FS-13): `sig/root` over the preamble of type 0x09.
fn signature(body: &[u8]) -> [u8; 64] {
    let context = pre(0x09, 0)[..16].to_vec();
    let input = [
        cx::prefix(labels::full("sig", "root")),
        context,
        key_id().to_vec(),
        (body.len() as u64).to_be_bytes().to_vec(),
        body.to_vec(),
    ]
    .concat();
    SigningKey::from_bytes(&SEED).sign(&input).to_bytes()
}

pub(crate) fn file_of(body: &[u8]) -> Vec<u8> {
    let envelope = cbor::array(&[
        cbor::bstr(body),
        cbor::bstr(&key_id()),
        cbor::bstr(&signature(body)),
    ]);
    let head = Pre {
        typ: 0x09,
        body_len: u32::try_from(envelope.len()).expect("small"),
        ..Pre::KEYRING
    }
    .bytes();
    [head, envelope].concat()
}

fn seed(name: &str, mode: u8, last: u8, data: &[u8]) -> Seed {
    Seed {
        target: SeedTarget::RootOpen,
        name: format!("root-{name}"),
        bytes: [&[mode, last][..], data].concat(),
    }
}

/// Mode 0: whole files, genuine and damaged.
fn file_seeds(out: &mut Vec<Seed>) {
    let body = |entries: &Entries| cbor::map(entries);
    // Mode 0: whole files, genuine and damaged.
    let one = file_of(&body(&genuine(1, None)));
    let two = file_of(&body(&genuine(2, Some(0x21))));
    let four = file_of(&body(&genuine(4, Some(0x23))));
    let hand = file_of(&body(&clear(1, None, &[0xAB; 100])));
    let flip = |file: &[u8], at: usize| {
        let mut out = file.to_vec();
        out[at] ^= 1;
        out
    };
    out.push(seed("file-one", 0, 0, &one));
    out.push(seed("file-one-rollback-below-two", 0, 3, &one));
    out.push(seed("file-two-direct", 0, 1, &two));
    out.push(seed("file-two-unanchored", 0, 0, &two));
    out.push(seed("file-two-fork", 0, 3, &two));
    out.push(seed("file-four-gap", 0, 1, &four));
    out.push(seed("file-one-rollback", 0, 2, &one));
    out.push(seed("file-hand-built", 0, 0, &hand));
    out.push(seed("file-flipped-magic", 0, 0, &flip(&one, 0)));
    out.push(seed("file-flipped-type", 0, 0, &flip(&one, 12)));
    out.push(seed("file-flipped-length", 0, 0, &flip(&one, 19)));
    out.push(seed(
        "file-flipped-signature",
        0,
        0,
        &flip(&one, one.len() - 1),
    ));
    out.push(seed(
        "file-flipped-sealed",
        0,
        0,
        &flip(&one, one.len() - 120),
    ));
    out.push(seed("file-truncated", 0, 0, &one[..one.len() - 1]));
    out.push(seed(
        "file-trailing",
        0,
        0,
        &[one.as_slice(), &[0]].concat(),
    ));
}

type Case = (&'static str, u8, Entries);

fn case(name: &'static str, last: u8, entries: Entries) -> Case {
    (name, last, entries)
}

/// Sequence numbers, the chain hash and the vault.
fn clear_cases_chain() -> Vec<Case> {
    let (one, two) = (genuine(1, None), genuine(2, Some(0x21)));
    let bytes = cbor::bstr;
    vec![
        case("body-one", 0, one.clone()),
        case("body-two-direct", 1, two.clone()),
        case("body-two-unanchored", 0, two.clone()),
        case("body-two-same-sequence", 3, two.clone()),
        case("body-null-prev-at-two", 0, with(&two, -3, cbor::null())),
        case("body-prev-at-one", 0, with(&one, -3, bytes(&[0x21; 32]))),
        case("body-prev-zero", 0, with(&two, -3, bytes(&[0; 32]))),
        case("body-seq-zero", 0, with(&one, -2, cbor::uint(0))),
        case("body-vault-zero", 0, with(&one, -1, bytes(&[0; 16]))),
        case("body-vault-other", 0, with(&one, -1, bytes(&[2; 16]))),
        case("body-vault-short", 0, with(&one, -1, bytes(&[1; 15]))),
    ]
}

/// Format, suite, minimum format and feature bits.
fn clear_cases_format() -> Vec<Case> {
    let one = genuine(1, None);
    let set = |name, key, value| case(name, 0, with(&one, key, value));
    vec![
        set("body-format-1", -4, cbor::uint(1)),
        set("body-format-65536", -4, cbor::uint(65_536)),
        set("body-min-format-1", -5, cbor::uint(1)),
        set("body-suite-2", -6, cbor::uint(2)),
        set("body-incompat-bit", -7, features(0, 0, 8)),
        // An unknown ro_compat bit (2, erasure coding) is read; bit 0, the genome log, goes with
        // a log head in the sealed part, which this root has none of.
        set("body-ro-compat-bit", -7, features(0, 4, 0)),
        set("body-log-bit-without-head", -7, features(0, 1, 0)),
        set("body-compat-bit", -7, features(1 << 7, 0, 0)),
        set("body-grease-bits", -7, features(1 << 42, 1 << 58, 1 << 63)),
        set(
            "body-features-missing-key",
            -7,
            cbor::map(&[(-1, cbor::uint(0)), (-2, cbor::uint(0))]),
        ),
    ]
}

/// The commitments: epoch, config, device set, signer.
fn clear_cases_commitments() -> Vec<Case> {
    let one = genuine(1, None);
    let bytes = cbor::bstr;
    let pair = |first: Vec<u8>, second: &[u8]| cbor::array(&[first, cbor::bstr(second)]);
    let set = |name, key, value| case(name, 0, with(&one, key, value));
    vec![
        set("body-epoch-other", -8, pair(cbor::uint(3), &[12; 32])),
        set("body-epoch-zero", -8, pair(cbor::uint(0), &[12; 32])),
        set("body-epoch-hash-other", -8, pair(cbor::uint(2), &[13; 32])),
        set("body-config-hash-other", -9, bytes(&[6; 32])),
        set("body-device-set-seq-7", -10, pair(cbor::uint(7), &[7; 32])),
        set(
            "body-device-set-hash-other",
            -10,
            pair(cbor::uint(6), &[8; 32]),
        ),
        set("body-signer-other", -11, pair(bytes(&[9; 16]), &[9; 32])),
        set("body-cert-hash-other", -11, pair(bytes(&[8; 16]), &[3; 32])),
        set("body-issued-zero", -12, cbor::uint(0)),
    ]
}

/// Unknown keys and the sealed field.
fn clear_cases_other() -> Vec<Case> {
    let one = genuine(1, None);
    let sealed = seal(1, &padded(&cbor::map(&content())));
    let set = |name, key, value| case(name, 0, with(&one, key, value));
    vec![
        set("body-expires-at", 1, cbor::uint(1)),
        set("body-unknown-4096", 4096, cbor::uint(1)),
        set("body-grease-key", -0x0A0A, cbor::uint(1)),
        set("body-unknown-critical", -14, cbor::uint(1)),
        case("body-missing-sealed", 0, without(&one, -13)),
        set("body-short-sealed", -13, cbor::bstr(&sealed[..8])),
        set("body-empty-sealed", -13, cbor::bstr(&[])),
        set(
            "body-sealed-of-other-root",
            -13,
            cbor::bstr(&seal(2, &padded(&cbor::map(&content())))),
        ),
    ]
}

/// Mode 1: clear bodies, each rule broken once.
fn clear_seeds(out: &mut Vec<Seed>) {
    let body = |entries: &Entries| cbor::map(entries);
    let clear_cases: Vec<Case> = [
        clear_cases_chain(),
        clear_cases_format(),
        clear_cases_commitments(),
        clear_cases_other(),
    ]
    .concat();
    for (name, last, entries) in &clear_cases {
        out.push(seed(name, 1, *last, &body(entries)));
    }
}

type Plain = (&'static str, Entries);

fn plain(name: &'static str, entries: Entries) -> Plain {
    (name, entries)
}

/// Keys: known, unknown, reserved and missing.
fn plain_cases_keys() -> Vec<Plain> {
    let bytes = cbor::bstr;
    let mut cases = vec![
        plain("plain-valid", content()),
        plain("plain-no-gc", without(&content(), -7)),
        plain(
            "plain-unknown-keys",
            with(&with(&content(), 100, bytes(b"x")), 4096, cbor::uint(1)),
        ),
        plain(
            "plain-grease",
            with(
                &with(&content(), 0x0A0A, cbor::uint(1)),
                -0x0A0A,
                cbor::uint(1),
            ),
        ),
        plain("plain-counter-anchors", with(&content(), 4, cbor::map(&[]))),
        plain(
            "plain-log-head-without-bit",
            with(&content(), 2, cbor::uint(1)),
        ),
        plain(
            "plain-snapshot-set-without-bit",
            with(&content(), 3, cbor::uint(1)),
        ),
        plain(
            "plain-unknown-critical",
            with(&content(), -8, cbor::uint(1)),
        ),
    ];
    let missing: [(&'static str, i64); 8] = [
        ("plain-missing-index", -1),
        ("plain-missing-key-table", -2),
        ("plain-missing-location", -3),
        ("plain-missing-pack-table", -4),
        ("plain-missing-epochs", -5),
        ("plain-missing-keyring", -6),
        ("plain-missing-names", 1),
        ("plain-missing-superseded", 5),
    ];
    cases.extend(missing.map(|(name, key)| plain(name, without(&content(), key))));
    cases
}

/// Tree roots and counters.
fn plain_cases_trees() -> Vec<Plain> {
    let bytes = cbor::bstr;
    let no_epoch = cbor::map(&[(-1, bytes(&[1; 32])), (-2, bytes(&[1; 32]))]);
    vec![
        plain(
            "plain-index-level-15",
            with(&content(), -1, tree_root(blob_ref(1), 15, 1)),
        ),
        plain(
            "plain-index-level-16",
            with(&content(), -1, tree_root(blob_ref(1), 16, 1)),
        ),
        plain(
            "plain-key-table-level-16",
            with(&content(), -2, tree_root(blob_ref(2), 16, 1)),
        ),
        plain(
            "plain-location-no-epoch",
            with(&content(), -3, tree_root(no_epoch, 0, 1)),
        ),
        plain("plain-keyring-zero", with(&content(), -6, cbor::uint(0))),
        plain(
            "plain-keyring-over-32-bits",
            with(&content(), -6, cbor::uint(1 << 32)),
        ),
    ]
}

/// `count` device names with strictly ascending IDs (the first two bytes count up).
fn names(count: u16) -> Vec<u8> {
    let items: Vec<Vec<u8>> = (1..=count)
        .map(|n| {
            let mut id = [0u8; 16];
            id[..2].copy_from_slice(&n.to_be_bytes());
            cbor::map(&[(-1, cbor::bstr(&id)), (-2, text(""))])
        })
        .collect();
    cbor::array(&items)
}

/// `count` superseded share sets with distinct IDs, each superseded at time 5.
fn superseded(count: u16) -> Vec<u8> {
    let items: Vec<Vec<u8>> = (1..=count)
        .map(|n| {
            let mut id = [0u8; 16];
            id[..2].copy_from_slice(&n.to_be_bytes());
            cbor::map(&[(-1, cbor::bstr(&id)), (-2, cbor::uint(5))])
        })
        .collect();
    cbor::array(&items)
}

/// The epoch set, names and superseded share sets.
fn plain_cases_sets() -> Vec<Plain> {
    let epochs = |items: &[Vec<u8>]| with(&content(), -5, cbor::array(items));
    let zero_share = cbor::map(&[(-1, cbor::bstr(&[0; 16])), (-2, cbor::uint(1))]);
    vec![
        plain("plain-no-active-epoch", epochs(&[epoch_entry(1, 11, 2)])),
        plain(
            "plain-two-active-epochs",
            epochs(&[epoch_entry(1, 11, 1), epoch_entry(2, 12, 1)]),
        ),
        plain("plain-active-hash-other", epochs(&[epoch_entry(2, 13, 1)])),
        plain(
            "plain-epochs-unsorted",
            epochs(&[epoch_entry(2, 12, 1), epoch_entry(1, 11, 2)]),
        ),
        plain("plain-epoch-state-6", epochs(&[epoch_entry(2, 12, 6)])),
        plain(
            "plain-names-unsorted",
            with(&content(), 1, cbor::array(&[name(2, "b"), name(1, "a")])),
        ),
        plain(
            "plain-share-set-zero",
            with(&content(), 5, cbor::array(&[zero_share])),
        ),
        // The caps of a root's sealed part (v0.31): 256 device names and 64 superseded share
        // sets are read, one more of either is `Limit`.
        plain("plain-names-256", with(&content(), 1, names(256))),
        plain("plain-names-257", with(&content(), 1, names(257))),
        plain("plain-superseded-64", with(&content(), 5, superseded(64))),
        plain("plain-superseded-65", with(&content(), 5, superseded(65))),
        // The cap of the epoch set (v0.36): 64 entries are read, one more is `Limit`.
        plain("plain-epochs-64", with(&content(), -5, epochs_n(64))),
        plain("plain-epochs-65", with(&content(), -5, epochs_n(65))),
    ]
}

/// Mode 2: the plaintext of the sealed part.
fn plain_seeds(out: &mut Vec<Seed>) {
    let plain_cases: Vec<Plain> =
        [plain_cases_keys(), plain_cases_trees(), plain_cases_sets()].concat();
    for (name, entries) in &plain_cases {
        out.push(seed(name, 2, 0, &padded(&cbor::map(entries))));
    }
    let valid = padded(&cbor::map(&content()));
    let mut longer = valid.clone();
    longer.push(0);
    out.push(seed("plain-one-pad-byte-too-many", 2, 0, &longer));
    out.push(seed("plain-unpadded", 2, 0, &cbor::map(&content())));
    let mut dirty = valid.clone();
    let last = dirty.len() - 1;
    dirty[last] = 1;
    out.push(seed("plain-dirty-pad", 2, 0, &dirty));
    out.push(seed("plain-empty-map", 2, 0, &cbor::map(&[])));
}

/// The seeds of the `root_open` target.
pub(crate) fn seeds() -> Vec<Seed> {
    let mut out = Vec::new();
    file_seeds(&mut out);
    clear_seeds(&mut out);
    plain_seeds(&mut out);
    out
}

//! TV-15: root sequences per device, and the device state file (FS-78 to FS-82).
//!
//! The roots are whole signed files built by hand from the spec (the signed roots of
//! `root_seeds`: its own CBOR, `H`, `KDF`, CX-AEAD, Padmé and the signature input of FS-13), the
//! state files are written here from section 14.2, with the keyed BLAKE3 of this crate.
//!
//! The world every root case is read in: vault `[1; 16]`, one device `[8; 16]` with certificate
//! hash `[9; 32]` that signs with the Ed25519 seed `[8; 32]`, epoch 2 (file hash `[12; 32]`,
//! KEK `[5; 32]`), config hash `[5; 32]` with no features, device set 6 with hash `[7; 32]`.

use crate::cbor;
use crate::cx;
use crate::labels;
use crate::pre::pre;
use crate::root_seeds::{
    Entries, blob_ref, clear, content, file_of, genuine, padded, seal, tree_root, with, without,
};
use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

const STATE_KEY: [u8; 32] = [0x44; 32];
const OTHER_KEY: [u8; 32] = [0x45; 32];

/// What a device remembers, or nothing (`seq` 0).
#[derive(Clone, Copy)]
struct Last {
    seq: u64,
    hash: [u8; 32],
    min_format: u64,
    device_set_seq: u64,
    features: (u64, u64, u64),
}

const NOTHING: Last = Last {
    seq: 0,
    hash: [0; 32],
    min_format: 0,
    device_set_seq: 0,
    features: (0, 0, 0),
};

const fn after(seq: u64, hash_byte: u8) -> Last {
    Last {
        seq,
        hash: [hash_byte; 32],
        min_format: 0,
        device_set_seq: 6,
        features: (0, 0, 0),
    }
}

/// The world's variations: the signer's status and the config's pinned device set.
#[derive(Clone, Copy)]
struct World {
    revoked: bool,
    min_set_seq: u64,
    min_set_hash: [u8; 32],
    /// The config's `min_format_version` and feature bits, which a root must not go below.
    config_min_format: u64,
    config_features: (u64, u64, u64),
}

const WORLD: World = World {
    revoked: false,
    min_set_seq: 1,
    min_set_hash: [0x31; 32],
    config_min_format: 0,
    config_features: (0, 0, 0),
};

fn root_hash(file: &[u8]) -> [u8; 32] {
    cx::h(labels::full("hash", "root-chain"), file)
}

fn body_file(entries: &Entries) -> Vec<u8> {
    file_of(&cbor::map(entries))
}

/// The inputs every root case has: the file, what the device last accepted and the world.
fn root_inputs(file: &[u8], last: Last, world: World) -> Vec<(&'static str, Input)> {
    vec![
        ("file", Input::bytes(file)),
        (
            "lastSeq",
            Input::Int(i64::try_from(last.seq).expect("small")),
        ),
        ("lastHash", Input::bytes(&last.hash)),
        ("lastMinFormat", Input::Int(last.min_format.cast_signed())),
        (
            "lastDeviceSetSeq",
            Input::Int(last.device_set_seq.cast_signed()),
        ),
        (
            "lastFeaturesCompat",
            Input::Int(last.features.0.cast_signed()),
        ),
        (
            "lastFeaturesRoCompat",
            Input::Int(last.features.1.cast_signed()),
        ),
        (
            "lastFeaturesIncompat",
            Input::Int(last.features.2.cast_signed()),
        ),
        (
            "deviceStatus",
            Input::text(if world.revoked { "revoked" } else { "active" }),
        ),
        (
            "minDeviceSetSeq",
            Input::Int(world.min_set_seq.cast_signed()),
        ),
        ("minDeviceSetHash", Input::bytes(&world.min_set_hash)),
        (
            "configMinFormat",
            Input::Int(world.config_min_format.cast_signed()),
        ),
        (
            "configFeaturesCompat",
            Input::Int(world.config_features.0.cast_signed()),
        ),
        (
            "configFeaturesRoCompat",
            Input::Int(world.config_features.1.cast_signed()),
        ),
        (
            "configFeaturesIncompat",
            Input::Int(world.config_features.2.cast_signed()),
        ),
    ]
}

fn root_case(
    comment: &'static str,
    flags: &[&'static str],
    expect: &'static str,
    chain: Option<&'static str>,
    file: &[u8],
    last: Last,
    world: World,
) -> TestCase {
    let test = TestCase::new(comment, flags, expect, root_inputs(file, last, world));
    match chain {
        Some(chain) => test.with_extra_output("chain", Input::text(chain)),
        None => test,
    }
}

fn name_n(index: u16) -> Vec<u8> {
    let mut id = [1u8; 16];
    id[..2].copy_from_slice(&index.to_be_bytes());
    cbor::map(&[(-1, cbor::bstr(&id)), (-2, vec![0x61, b'd'])])
}

fn superseded_n(index: u16) -> Vec<u8> {
    let mut id = [2u8; 16];
    id[..2].copy_from_slice(&index.to_be_bytes());
    cbor::map(&[(-1, cbor::bstr(&id)), (-2, cbor::uint(5))])
}

fn epoch_entry(epoch: u64, hash: u8, state: u64) -> Vec<u8> {
    cbor::map(&[
        (-1, cbor::uint(epoch)),
        (-2, cbor::bstr(&[hash; 32])),
        (-3, cbor::uint(state)),
    ])
}

/// A root 1 whose epoch set lists `count` epochs: epoch 2 is the active one (the world's file
/// hash), epoch 1 and the ones after 2 are retired (state 5).
fn with_epochs(count: u64) -> Vec<u8> {
    let items: Vec<Vec<u8>> = (1..=count)
        .map(|n| match n {
            2 => epoch_entry(2, 12, 1),
            _ => epoch_entry(n, 11, 5),
        })
        .collect();
    let padded = padded(&cbor::map(&with(&content(), -5, cbor::array(&items))));
    body_file(&clear(1, None, &seal(1, &padded)))
}

/// A root 1 whose sealed part lists `names` device names and `superseded` share sets.
fn capped(names: u16, superseded: u16) -> Vec<u8> {
    let mut sealed = with(
        &content(),
        1,
        cbor::array(&(1..=names).map(name_n).collect::<Vec<_>>()),
    );
    sealed = with(
        &sealed,
        5,
        cbor::array(&(1..=superseded).map(superseded_n).collect::<Vec<_>>()),
    );
    let padded = padded(&cbor::map(&sealed));
    body_file(&clear(1, None, &seal(1, &padded)))
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn root_tests() -> Vec<TestCase> {
    let one = genuine(1, None);
    let two = genuine(2, Some(0x21));
    let four = genuine(4, Some(0x23));
    let (file_one, file_two, file_four) = (body_file(&one), body_file(&two), body_file(&four));
    let pair = |first: Vec<u8>, second: &[u8]| cbor::array(&[first, cbor::bstr(second)]);
    let seq = ["RootSequence"];
    let mut tests = vec![
        root_case(
            "the first root, no state",
            &seq,
            "Ok",
            Some("Start"),
            &file_one,
            NOTHING,
            WORLD,
        ),
        root_case(
            "a later root on a device with no state is accepted, unanchored (W5)",
            &["RootSequence", "Unanchored"],
            "Ok",
            Some("Unanchored"),
            &file_two,
            NOTHING,
            WORLD,
        ),
        root_case(
            "the next root after root 1",
            &seq,
            "Ok",
            Some("Direct"),
            &file_one_next(&file_two),
            after(1, 0x21),
            WORLD,
        ),
        root_case(
            "root 4 after root 1: two roots skipped",
            &seq,
            "Ok",
            Some("Gap"),
            &file_four,
            after(1, 0x21),
            WORLD,
        ),
        root_case(
            "the root the device already accepted",
            &seq,
            "Ok",
            Some("Same"),
            &file_two,
            Last {
                hash: root_hash(&file_two),
                ..after(2, 0)
            },
            WORLD,
        ),
        root_case(
            "an older root is served",
            &["Rollback"],
            "Rollback",
            None,
            &file_one,
            after(5, 0x25),
            WORLD,
        ),
        root_case(
            "another root at the sequence the device accepted",
            &["Fork"],
            "Fork",
            None,
            &file_two,
            after(2, 0x22),
            WORLD,
        ),
        root_case(
            "the next root names another predecessor",
            &["Fork"],
            "Fork",
            None,
            &file_two,
            after(1, 0x22),
            WORLD,
        ),
        root_case(
            "the device saw a newer device set",
            &["Rollback"],
            "Rollback",
            None,
            &file_two,
            Last {
                device_set_seq: 7,
                ..after(1, 0x21)
            },
            WORLD,
        ),
        root_case(
            "the device saw a higher minimum format",
            &["Downgrade"],
            "Downgrade",
            None,
            &file_two,
            Last {
                min_format: 1,
                ..after(1, 0x21)
            },
            WORLD,
        ),
        root_case(
            "the root lacks a feature bit the device has seen",
            &["Downgrade"],
            "Downgrade",
            None,
            &file_two,
            Last {
                features: (1 << 7, 0, 0),
                ..after(1, 0x21)
            },
            WORLD,
        ),
        root_case(
            "the root's minimum format is below the config's",
            &["Downgrade"],
            "Downgrade",
            None,
            &file_one,
            NOTHING,
            World {
                config_min_format: 1,
                ..WORLD
            },
        ),
        root_case(
            "the root's minimum format is above its own format",
            &["Downgrade"],
            "Downgrade",
            None,
            &body_file(&with(&one, -5, cbor::uint(1))),
            NOTHING,
            WORLD,
        ),
        root_case(
            "the root drops a feature bit the config has",
            &["Downgrade"],
            "Downgrade",
            None,
            &file_one,
            NOTHING,
            World {
                config_features: (1 << 7, 0, 0),
                ..WORLD
            },
        ),
        root_case(
            "old state restored: a copy of the state from before roots 3 and 4, root 5 is accepted with a gap (not detected in Phase 1, FS-81)",
            &["OldState"],
            "Ok",
            Some("Gap"),
            &body_file(&genuine(5, Some(0x24))),
            after(2, 0x22),
            WORLD,
        ),
        root_case(
            "the config pins a newer device set than the root names",
            &["DeviceSet"],
            "Rollback",
            None,
            &file_one,
            NOTHING,
            World {
                min_set_seq: 7,
                ..WORLD
            },
        ),
        root_case(
            "the root's device set is the config's minimum, with another hash",
            &["DeviceSet"],
            "Binding",
            None,
            &file_one,
            NOTHING,
            World {
                min_set_seq: 6,
                min_set_hash: [0x32; 32],
                ..WORLD
            },
        ),
        root_case(
            "the signer is revoked in the device set",
            &["Revoked"],
            "Revoked",
            None,
            &file_one,
            NOTHING,
            World {
                revoked: true,
                ..WORLD
            },
        ),
        root_case(
            "a root that names another config",
            &["Binding"],
            "Binding",
            None,
            &body_file(&with(&one, -9, cbor::bstr(&[6; 32]))),
            NOTHING,
            WORLD,
        ),
        root_case(
            "a root that names another device set",
            &["Binding"],
            "Binding",
            None,
            &body_file(&with(&one, -10, pair(cbor::uint(6), &[8; 32]))),
            NOTHING,
            WORLD,
        ),
        root_case(
            "a root that names another active epoch file",
            &["Binding"],
            "Binding",
            None,
            &body_file(&with(&one, -8, pair(cbor::uint(2), &[13; 32]))),
            NOTHING,
            WORLD,
        ),
        root_case(
            "signer fields that differ from the envelope's signer",
            &["Binding"],
            "Binding",
            None,
            &body_file(&with(&one, -11, pair(cbor::bstr(&[9; 16]), &[9; 32]))),
            NOTHING,
            WORLD,
        ),
        root_case(
            "signed, with a sealed part that is not a valid seal",
            &["Sealed"],
            "Decrypt",
            None,
            &body_file(&clear(1, None, &[0xAB; 100])),
            NOTHING,
            WORLD,
        ),
        root_case(
            "one bit of the signature changed",
            &["Signature"],
            "Signature",
            None,
            &flip(&file_one, file_one.len() - 1),
            NOTHING,
            WORLD,
        ),
        root_case(
            "256 device names",
            &["RootCaps"],
            "Ok",
            Some("Start"),
            &capped(256, 0),
            NOTHING,
            WORLD,
        ),
        root_case(
            "257 device names",
            &["RootCaps"],
            "Limit",
            None,
            &capped(257, 0),
            NOTHING,
            WORLD,
        ),
        root_case(
            "64 superseded share sets",
            &["RootCaps"],
            "Ok",
            Some("Start"),
            &capped(0, 64),
            NOTHING,
            WORLD,
        ),
        root_case(
            "65 superseded share sets",
            &["RootCaps"],
            "Limit",
            None,
            &capped(0, 65),
            NOTHING,
            WORLD,
        ),
        root_case(
            "64 epochs in the epoch set, one of them active",
            &["RootCaps"],
            "Ok",
            Some("Start"),
            &with_epochs(64),
            NOTHING,
            WORLD,
        ),
        root_case(
            "65 epochs in the epoch set",
            &["RootCaps"],
            "Limit",
            None,
            &with_epochs(65),
            NOTHING,
            WORLD,
        ),
    ];
    // The sealed part with its names and share sets taken out is still a root.
    let bare = {
        let sealed = without(&without(&content(), 1), 5);
        body_file(&clear(1, None, &seal(1, &padded(&cbor::map(&sealed)))))
    };
    tests.push(root_case(
        "a sealed part with no device names and no superseded share sets: both are written by every writer, an empty list as an empty array",
        &["Schema"],
        "Schema",
        None,
        &bare,
        NOTHING,
        WORLD,
    ));
    tests
}

/// Root 2 of the generator's chain, as the file a device sees after root 1.
fn file_one_next(file_two: &[u8]) -> Vec<u8> {
    file_two.to_vec()
}

fn flip(file: &[u8], at: usize) -> Vec<u8> {
    let mut out = file.to_vec();
    out[at] ^= 1;
    out
}

/// The map of a state file: `last` for key -1 and the other fields of 14.2.
fn state_map(entries: &Entries) -> Vec<u8> {
    cbor::map(entries)
}

fn slot_params(count: u16) -> Vec<u8> {
    cbor::array(
        &(1..=count)
            .map(|n| {
                let mut id = [3u8; 16];
                id[..2].copy_from_slice(&n.to_be_bytes());
                slot(&id, 262_144, 3, 4)
            })
            .collect::<Vec<_>>(),
    )
}

fn slot(id: &[u8; 16], m: u64, t: u64, p: u64) -> Vec<u8> {
    cbor::map(&[
        (-1, cbor::bstr(id)),
        (-2, cbor::uint(m)),
        (-3, cbor::uint(t)),
        (-4, cbor::uint(p)),
    ])
}

fn good_state() -> Entries {
    vec![
        (-1, cbor::array(&[cbor::uint(5), cbor::bstr(&[0x25; 32])])),
        (-2, cbor::uint(1)),
        (-3, cbor::array(&[cbor::uint(2), cbor::uint(6)])),
        (
            -5,
            cbor::map(&[
                (-1, cbor::uint(1)),
                (-2, cbor::uint(2)),
                (-3, cbor::uint(0)),
            ]),
        ),
        (-6, slot_params(1)),
    ]
}

/// A state file: preamble, `map` and the MAC of both under `key`, the body length as given.
fn state_file_with(key: &[u8; 32], map: &[u8], typ: u8) -> Vec<u8> {
    let body_len = u32::try_from(map.len() + 32).expect("small");
    let head = pre(typ, body_len);
    let mac = cx::mac(key, &[head.clone(), map.to_vec()].concat());
    [head, map.to_vec(), mac.to_vec()].concat()
}

fn state_file(map: &[u8]) -> Vec<u8> {
    state_file_with(&STATE_KEY, map, 0x0A)
}

fn state_case(
    comment: &'static str,
    flags: &[&'static str],
    expect: &'static str,
    key: &[u8; 32],
    file: &[u8],
    seq: Option<u64>,
) -> TestCase {
    let test = TestCase::new(
        comment,
        flags,
        expect,
        vec![("key", Input::bytes(key)), ("file", Input::bytes(file))],
    );
    match seq {
        Some(seq) => test.with_extra_output("lastRootSeq", Input::Int(seq.cast_signed())),
        None => test,
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn state_tests() -> Vec<TestCase> {
    let good = state_file(&state_map(&good_state()));
    let ok = |comment, entries: &Entries| {
        state_case(
            comment,
            &["StateFile"],
            "Ok",
            &STATE_KEY,
            &state_file(&state_map(entries)),
            Some(5),
        )
    };
    let bad = |comment, flag, expect, entries: &Entries| {
        state_case(
            comment,
            &[flag],
            expect,
            &STATE_KEY,
            &state_file(&state_map(entries)),
            None,
        )
    };
    let state = good_state();
    vec![
        state_case(
            "a state with one slot record",
            &["StateFile"],
            "Ok",
            &STATE_KEY,
            &good,
            Some(5),
        ),
        ok("no slot records", &with(&state, -6, cbor::array(&[]))),
        ok("16 slot records", &with(&state, -6, slot_params(16))),
        ok(
            "an unknown non-critical key is ignored",
            &[state.clone(), vec![(1, cbor::uint(9))]].concat(),
        ),
        state_case(
            "another device's key does not open the state",
            &["Lost"],
            "StateLost",
            &OTHER_KEY,
            &good,
            None,
        ),
        state_case(
            "one bit of the MAC changed",
            &["Lost"],
            "StateLost",
            &STATE_KEY,
            &flip(&good, good.len() - 1),
            None,
        ),
        state_case(
            "one bit of the map changed",
            &["Lost"],
            "StateLost",
            &STATE_KEY,
            &flip(&good, 25),
            None,
        ),
        state_case(
            "a MAC of zeros",
            &["Lost"],
            "StateLost",
            &STATE_KEY,
            &[good[..good.len() - 32].to_vec(), vec![0; 32]].concat(),
            None,
        ),
        state_case(
            "the wrong magic",
            &["Preamble"],
            "Magic",
            &STATE_KEY,
            &flip(&good, 0),
            None,
        ),
        state_case(
            "a root file's type",
            &["Preamble"],
            "NameMismatch",
            &STATE_KEY,
            &state_file_with(&STATE_KEY, &state_map(&state), 0x09),
            None,
        ),
        state_case(
            "cut short",
            &["Preamble"],
            "Truncated",
            &STATE_KEY,
            &good[..good.len() - 1],
            None,
        ),
        state_case(
            "a byte more",
            &["Preamble"],
            "TrailingBytes",
            &STATE_KEY,
            &[good.clone(), vec![0]].concat(),
            None,
        ),
        state_case(
            "a body shorter than the MAC",
            &["Preamble"],
            "Truncated",
            &STATE_KEY,
            &[pre(0x0A, 10), vec![0; 10]].concat(),
            None,
        ),
        bad(
            "17 slot records",
            "Schema",
            "Limit",
            &with(&state, -6, slot_params(17)),
        ),
        bad(
            "slot records out of order",
            "Schema",
            "Schema",
            &with(
                &state,
                -6,
                cbor::array(&[slot(&[9; 16], 1, 1, 1), slot(&[3; 16], 1, 1, 1)]),
            ),
        ),
        bad(
            "the same slot twice",
            "Schema",
            "Schema",
            &with(
                &state,
                -6,
                cbor::array(&[slot(&[3; 16], 1, 1, 1), slot(&[3; 16], 1, 1, 1)]),
            ),
        ),
        bad(
            "root sequence 0",
            "Zero",
            "ZeroValue",
            &with(
                &state,
                -1,
                cbor::array(&[cbor::uint(0), cbor::bstr(&[0x25; 32])]),
            ),
        ),
        bad(
            "root hash of zeros",
            "Zero",
            "ZeroValue",
            &with(
                &state,
                -1,
                cbor::array(&[cbor::uint(5), cbor::bstr(&[0; 32])]),
            ),
        ),
        bad(
            "the last root key missing",
            "Schema",
            "Schema",
            &without(&state, -1),
        ),
        bad(
            "the feature set missing",
            "Schema",
            "Schema",
            &without(&state, -5),
        ),
        bad(
            "a minimum format of 65536",
            "Schema",
            "Schema",
            &with(&state, -2, cbor::uint(65_536)),
        ),
        bad(
            "an unknown critical key",
            "Schema",
            "UnknownCritical",
            &[state.clone(), vec![(-9, cbor::uint(1))]].concat(),
        ),
    ]
}

/// The maps of states for the `device_state` target's second mode, which signs its input.
pub(crate) fn state_maps() -> Vec<(&'static str, Vec<u8>)> {
    let state = good_state();
    vec![
        ("good", state_map(&state)),
        ("no-slots", state_map(&with(&state, -6, cbor::array(&[])))),
        (
            "sixteen-slots",
            state_map(&with(&state, -6, slot_params(16))),
        ),
        (
            "seventeen-slots",
            state_map(&with(&state, -6, slot_params(17))),
        ),
        (
            "unknown-critical",
            state_map(&[state.clone(), vec![(-9, cbor::uint(1))]].concat()),
        ),
        (
            "seq-zero",
            state_map(&with(
                &state,
                -1,
                cbor::array(&[cbor::uint(0), cbor::bstr(&[0x25; 32])]),
            )),
        ),
    ]
}

/// `{-1 seq, -2 hash}`, the `log_head` of the sealed part and the `last_log` of the state.
fn head_map(seq: u64, hash: &[u8]) -> Vec<u8> {
    cbor::map(&[(-1, cbor::uint(seq)), (-2, cbor::bstr(hash))])
}

/// A root 1 with `ro_compat` bits `bits` in its clear fields and the sealed key 2 `head` (or none).
fn log_root(bits: u64, head: Option<Vec<u8>>) -> Vec<u8> {
    let sealed = match head {
        Some(head) => with(&content(), 2, head),
        None => content(),
    };
    let padded = padded(&cbor::map(&sealed));
    body_file(&with(
        &clear(1, None, &seal(1, &padded)),
        -7,
        crate::root_seeds::features(0, bits, 0),
    ))
}

/// A root case with the head the device saw in its state (`seen_seq` 0: none).
fn log_case(
    comment: &'static str,
    expect: &'static str,
    file: &[u8],
    last: Last,
    seen: (u64, [u8; 32]),
) -> TestCase {
    let mut inputs = root_inputs(file, last, WORLD);
    inputs.push((
        "seenLogSeq",
        Input::Int(i64::try_from(seen.0).expect("small")),
    ));
    inputs.push(("seenLogHash", Input::bytes(&seen.1)));
    TestCase::new(comment, &["LogHead"], expect, inputs)
}

/// Root key 2, `log_head`, and the feature bit it goes with (14.1, FS-85): present exactly with
/// `ro_compat` bit 0, and never behind or beside the head a device saw.
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn log_head_tests() -> Vec<TestCase> {
    let none = (0, [0; 32]);
    let head = |seq, byte: u8| head_map(seq, &[byte; 32]);
    let good = log_root(1, Some(head(7, 0x71)));
    let mut tests = vec![
        log_case("bit 0 and a head", "Ok", &good, NOTHING, none),
        log_case(
            "the head a device saw is the head",
            "Ok",
            &good,
            NOTHING,
            (7, [0x71; 32]),
        ),
        log_case(
            "the head moved on from the one a device saw",
            "Ok",
            &good,
            NOTHING,
            (5, [0x55; 32]),
        ),
        log_case(
            "the root's head is behind the head a device saw",
            "Rollback",
            &good,
            NOTHING,
            (8, [0x71; 32]),
        ),
        log_case(
            "another head at the sequence a device saw",
            "Fork",
            &good,
            NOTHING,
            (7, [0x72; 32]),
        ),
        log_case(
            "a root with no log after a device saw a head",
            "Rollback",
            &log_root(0, None),
            NOTHING,
            (3, [0x33; 32]),
        ),
        log_case(
            "bit 0 and no head",
            "Schema",
            &log_root(1, None),
            NOTHING,
            none,
        ),
        log_case(
            "a head and no bit 0",
            "Schema",
            &log_root(0, Some(head(7, 0x71))),
            NOTHING,
            none,
        ),
        log_case(
            "a head and the bit of erasure coding, not bit 0",
            "Schema",
            &log_root(4, Some(head(7, 0x71))),
            NOTHING,
            none,
        ),
        log_case(
            "head sequence 0",
            "ZeroValue",
            &log_root(1, Some(head_map(0, &[0x71; 32]))),
            NOTHING,
            none,
        ),
        log_case(
            "a head hash of zeros",
            "ZeroValue",
            &log_root(1, Some(head_map(7, &[0; 32]))),
            NOTHING,
            none,
        ),
        log_case(
            "a head hash of 31 bytes",
            "Schema",
            &log_root(1, Some(head_map(7, &[0x71; 31]))),
            NOTHING,
            none,
        ),
        log_case(
            "a head that is an array",
            "Schema",
            &log_root(1, Some(cbor::array(&[cbor::uint(7)]))),
            NOTHING,
            none,
        ),
        log_case(
            "a head with no hash",
            "Schema",
            &log_root(1, Some(cbor::map(&[(-1, cbor::uint(7))]))),
            NOTHING,
            none,
        ),
        log_case(
            "a head with an unknown critical key",
            "UnknownCritical",
            &log_root(
                1,
                Some(cbor::map(&[
                    (-1, cbor::uint(7)),
                    (-2, cbor::bstr(&[0x71; 32])),
                    (-3, cbor::uint(1)),
                ])),
            ),
            NOTHING,
            none,
        ),
        log_case(
            "a head with an unknown non-critical key",
            "Ok",
            &log_root(
                1,
                Some(cbor::map(&[
                    (-1, cbor::uint(7)),
                    (-2, cbor::bstr(&[0x71; 32])),
                    (1, cbor::uint(1)),
                ])),
            ),
            NOTHING,
            none,
        ),
    ];
    tests.push(log_case(
        "a root that drops bit 0 a device has seen",
        "Downgrade",
        &body_file(&with(
            &clear(2, Some(0x21), &seal(2, &padded(&cbor::map(&content())))),
            -7,
            crate::root_seeds::features(0, 0, 0),
        )),
        Last {
            features: (0, 1, 0),
            ..after(1, 0x21)
        },
        none,
    ));
    tests
}

/// A root 1 with `ro_compat` bits `bits` and the sealed key 3 `set` (or none); with bit 0 set a
/// `log_head` goes with it.
fn snapshot_root(bits: u64, set: Option<Vec<u8>>) -> Vec<u8> {
    let mut sealed = content();
    if bits & 1 == 1 {
        sealed = with(&sealed, 2, head_map(7, &[0x71; 32]));
    }
    if let Some(set) = set {
        sealed = with(&sealed, 3, set);
    }
    let padded = padded(&cbor::map(&sealed));
    body_file(&with(
        &clear(1, None, &seal(1, &padded)),
        -7,
        crate::root_seeds::features(0, bits, 0),
    ))
}

/// A root 1 with `ro_compat` bits `bits` and the sealed key 6 `lock`; with bit 0 set a
/// `log_head` goes with it.
fn lock_root(bits: u64, lock: Vec<u8>) -> Vec<u8> {
    let mut sealed = content();
    if bits & 1 == 1 {
        sealed = with(&sealed, 2, head_map(7, &[0x71; 32]));
    }
    sealed = with(&sealed, 6, lock);
    let padded = padded(&cbor::map(&sealed));
    body_file(&with(
        &clear(1, None, &seal(1, &padded)),
        -7,
        crate::root_seeds::features(0, bits, 0),
    ))
}

fn lock_case(comment: &'static str, expect: &'static str, bits: u64, lock: Vec<u8>) -> TestCase {
    TestCase::new(
        comment,
        &["SnapshotLock"],
        expect,
        root_inputs(&lock_root(bits, lock), NOTHING, WORLD),
    )
}

/// Root key 6, `snapshot_lock` (14.1, v0.56): present only with `ro_compat` bit 1; the map's
/// own rules are TV-24's.
fn snapshot_lock_tests() -> Vec<TestCase> {
    let lock = || {
        cbor::map(&[
            (-1, cbor::uint(7)),
            (-2, cbor::uint(4)),
            (-3, cbor::array(&[])),
            (-4, cbor::array(&[])),
        ])
    };
    let empty = || {
        cbor::map(&[
            (-1, cbor::uint(0)),
            (-2, cbor::uint(0)),
            (-3, cbor::array(&[])),
            (-4, cbor::array(&[])),
        ])
    };
    vec![
        lock_case("bit 1 and a lock of seven ticks", "Ok", 2, lock()),
        lock_case("bits 0 and 1 with a log head and a lock", "Ok", 3, lock()),
        lock_case(
            "bit 1 and a lock that says nothing is read (a writer leaves it out)",
            "Ok",
            2,
            empty(),
        ),
        lock_case("a lock and no bit 1", "Schema", 0, lock()),
        lock_case("a lock and bit 0 only", "Schema", 1, lock()),
        lock_case("a lock and bit 2 only", "Schema", 4, lock()),
        lock_case(
            "a lock that is an array",
            "Schema",
            2,
            cbor::array(&[cbor::uint(7)]),
        ),
        lock_case(
            "a lock that is a byte string",
            "Schema",
            2,
            cbor::bstr(b"x"),
        ),
    ]
}

fn snapshot_case(comment: &'static str, expect: &'static str, file: &[u8], last: Last) -> TestCase {
    TestCase::new(
        comment,
        &["SnapshotSet"],
        expect,
        root_inputs(file, last, WORLD),
    )
}

/// Root key 3, `snapshot_set` `{-1 ref, -2 level, -3 count}`, and the feature bit it goes with
/// (14.1, v0.53): present only with `ro_compat` bit 1, absent for no snapshot, 1 to 4,096
/// entries, a tree of at most 16 levels with a reference that names an epoch.
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn snapshot_set_tests() -> Vec<TestCase> {
    let set = |level: u64, count: u64| tree_root(blob_ref(6), level, count);
    let ok = |comment, bits, value: Vec<u8>| {
        snapshot_case(comment, "Ok", &snapshot_root(bits, Some(value)), NOTHING)
    };
    let bad = |comment, expect, bits, value: Vec<u8>| {
        snapshot_case(comment, expect, &snapshot_root(bits, Some(value)), NOTHING)
    };
    let with_keys = |extra: (i64, Vec<u8>)| {
        cbor::map(&[
            (-1, blob_ref(6)),
            (-2, cbor::uint(0)),
            (-3, cbor::uint(5)),
            extra,
        ])
    };
    vec![
        ok("bit 1 and a set of five", 2, set(0, 5)),
        ok("bit 1 and a set of 300 in two levels", 2, set(1, 300)),
        ok("bits 0 and 1 with a log head and a set", 3, set(0, 5)),
        ok("exactly 4,096 snapshots", 2, set(1, 4096)),
        ok("the deepest tree, level 15", 2, set(15, 4096)),
        snapshot_case(
            "bit 1 and no set: no snapshot yet",
            "Ok",
            &snapshot_root(2, None),
            NOTHING,
        ),
        snapshot_case("no bit and no set", "Ok", &snapshot_root(0, None), NOTHING),
        bad("4,097 snapshots", "Limit", 2, set(1, 4097)),
        bad("a count of 2^64 - 1", "Limit", 2, set(1, u64::MAX)),
        bad(
            "a count of zero is left out instead",
            "ZeroValue",
            2,
            set(0, 0),
        ),
        bad("level 16", "Limit", 2, set(16, 5)),
        bad("level 256", "Limit", 2, set(256, 5)),
        bad("a set and no bit 1", "Schema", 0, set(0, 5)),
        bad("a set and bit 0 only", "Schema", 1, set(0, 5)),
        bad("a set and bit 2 only", "Schema", 4, set(0, 5)),
        bad(
            "a set that is an array",
            "Schema",
            2,
            cbor::array(&[cbor::uint(5)]),
        ),
        bad(
            "a set with no count",
            "Schema",
            2,
            cbor::map(&[(-1, blob_ref(6)), (-2, cbor::uint(0))]),
        ),
        bad(
            "a set whose reference names no epoch",
            "Schema",
            2,
            cbor::map(&[
                (
                    -1,
                    cbor::map(&[(-1, cbor::bstr(&[6; 32])), (-2, cbor::bstr(&[6; 32]))]),
                ),
                (-2, cbor::uint(0)),
                (-3, cbor::uint(5)),
            ]),
        ),
        bad(
            "a set with an unknown critical key",
            "UnknownCritical",
            2,
            with_keys((-4, cbor::uint(1))),
        ),
        ok(
            "a set with an unknown non-critical key",
            2,
            with_keys((1, cbor::uint(1))),
        ),
        snapshot_case(
            "a root that drops bit 1 a device has seen",
            "Downgrade",
            &body_file(&with(
                &clear(2, Some(0x21), &seal(2, &padded(&cbor::map(&content())))),
                -7,
                crate::root_seeds::features(0, 0, 0),
            )),
            Last {
                features: (0, 2, 0),
                ..after(1, 0x21)
            },
        ),
    ]
}

fn log_state(seq: u64, hash: u8) -> Vec<u8> {
    let mut state = good_state();
    state.push((-4, head_map(seq, &[hash; 32])));
    state_file(&state_map(&state))
}

fn last_log_case(
    comment: &'static str,
    expect: &'static str,
    file: &[u8],
    seq: Option<u64>,
) -> TestCase {
    let test = state_case(comment, &["LastLog"], expect, &STATE_KEY, file, None);
    match seq {
        Some(seq) => test.with_extra_output("lastLogSeq", Input::text(&seq.to_string())),
        None => test,
    }
}

/// The state's key -4, `last_log {seq, hash}` (14.2).
fn last_log_tests() -> Vec<TestCase> {
    let with_head = |head: Vec<u8>| {
        let mut state = good_state();
        state.push((-4, head));
        state_file(&state_map(&state))
    };
    vec![
        last_log_case(
            "a state with a last log head",
            "Ok",
            &log_state(9, 0x91),
            Some(9),
        ),
        last_log_case(
            "the largest sequence, 2^64 - 1",
            "Ok",
            &with_head(head_map(u64::MAX, &[0x91; 32])),
            Some(u64::MAX),
        ),
        last_log_case(
            "head sequence 0",
            "ZeroValue",
            &with_head(head_map(0, &[0x91; 32])),
            None,
        ),
        last_log_case(
            "a head hash of zeros",
            "ZeroValue",
            &with_head(head_map(9, &[0; 32])),
            None,
        ),
        last_log_case(
            "a head hash of 33 bytes",
            "Schema",
            &with_head(head_map(9, &[0x91; 33])),
            None,
        ),
        last_log_case(
            "a head that is a number",
            "Schema",
            &with_head(cbor::uint(9)),
            None,
        ),
        last_log_case(
            "a head with an unknown critical key",
            "UnknownCritical",
            &with_head(cbor::map(&[
                (-1, cbor::uint(9)),
                (-2, cbor::bstr(&[0x91; 32])),
                (-3, cbor::uint(1)),
            ])),
            None,
        ),
        last_log_case(
            "one bit of the head changed under the MAC",
            "StateLost",
            &flip(&log_state(9, 0x91), 60),
            None,
        ),
    ]
}

fn update_case(
    comment: &'static str,
    expect: &'static str,
    old: Option<&[u8]>,
    new: &[u8],
) -> TestCase {
    let mut inputs = vec![("key", Input::bytes(&STATE_KEY))];
    if let Some(old) = old {
        inputs.push(("oldFile", Input::bytes(old)));
    }
    inputs.push(("newFile", Input::bytes(new)));
    TestCase::new(comment, &["LastLogUpdate"], expect, inputs)
}

/// Replacing a state by a later one never moves `last_log` back, drops it or changes the entry at
/// its sequence number (14.2, FS-85); the two states have the same last root.
fn last_log_update_tests() -> Vec<TestCase> {
    let plain = state_file(&state_map(&good_state()));
    vec![
        update_case("the first head", "Ok", Some(&plain), &log_state(1, 0x11)),
        update_case(
            "a head that moved on",
            "Ok",
            Some(&log_state(3, 0x13)),
            &log_state(4, 0x14),
        ),
        update_case(
            "the same head",
            "Ok",
            Some(&log_state(3, 0x13)),
            &log_state(3, 0x13),
        ),
        update_case(
            "a lower sequence",
            "Rollback",
            Some(&log_state(3, 0x13)),
            &log_state(2, 0x13),
        ),
        update_case(
            "the head dropped",
            "Rollback",
            Some(&log_state(3, 0x13)),
            &plain,
        ),
        update_case(
            "another hash at the same sequence",
            "Fork",
            Some(&log_state(3, 0x13)),
            &log_state(3, 0x14),
        ),
    ]
}

#[allow(
    clippy::too_many_lines,
    reason = "the sets and their notes in one table"
)]
pub(crate) fn set() -> VectorSet {
    VectorSet {
        file: "tv-15-root-sequences.json",
        set: "TV-15",
        structure: "root-sequence",
        seed: None,
        extra: vec![(
            "world",
            "vault [1;16]; one device [8;16], certificate hash [9;32], Ed25519 seed [8;32]; epoch 2 file hash [12;32], KEK [5;32]; config hash [5;32], no features; device set 6 with hash [7;32]",
        )],
        notes: vec![
            (
                "RootSequence",
                &["FS-80", "M-40", "T-41"],
                "A root that follows the one the device accepted, or the first root of a device with no state.",
            ),
            (
                "Unanchored",
                &["FS-80", "T-41"],
                "A device with no state accepts any validly signed root: it cannot check the link to the one before.",
            ),
            (
                "Rollback",
                &["FS-80", "FS-77", "T-41"],
                "A root below the sequence, the device set or the keyring the device accepted.",
            ),
            (
                "Fork",
                &["FS-80", "T-44"],
                "Another root at the sequence the device accepted, or a next root that does not name the accepted one.",
            ),
            (
                "Downgrade",
                &["FS-18", "FS-81", "T-78"],
                "A minimum format or a feature set below what the device saw.",
            ),
            (
                "OldState",
                &["FS-81", "T-41"],
                "A valid but old copy of the state is not detected in Phase 1: the next root is accepted, with a gap.",
            ),
            (
                "DeviceSet",
                &["FS-77", "M-14", "T-41"],
                "A device set older than the config's minimum, or at its sequence with another hash.",
            ),
            (
                "Revoked",
                &["FS-77", "M-14", "T-37"],
                "A root signed by a device the device set marks revoked.",
            ),
            (
                "Binding",
                &["FS-78", "FS-79", "T-43"],
                "A root paired with another config, device set or epoch file, or whose signer fields differ from its envelope's signer.",
            ),
            (
                "Sealed",
                &["FS-78", "M-40", "T-43"],
                "A signed root whose sealed part does not open.",
            ),
            (
                "Signature",
                &["FS-13", "FS-79", "M-37"],
                "A root whose signature does not verify.",
            ),
            (
                "RootCaps",
                &["FS-78", "FS-90", "T-98", "T-99", "M-50", "M-51"],
                "At most 256 device names, 64 superseded share sets and 64 epochs, a longer list is Limit.",
            ),
            (
                "StateFile",
                &["FS-81", "FS-82", "M-44"],
                "The device state: a CBOR map and the MAC of preamble and map under a key of the device.",
            ),
            (
                "Lost",
                &["FS-81", "T-41"],
                "A state whose MAC does not match is lost, never read as zeros (go-tuf CVE-2022-29173).",
            ),
            (
                "Preamble",
                &["FS-06", "FS-07", "FS-81", "T-39"],
                "The preamble of a state file, checked in the order of FS-07.",
            ),
            (
                "Zero",
                &["FS-03", "FS-04", "T-39"],
                "A zero sequence or hash in the state is refused.",
            ),
            (
                "Schema",
                &["FS-09", "FS-20", "T-39"],
                "Wrong or missing fields, unordered or too many slot records, an unknown critical key.",
            ),
            (
                "LogHead",
                &["FS-85", "FS-21", "M-40", "M-60", "T-110", "T-111"],
                "Root key 2, log_head: present exactly with ro_compat bit 0, never behind or beside the head a device saw.",
            ),
            (
                "SnapshotSet",
                &["FS-21", "FS-91", "M-80", "M-81", "T-130", "T-131"],
                "Root key 3, snapshot_set: present only with ro_compat bit 1, left out for no snapshot, 1 to 4,096 snapshots in a tree of at most 16 levels whose reference names an epoch; a device that saw bit 1 never accepts a root without it.",
            ),
            (
                "SnapshotLock",
                &["FS-21", "FS-93", "M-95", "T-145"],
                "Root key 6, snapshot_lock: present only with ro_compat bit 1 and a map; a map that says nothing is read, and a writer leaves it out.",
            ),
            (
                "LastLog",
                &["FS-81", "FS-85", "M-60", "T-110"],
                "Device state key -4, last_log {seq, hash}: the sequence and the hash are non-zero.",
            ),
            (
                "LastLogUpdate",
                &["FS-80", "FS-81", "FS-85", "M-60", "T-110", "T-111"],
                "A later state never moves last_log back, drops it or changes the entry at its sequence number.",
            ),
        ],
        groups: vec![
            ("RootSequence", root_tests()),
            ("StateFile", state_tests()),
            ("LogHead", log_head_tests()),
            ("SnapshotSet", snapshot_set_tests()),
            ("SnapshotLock", snapshot_lock_tests()),
            ("LastLog", last_log_tests()),
            ("LastLogUpdate", last_log_update_tests()),
        ],
    }
}

//! TV-08: passphrase share slots and Argon2id (FS-40, FS-41, M-10, T-26).
//!
//! The slot file, its AAD (over the canonical CBOR of the clear map) and the seal are written
//! here from section 9.1. Argon2id is `argon2`'s, called directly with the parameters of the
//! slot (RFC 9106); TV-01's external vectors pin that library. The `SlotOpen` group runs
//! Argon2id at the 256 MiB floor and is slow (FS-94).

use argon2::{Algorithm, Argon2, Block, Params, Version};
use crypthix_crypto::test_rng::Stream;

use crate::cbor;
use crate::cx;
use crate::keyfiles::{bstr, file, seal, u32be, uint};
use crate::labels::full;
use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

fn seed() -> [u8; 32] {
    *blake3::hash(b"crypthix-vector-gen TV-08").as_bytes()
}

/// The ASCII-free passphrase in its composed form (NFC) and the same text decomposed (NFD).
const NFC: &str = "r\u{e9}sum\u{e9} phrase 123";
const NFD: &str = "re\u{301}sume\u{301} phrase 123";

/// A slot's clear fields, each open to a change.
#[derive(Clone)]
struct Slot {
    id: [u8; 16],
    kind: u64,
    set: [u8; 16],
    version: u64,
    threshold: u64,
    count: u64,
    kdf: Option<Kdf>,
    wrap: Vec<u8>,
    extra: Vec<(i64, Vec<u8>)>,
}

#[derive(Clone)]
struct Kdf {
    id: u64,
    version: u64,
    m: u64,
    t: u64,
    p: u64,
    salt: [u8; 32],
}

impl Kdf {
    fn map(&self) -> Vec<u8> {
        cbor::map(&[
            uint(-1, self.id),
            uint(-2, self.version),
            uint(-3, self.m),
            uint(-4, self.t),
            uint(-5, self.p),
            bstr(-6, &self.salt),
        ])
    }
}

impl Slot {
    /// The map without the wrap, which the AAD hashes, and with it.
    fn entries(&self, with_wrap: bool) -> Vec<(i64, Vec<u8>)> {
        let mut entries = vec![
            bstr(-1, &self.id),
            uint(-2, self.kind),
            bstr(-3, &self.set),
            uint(-4, self.version),
            uint(-5, self.threshold),
            uint(-6, self.count),
        ];
        if let Some(kdf) = &self.kdf {
            entries.push((-7, kdf.map()));
        }
        if with_wrap {
            entries.push(bstr(-8, &self.wrap));
        }
        entries.extend(self.extra.iter().cloned());
        entries
    }

    fn file(&self) -> Vec<u8> {
        file(0x02, &cbor::map(&self.entries(true)))
    }

    /// The AAD of the wrap (9.1) for `vault`.
    fn aad(&self, vault: &[u8; 16]) -> Vec<u8> {
        let part = cx::h(full("hash", "aad-part"), &cbor::map(&self.entries(false)));
        cx::aad(
            full("aad", "share-slot"),
            &[
                vault,
                &self.id,
                &[u8::try_from(self.kind).expect("small")],
                &self.set,
                &u32be(u32::try_from(self.version).expect("small")),
                &[u8::try_from(self.threshold).expect("small")],
                &[u8::try_from(self.count).expect("small")],
                &part,
            ],
        )
    }
}

fn argon2id(passphrase: &str, salt: &[u8; 32], m: u32, t: u32, p: u32) -> [u8; 32] {
    let params = Params::new(m, t, p, Some(32)).expect("parameters");
    let mut blocks = vec![Block::default(); params.block_count()];
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(passphrase.as_bytes(), salt, &mut out, &mut blocks)
        .expect("Argon2id");
    out
}

fn valid_kdf(stream: &mut Stream) -> Kdf {
    Kdf {
        id: 1,
        version: 19,
        m: 262_144,
        t: 3,
        p: 1,
        salt: stream.bytes(),
    }
}

fn base_slot(stream: &mut Stream, kdf: Kdf) -> Slot {
    Slot {
        id: stream.bytes(),
        kind: 1,
        set: stream.bytes(),
        version: 1,
        threshold: 1,
        count: 2,
        kdf: Some(kdf),
        wrap: vec![0x5a; 106],
        extra: vec![],
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn parse_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "slot parse");
    let kdf = valid_kdf(&mut stream);
    let slot = base_slot(&mut stream, kdf.clone());
    let case = |comment, flags: &[&'static str], expect, slot: &Slot| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![("file", Input::bytes(&slot.file()))],
        );
        match (&slot.kdf, expect) {
            (Some(kdf), "Ok") => test.with_outputs(vec![
                ("mCost", Input::Int(i64::try_from(kdf.m).expect("small"))),
                ("tCost", Input::Int(i64::try_from(kdf.t).expect("small"))),
                (
                    "parallelism",
                    Input::Int(i64::try_from(kdf.p).expect("small")),
                ),
                ("slotId", Input::bytes(&slot.id)),
            ]),
            _ => test,
        }
    };
    let kdf_with = |change: &dyn Fn(&mut Kdf)| {
        let mut changed = slot.clone();
        if let Some(k) = changed.kdf.as_mut() {
            change(k);
        }
        changed
    };
    let with = |change: &dyn Fn(&mut Slot)| {
        let mut changed = slot.clone();
        change(&mut changed);
        changed
    };
    vec![
        case("a slot at the floors", &["SlotParse"], "Ok", &slot),
        case(
            "m at the ceiling, t = 4, p = 1 (m × t at its cap)",
            &["Ceiling"],
            "Ok",
            &kdf_with(&|k| {
                k.m = 4_194_304;
                k.t = 4;
            }),
        ),
        case(
            "t at its ceiling of 32 with m = 524,288 (m × t at its cap)",
            &["Ceiling"],
            "Ok",
            &kdf_with(&|k| {
                k.m = 524_288;
                k.t = 32;
            }),
        ),
        case(
            "p at its ceiling of 4",
            &["Ceiling"],
            "Ok",
            &kdf_with(&|k| k.p = 4),
        ),
        case(
            "m one KiB below the floor",
            &["Floor"],
            "KdfBelowFloor",
            &kdf_with(&|k| k.m = 262_143),
        ),
        case(
            "t = 2",
            &["Floor"],
            "KdfBelowFloor",
            &kdf_with(&|k| k.t = 2),
        ),
        case(
            "p = 0",
            &["Floor"],
            "KdfBelowFloor",
            &kdf_with(&|k| k.p = 0),
        ),
        case(
            "m of 8 KiB, the cheap parameters of a tampered file",
            &["Floor"],
            "KdfBelowFloor",
            &kdf_with(&|k| {
                k.m = 8;
                k.t = 1;
            }),
        ),
        case(
            "m one KiB above the ceiling",
            &["Ceiling"],
            "KdfAboveCeiling",
            &kdf_with(&|k| k.m = 4_194_305),
        ),
        case(
            "t = 33",
            &["Ceiling"],
            "KdfAboveCeiling",
            &kdf_with(&|k| k.t = 33),
        ),
        case(
            "p = 5",
            &["Ceiling"],
            "KdfAboveCeiling",
            &kdf_with(&|k| k.p = 5),
        ),
        case(
            "m × t over its cap: m at the ceiling, t = 5",
            &["Ceiling"],
            "KdfAboveCeiling",
            &kdf_with(&|k| {
                k.m = 4_194_304;
                k.t = 5;
            }),
        ),
        case(
            "m of 2^32 - 1 and t of 2^32 - 1",
            &["Ceiling"],
            "KdfAboveCeiling",
            &kdf_with(&|k| {
                k.m = u64::from(u32::MAX);
                k.t = u64::from(u32::MAX);
            }),
        ),
        case(
            "below a floor and above a ceiling: the floor decides",
            &["Floor"],
            "KdfBelowFloor",
            &kdf_with(&|k| {
                k.m = 1;
                k.t = 33;
            }),
        ),
        case(
            "kdf_id 2",
            &["SlotFields"],
            "Schema",
            &kdf_with(&|k| k.id = 2),
        ),
        case(
            "Argon2 version 16",
            &["SlotFields"],
            "Schema",
            &kdf_with(&|k| k.version = 16),
        ),
        case(
            "a passphrase slot with no kdf block",
            &["SlotFields"],
            "Schema",
            &with(&|s| s.kdf = None),
        ),
        case(
            "a TPM slot kind (reserved P3)",
            &["SlotFields"],
            "Schema",
            &with(&|s| s.kind = 3),
        ),
        case(
            "a slot kind of 6",
            &["SlotFields"],
            "Schema",
            &with(&|s| s.kind = 6),
        ),
        case(
            "a threshold above 1, not yet supported",
            &["SlotFields"],
            "Feature",
            &with(&|s| {
                s.threshold = 2;
                s.count = 3;
            }),
        ),
        case(
            "a threshold above the share count",
            &["SlotFields"],
            "Schema",
            &with(&|s| s.threshold = 3),
        ),
        case(
            "a share count of 17",
            &["SlotFields"],
            "Schema",
            &with(&|s| s.count = 17),
        ),
        case(
            "a salt of zeros",
            &["ZeroKey"],
            "ZeroValue",
            &kdf_with(&|k| k.salt = [0; 32]),
        ),
        case(
            "a slot ID of zeros",
            &["ZeroKey"],
            "ZeroValue",
            &with(&|s| s.id = [0; 16]),
        ),
        case(
            "a share set version of 0",
            &["ZeroKey"],
            "ZeroValue",
            &with(&|s| s.version = 0),
        ),
        case(
            "an unknown critical key",
            &["SlotFields"],
            "UnknownCritical",
            &with(&|s| s.extra = vec![(-10, cbor::uint(0))]),
        ),
        case(
            "an unknown non-critical key",
            &["SlotFields"],
            "Ok",
            &with(&|s| s.extra = vec![(1000, cbor::uint(0))]),
        ),
    ]
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn open_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "slot open");
    let vault: [u8; 16] = stream.bytes();
    let other_vault: [u8; 16] = stream.bytes();
    let secret: [u8; 32] = {
        let mut y: [u8; 32] = stream.bytes();
        y[31] &= 0x07;
        y
    };
    let kdf = valid_kdf(&mut stream);
    let mut slot = base_slot(&mut stream, kdf.clone());
    let key = argon2id(NFC, &kdf.salt, 262_144, 3, 1);
    let mut plain = vec![1u8, 1];
    plain.extend_from_slice(&secret);
    // The wrap's AAD covers the clear map without the wrap, so it is known before the wrap is.
    slot.wrap = seal(&key, &slot.aad(&vault), &plain, &mut stream);
    let case = |comment,
                flags: &[&'static str],
                expect,
                vault: &[u8; 16],
                passphrase: &str,
                slot: &Slot| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("vaultId", Input::bytes(vault)),
                ("passphrase", Input::text(passphrase)),
                ("file", Input::bytes(&slot.file())),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![("x", Input::Int(1)), ("y", Input::bytes(&secret))])
        } else {
            test
        }
    };
    let with = |change: &dyn Fn(&mut Slot)| {
        let mut changed = slot.clone();
        change(&mut changed);
        changed
    };
    let kdf_with = |change: &dyn Fn(&mut Kdf)| {
        with(&|s| {
            if let Some(k) = s.kdf.as_mut() {
                change(k);
            }
        })
    };
    let mut salt = kdf.salt;
    salt[0] ^= 1;
    vec![
        case("a passphrase slot", &["SlotOpen"], "Ok", &vault, NFC, &slot),
        case(
            "the passphrase in decomposed form opens it too (NFKC)",
            &["Normalization"],
            "Ok",
            &vault,
            NFD,
            &slot,
        ),
        case(
            "a wrong passphrase",
            &["SlotOpen"],
            "Decrypt",
            &vault,
            "r\u{e9}sum\u{e9} phrase 124",
            &slot,
        ),
        case(
            "the slot opened for another vault",
            &["WrapMoved"],
            "Decrypt",
            &other_vault,
            NFC,
            &slot,
        ),
        case(
            "the salt changed by one bit",
            &["KdfBound"],
            "Decrypt",
            &vault,
            NFC,
            &kdf_with(&|k| k.salt = salt),
        ),
        case(
            "m raised by one KiB",
            &["KdfBound"],
            "Decrypt",
            &vault,
            NFC,
            &kdf_with(&|k| k.m += 1),
        ),
        case(
            "t raised by one",
            &["KdfBound"],
            "Decrypt",
            &vault,
            NFC,
            &kdf_with(&|k| k.t += 1),
        ),
        case(
            "p raised by one",
            &["KdfBound"],
            "Decrypt",
            &vault,
            NFC,
            &kdf_with(&|k| k.p += 1),
        ),
        case(
            "an unknown key added to the slot",
            &["KdfBound"],
            "Decrypt",
            &vault,
            NFC,
            &with(&|s| s.extra = vec![(1000, cbor::uint(0))]),
        ),
        case(
            "the share set ID changed",
            &["KdfBound"],
            "Decrypt",
            &vault,
            NFC,
            &with(&|s| s.set[0] ^= 1),
        ),
        case(
            "the share set version changed",
            &["KdfBound"],
            "Decrypt",
            &vault,
            NFC,
            &with(&|s| s.version = 2),
        ),
        case(
            "the slot ID changed",
            &["KdfBound"],
            "Decrypt",
            &vault,
            NFC,
            &with(&|s| s.id[0] ^= 1),
        ),
        case(
            "the share count changed",
            &["KdfBound"],
            "Decrypt",
            &vault,
            NFC,
            &with(&|s| s.count = 3),
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    let seed = seed();
    VectorSet {
        file: "tv-08-share-slots.json",
        set: "TV-08",
        structure: "share-slot",
        seed: Some(seed),
        extra: vec![],
        notes: vec![
            (
                "SlotParse",
                &["FS-40", "FS-41", "M-10"],
                "A slot's clear fields are checked, the KDF parameters among them, before any KDF runs.",
            ),
            (
                "Floor",
                &["FS-41", "M-10", "T-26"],
                "An Argon2id parameter below its floor is `KdfBelowFloor`, which a tampered file could ask for to weaken the KDF.",
            ),
            (
                "Ceiling",
                &["FS-41", "M-10", "T-26"],
                "A parameter above its ceiling, or m × t above 16 GiB·passes, is `KdfAboveCeiling`, which stops a tampered file from hanging the daemon; the values at the ceilings are accepted.",
            ),
            (
                "SlotFields",
                &["FS-40", "FS-20", "M-10"],
                "A slot needs a passphrase kind, Argon2id version 19, a threshold of 1 in Phase 1 and the fields of 9.1.",
            ),
            (
                "ZeroKey",
                &["FS-03", "FS-04", "T-26"],
                "A zero salt, ID or version is refused.",
            ),
            (
                "SlotOpen",
                &["FS-40", "M-10", "T-26"],
                "A slot opens with its passphrase, which is the Argon2id of the salt and parameters it states; slow: Argon2id at the floor.",
            ),
            (
                "Normalization",
                &["FS-41", "M-10", "T-25"],
                "A passphrase is normalized with NFKC (section 9.1) before the KDF, so composed and decomposed text open the same slot.",
            ),
            (
                "KdfBound",
                &["FS-40", "M-10", "T-26"],
                "The wrap's AAD covers every clear field, the whole KDF block and unknown keys included, so changing any of them fails the wrap.",
            ),
            (
                "WrapMoved",
                &["FS-40", "M-8", "T-35"],
                "A slot does not open for another vault.",
            ),
        ],
        groups: vec![
            ("SlotParse", parse_tests(&seed)),
            ("SlotOpen", open_tests(&seed)),
        ],
    }
}

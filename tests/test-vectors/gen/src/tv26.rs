//! TV-26: the TPM sealing of format spec 9.1 and 9.6 (v0.66, O3, M-19): the clear fields of a
//! share slot of kind 3 (the `tpm` map at key -9), of a device key file with a TPM protector
//! (kind 2 or 3, the `tpm` map at key -3 of the protector), the `PolicyPCR` digest of a PCR
//! selection, and the `PolicyAuthorize` policy digest of the sealed object with the hash its
//! signer signs.
//!
//! Written from the spec with this crate's own CBOR writer and SHA-256, never the code of
//! `crypthix-keys`. A file test is the file's bytes and what the parser answers (`Ok`, or the
//! first error of the rules in the order of FS-93). The wraps are filler: reading checks the
//! clear fields only, and opening needs the chip.

use sha2::{Digest, Sha256};

use crate::cbor::{array, bstr, map, uint};
use crate::keyfiles::file;
use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The first two multiples of the P-256 base point, as `x ‖ y`: points a signer could have.
const POINT_1: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
const POINT_2: &str = "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978\
07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1";

fn point(hex: &str) -> [u8; 64] {
    let bytes = crate::pre::h(hex);
    bytes.try_into().expect("64 bytes")
}

fn true_() -> Vec<u8> {
    vec![0xf5]
}

fn false_() -> Vec<u8> {
    vec![0xf4]
}

/// The `tpm` map's fields, any of which a case may break.
#[derive(Clone)]
struct Blob {
    public: Vec<u8>,
    private: Vec<u8>,
    signer: Vec<u8>,
    policy_ref: Vec<u8>,
    pcrs: Vec<u64>,
    pin: bool,
    /// The bytes written for the PIN flag instead of a boolean, to break its type.
    pin_raw: Option<Vec<u8>>,
    signed: usize,
    extra: Vec<(i64, Vec<u8>)>,
    drop: Option<i64>,
}

impl Blob {
    /// The map of a device protector: its `policyRef` is the device ID.
    fn device() -> Self {
        Blob {
            policy_ref: DEVICE_ID.to_vec(),
            ..Blob::good()
        }
    }

    fn good() -> Self {
        Blob {
            public: (0..58).collect(),
            private: (100..200).collect(),
            signer: point(POINT_1).to_vec(),
            policy_ref: SLOT_ID.to_vec(),
            pcrs: vec![4, 7],
            pin: false,
            pin_raw: None,
            signed: 1,
            extra: Vec::new(),
            drop: None,
        }
    }

    fn map(&self) -> Vec<u8> {
        let signed: Vec<Vec<u8>> = (0..self.signed)
            .map(|i| {
                let fill = u8::try_from(i + 1).expect("few");
                map(&[(-1, bstr(&[fill; 32])), (-2, bstr(&[fill ^ 0x80; 64]))])
            })
            .collect();
        let mut entries = vec![
            (-1, bstr(&self.public)),
            (-2, bstr(&self.private)),
            (-3, bstr(&self.signer)),
            (-4, bstr(&self.policy_ref)),
            (
                -5,
                array(&self.pcrs.iter().map(|p| uint(*p)).collect::<Vec<_>>()),
            ),
            (
                -6,
                self.pin_raw
                    .clone()
                    .unwrap_or_else(|| if self.pin { true_() } else { false_() }),
            ),
            (-7, array(&signed)),
        ];
        entries.retain(|(key, _)| Some(*key) != self.drop);
        entries.extend(self.extra.clone());
        map(&entries)
    }
}

const SLOT_ID: [u8; 16] = [0x11; 16];
const SET_ID: [u8; 16] = [0x22; 16];
/// The device ID of the device key files below; a protector's `policyRef` is this (9.6).
const DEVICE_ID: [u8; 16] = [0x33; 16];

/// A share slot file: its clear fields and the `tpm` map, then optional extras.
#[derive(Clone)]
struct Slot {
    kind: u64,
    threshold: u64,
    count: u64,
    blob: Vec<u8>,
    extra: Vec<(i64, Vec<u8>)>,
    drop: Option<i64>,
}

impl Slot {
    fn good() -> Self {
        Slot {
            kind: 3,
            threshold: 1,
            count: 3,
            blob: Blob::good().map(),
            extra: Vec::new(),
            drop: None,
        }
    }

    fn with(blob: &Blob) -> Self {
        Slot {
            blob: blob.map(),
            ..Slot::good()
        }
    }

    fn file(&self) -> Vec<u8> {
        let mut entries = vec![
            (-1, bstr(&SLOT_ID)),
            (-2, uint(self.kind)),
            (-3, bstr(&SET_ID)),
            (-4, uint(1)),
            (-5, uint(self.threshold)),
            (-6, uint(self.count)),
            (-8, bstr(&[0x77; 106])),
            (-9, self.blob.clone()),
        ];
        entries.retain(|(key, _)| Some(*key) != self.drop);
        entries.extend(self.extra.clone());
        file(0x02, &map(&entries))
    }
}

fn slot_case(
    comment: &'static str,
    flag: &'static str,
    expect: &'static str,
    bytes: Vec<u8>,
) -> TestCase {
    TestCase::new(
        comment,
        &[flag],
        expect,
        vec![("file", Input::Bytes(bytes))],
    )
}

fn reads(comment: &'static str, slot: &Slot, blob: &Blob) -> TestCase {
    slot_case(comment, "Valid", "Ok", slot.file())
        .with_extra_output(
            "pcrs",
            Input::Int(i64::try_from(blob.pcrs.len()).unwrap_or(0)),
        )
        .with_extra_output("pin", Input::Int(i64::from(blob.pin)))
        .with_extra_output(
            "signed",
            Input::Int(i64::try_from(blob.signed).unwrap_or(0)),
        )
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn slot_tests() -> Vec<TestCase> {
    let good = Blob::good();
    let blob = |f: &dyn Fn(&mut Blob)| {
        let mut b = Blob::good();
        f(&mut b);
        Slot::with(&b)
    };
    let mut pin = Blob::good();
    pin.pin = true;
    pin.signed = 2;
    let mut eight = Blob::good();
    eight.signed = 8;
    let mut all = Blob::good();
    all.pcrs = vec![0, 1, 2, 3, 4, 5, 6, 23];
    let mut wide = Blob::good();
    wide.public = vec![1; 256];
    let mut ordinary = Blob::good();
    ordinary.extra = vec![(9, uint(1))];
    let mut critical = Blob::good();
    critical.extra = vec![(-8, uint(1))];
    let mut good_file = Slot::good().file();
    let mut truncated = good_file.clone();
    truncated.pop();
    good_file.push(0);
    let mut kind_one = Slot::good();
    kind_one.kind = 1;
    let mut threshold = Slot::good();
    threshold.threshold = 2;
    let mut above = Slot::good();
    above.threshold = 4;
    above.count = 3;
    let mut with_kdf = Slot::good();
    with_kdf.extra = vec![(-7, map(&[(-1, uint(1))]))];
    let mut missing = Slot::good();
    missing.drop = Some(-9);
    let mut unknown = Slot::good();
    unknown.extra = vec![(-10, uint(1))];
    let mut not_a_map = Slot::good();
    not_a_map.blob = bstr(&[1, 2, 3]);
    vec![
        reads("a TPM slot", &Slot::good(), &good),
        reads(
            "a TPM slot with a PIN and two signed policies",
            &Slot::with(&pin),
            &pin,
        ),
        reads(
            "eight signed policies, the most",
            &Slot::with(&eight),
            &eight,
        ),
        reads("eight PCRs, the most, and PCR 23", &Slot::with(&all), &all),
        reads(
            "an unknown positive key in the tpm map is ignored",
            &Slot::with(&ordinary),
            &ordinary,
        ),
        slot_case(
            "nine signed policies: refused at the ninth",
            "Cap",
            "Limit",
            blob(&|b| b.signed = 9).file(),
        ),
        reads(
            "a public area of 256 bytes reads",
            &Slot::with(&wide),
            &wide,
        ),
        slot_case(
            "a public area of 257 bytes",
            "Cap",
            "Limit",
            blob(&|b| b.public = vec![1; 257]).file(),
        ),
        slot_case(
            "a private part of 257 bytes",
            "Cap",
            "Limit",
            blob(&|b| b.private = vec![1; 257]).file(),
        ),
        slot_case(
            "no PCR",
            "Selection",
            "Schema",
            blob(&|b| b.pcrs = vec![]).file(),
        ),
        slot_case(
            "nine PCRs",
            "Selection",
            "Schema",
            blob(&|b| b.pcrs = (0..9).collect()).file(),
        ),
        slot_case(
            "PCR 24",
            "Selection",
            "Schema",
            blob(&|b| b.pcrs = vec![4, 24]).file(),
        ),
        slot_case(
            "PCRs not ascending",
            "Selection",
            "Schema",
            blob(&|b| b.pcrs = vec![7, 4]).file(),
        ),
        slot_case(
            "a PCR twice",
            "Selection",
            "Schema",
            blob(&|b| b.pcrs = vec![4, 4]).file(),
        ),
        slot_case(
            "a signer of zeros",
            "ZeroValue",
            "ZeroValue",
            blob(&|b| b.signer = vec![0; 64]).file(),
        ),
        slot_case(
            "a reference of zeros",
            "ZeroValue",
            "ZeroValue",
            blob(&|b| b.policy_ref = vec![0; 16]).file(),
        ),
        slot_case(
            "a reference that is not the slot's ID",
            "Binding",
            "Binding",
            blob(&|b| b.policy_ref = vec![0x42; 16]).file(),
        ),
        slot_case(
            "a zero reference at -4 and nine signed policies at -7: the first in byte order",
            "Order",
            "ZeroValue",
            blob(&|b| {
                b.policy_ref = vec![0; 16];
                b.signed = 9;
            })
            .file(),
        ),
        slot_case(
            "a zero signer at -3 and a PIN flag that is a number at -6: the first in byte order",
            "Order",
            "ZeroValue",
            blob(&|b| {
                b.signer = vec![0; 64];
                b.pin_raw = Some(uint(1));
            })
            .file(),
        ),
        slot_case(
            "an empty object at -1 and a zero signer at -3: the first in byte order",
            "Order",
            "Schema",
            blob(&|b| {
                b.public = vec![];
                b.signer = vec![0; 64];
            })
            .file(),
        ),
        slot_case(
            "a signer of 63 bytes",
            "Shape",
            "Schema",
            blob(&|b| b.signer = vec![1; 63]).file(),
        ),
        slot_case(
            "a reference of 15 bytes",
            "Shape",
            "Schema",
            blob(&|b| b.policy_ref = vec![1; 15]).file(),
        ),
        slot_case(
            "the PIN flag missing",
            "Shape",
            "Schema",
            blob(&|b| b.drop = Some(-6)).file(),
        ),
        slot_case(
            "the signed list missing",
            "Shape",
            "Schema",
            blob(&|b| b.drop = Some(-7)).file(),
        ),
        slot_case(
            "an empty sealed object",
            "Shape",
            "Schema",
            blob(&|b| b.public = vec![]).file(),
        ),
        slot_case("the tpm map missing", "Shape", "Schema", missing.file()),
        slot_case("the tpm map not a map", "Shape", "Schema", not_a_map.file()),
        slot_case("kind 1 with a tpm map", "Kind", "Schema", kind_one.file()),
        slot_case(
            "a passphrase's kdf block on a TPM slot",
            "Kind",
            "Schema",
            with_kdf.file(),
        ),
        slot_case("a threshold of 2", "Threshold", "Feature", threshold.file()),
        slot_case(
            "a threshold above the count",
            "Threshold",
            "Schema",
            above.file(),
        ),
        slot_case(
            "an unknown critical key in the tpm map",
            "Critical",
            "UnknownCritical",
            Slot::with(&critical).file(),
        ),
        slot_case(
            "an unknown critical key in the slot",
            "Critical",
            "UnknownCritical",
            unknown.file(),
        ),
        slot_case("a byte after the body", "Frame", "TrailingBytes", good_file),
        slot_case("a body one byte short", "Frame", "Truncated", truncated),
    ]
}

/// A device key file with the protectors given, each as `(kind, wrap length, tpm map)`.
fn device_file(public_key: &[u8; 32], protectors: &[(u64, Vec<u8>)]) -> Vec<u8> {
    device_file_with(public_key, protectors, &[])
}

/// As [`device_file`], with `extra` entries added to every protector's map.
fn device_file_with(
    public_key: &[u8; 32],
    protectors: &[(u64, Vec<u8>)],
    extra: &[(i64, Vec<u8>)],
) -> Vec<u8> {
    let list: Vec<Vec<u8>> = protectors
        .iter()
        .map(|(kind, blob)| {
            let mut entries = vec![(-1, uint(*kind)), (-2, bstr(&[0x55; 104]))];
            if *kind != 1 {
                entries.push((-3, blob.clone()));
            }
            entries.extend(extra.iter().cloned());
            map(&entries)
        })
        .collect();
    file(
        0x07,
        &map(&[
            (-1, bstr(&DEVICE_ID)),
            (-2, bstr(public_key)),
            (-3, array(&list)),
        ]),
    )
}

fn protector_case(
    comment: &'static str,
    flag: &'static str,
    expect: &'static str,
    bytes: Vec<u8>,
) -> TestCase {
    TestCase::new(
        comment,
        &[flag],
        expect,
        vec![
            ("rootKey", Input::Bytes(vec![0x44; 32])),
            ("vaultId", Input::Bytes(vec![0x66; 16])),
            ("file", Input::Bytes(bytes)),
        ],
    )
}

fn protector_tests() -> Vec<TestCase> {
    let key = crate::keyfiles::public_key(&[9; 32]);
    let plain = Blob::device().map();
    let mut pin = Blob::device();
    pin.pin = true;
    let pin = pin.map();
    let mut critical = Blob::device();
    critical.extra = vec![(-8, uint(1))];
    let critical = critical.map();
    let mut other_ref = Blob::device();
    other_ref.policy_ref = vec![0x42; 16];
    let other_ref = other_ref.map();
    let mut zero = Blob::device();
    zero.signer = vec![0; 64];
    let zero = zero.map();
    let ok = |comment, kind: u64, blob: &Vec<u8>, pin: i64| {
        protector_case(
            comment,
            "Valid",
            "Ok",
            device_file(&key, &[(kind, blob.clone())]),
        )
        .with_extra_output("kind", Input::Int(i64::try_from(kind).unwrap_or(0)))
        .with_extra_output("pin", Input::Int(pin))
    };
    vec![
        ok("a TPM protector of kind 2", 2, &plain, 0),
        ok("a TPM protector of kind 3 with a PIN", 3, &pin, 1),
        protector_case(
            "a root protector beside a TPM protector: the TPM one is read",
            "Valid",
            "Ok",
            device_file(&key, &[(1, vec![]), (2, plain.clone())]),
        )
        .with_extra_output("kind", Input::Int(2))
        .with_extra_output("pin", Input::Int(0)),
        protector_case(
            "a root protector only: no TPM protector",
            "Missing",
            "MissingKey",
            device_file(&key, &[(1, vec![])]),
        ),
        protector_case(
            "two TPM protectors",
            "Missing",
            "Schema",
            device_file(&key, &[(2, plain.clone()), (3, pin.clone())]),
        ),
        protector_case(
            "kind 3 over a map with no PIN",
            "Kind",
            "Binding",
            device_file(&key, &[(3, plain.clone())]),
        ),
        protector_case(
            "kind 2 over a map with a PIN",
            "Kind",
            "Binding",
            device_file(&key, &[(2, pin.clone())]),
        ),
        protector_case(
            "a reference that is not the device ID",
            "Binding",
            "Binding",
            device_file(&key, &[(2, other_ref)]),
        ),
        protector_case(
            "an unknown critical key in the tpm map",
            "Critical",
            "UnknownCritical",
            device_file(&key, &[(2, critical)]),
        ),
        protector_case(
            "a key in the protector's map that no AAD covers",
            "Critical",
            "Schema",
            device_file_with(&key, &[(2, plain.clone())], &[(7, bstr(&[0xaa]))]),
        ),
        protector_case(
            "a signer of zeros",
            "ZeroValue",
            "ZeroValue",
            device_file(&key, &[(2, zero)]),
        ),
        protector_case(
            "a tpm map that is not a map",
            "Shape",
            "Schema",
            device_file(&key, &[(2, bstr(&[1]))]),
        ),
        protector_case(
            "a device key of small order",
            "WeakKey",
            "WeakKey",
            device_file(&crate::keyfiles::WEAK_KEY, &[(2, plain)]),
        ),
    ]
}

/// `H(0^32 ‖ 0x0000017F ‖ TPML_PCR_SELECTION ‖ H(values))` (TPM 2.0 Part 3, `PolicyPCR`).
fn pcr_digest(pcrs: &[u8], values: &[[u8; 32]]) -> [u8; 32] {
    let mut bitmap = [0u8; 3];
    for pcr in pcrs {
        bitmap[usize::from(pcr / 8)] |= 1 << (pcr % 8);
    }
    let mut selection = 1u32.to_be_bytes().to_vec();
    selection.extend_from_slice(&0x000bu16.to_be_bytes());
    selection.push(3);
    selection.extend_from_slice(&bitmap);
    let flat: Vec<u8> = values.iter().flatten().copied().collect();
    sha256(&[
        &[0u8; 32],
        &0x0000_017fu32.to_be_bytes(),
        &selection,
        &sha256(&[&flat]),
    ])
}

fn digest_case(comment: &'static str, pcrs: &[u8], values: &[[u8; 32]]) -> TestCase {
    let flat: Vec<u8> = values.iter().flatten().copied().collect();
    TestCase::new(
        comment,
        &["Digest"],
        "Ok",
        vec![
            (
                "pcrs",
                Input::Ints(pcrs.iter().map(|p| i64::from(*p)).collect()),
            ),
            ("values", Input::Bytes(flat)),
        ],
    )
    .with_extra_output("digest", Input::Bytes(pcr_digest(pcrs, values).to_vec()))
}

fn selection_case(comment: &'static str, pcrs: &[u8]) -> TestCase {
    TestCase::new(
        comment,
        &["Selection"],
        "Schema",
        vec![
            (
                "pcrs",
                Input::Ints(pcrs.iter().map(|p| i64::from(*p)).collect()),
            ),
            ("values", Input::Bytes(vec![0; 32 * pcrs.len()])),
        ],
    )
}

fn digest_tests() -> Vec<TestCase> {
    let v = |fill: u8| [fill; 32];
    vec![
        digest_case("PCR 7 of zeros", &[7], &[v(0)]),
        digest_case("PCRs 4 and 7", &[4, 7], &[v(1), v(2)]),
        digest_case("the values in the other order", &[4, 7], &[v(2), v(1)]),
        digest_case(
            "PCR 23, the last of the three bitmap bytes",
            &[23],
            &[v(0xff)],
        ),
        digest_case(
            "eight PCRs",
            &[0, 1, 2, 3, 4, 5, 6, 7],
            &[v(1), v(2), v(3), v(4), v(5), v(6), v(7), v(8)],
        ),
        digest_case(
            "PCRs 8 and 16, in the second and third bitmap bytes",
            &[8, 16],
            &[v(3), v(4)],
        ),
        selection_case("no PCR", &[]),
        selection_case("nine PCRs", &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
        selection_case("PCR 24", &[24]),
        selection_case("PCRs not ascending", &[7, 4]),
    ]
}

/// The `Name` of the signer: `0x000B ‖ H(TPMT_PUBLIC)` of an ECC P-256 key with ECDSA and
/// SHA-256 and the `sign` attribute only (TPM 2.0 Part 2, 12.2.4).
fn signer_name(point: &[u8; 64]) -> [u8; 34] {
    let mut public = Vec::new();
    public.extend_from_slice(&0x0023u16.to_be_bytes());
    public.extend_from_slice(&0x000bu16.to_be_bytes());
    public.extend_from_slice(&0x0004_0000u32.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes());
    public.extend_from_slice(&0x0010u16.to_be_bytes());
    public.extend_from_slice(&0x0018u16.to_be_bytes());
    public.extend_from_slice(&0x000bu16.to_be_bytes());
    public.extend_from_slice(&0x0003u16.to_be_bytes());
    public.extend_from_slice(&0x0010u16.to_be_bytes());
    public.extend_from_slice(&32u16.to_be_bytes());
    public.extend_from_slice(&point[..32]);
    public.extend_from_slice(&32u16.to_be_bytes());
    public.extend_from_slice(&point[32..]);
    let mut name = [0u8; 34];
    name[..2].copy_from_slice(&0x000bu16.to_be_bytes());
    name[2..].copy_from_slice(&sha256(&[&public]));
    name
}

/// The policy digest of the sealed object (`PolicyAuthorize`, then `PolicyAuthValue` for a PIN)
/// and the hash the signer signs, `H(approved ‖ policyRef)`.
fn authorize_case(
    comment: &'static str,
    point: &[u8; 64],
    policy_ref: &[u8; 16],
    pin: bool,
    approved: &[u8; 32],
) -> TestCase {
    let name = signer_name(point);
    let first = sha256(&[&[0u8; 32], &0x0000_016au32.to_be_bytes(), &name]);
    let authorized = sha256(&[&first, policy_ref]);
    let digest = if pin {
        sha256(&[&authorized, &0x0000_016bu32.to_be_bytes()])
    } else {
        authorized
    };
    TestCase::new(
        comment,
        &["Authorize"],
        "Ok",
        vec![
            ("signer", Input::bytes(point)),
            ("policyRef", Input::bytes(policy_ref)),
            ("pin", Input::Int(i64::from(pin))),
            ("approved", Input::bytes(approved)),
        ],
    )
    .with_extra_output("name", Input::bytes(&name))
    .with_extra_output("digest", Input::bytes(&digest))
    .with_extra_output("hash", Input::bytes(&sha256(&[approved, policy_ref])))
}

fn authorize_tests() -> Vec<TestCase> {
    let (g, h) = (point(POINT_1), point(POINT_2));
    let approved = pcr_digest(&[4, 7], &[[1; 32], [2; 32]]);
    vec![
        authorize_case("a signer, no PIN", &g, &[0x42; 16], false, &approved),
        authorize_case(
            "the same with a PIN: PolicyAuthValue comes after",
            &g,
            &[0x42; 16],
            true,
            &approved,
        ),
        authorize_case("another signer", &h, &[0x42; 16], false, &approved),
        authorize_case("another reference", &g, &[0x43; 16], false, &approved),
        authorize_case(
            "another approved digest",
            &g,
            &[0x42; 16],
            false,
            &[0x99; 32],
        ),
    ]
}

/// One PIN: the 32-byte `authValue` the TPM sees is `SHA-256("crypthix/v0/tpm-pin" ‖ vault_id ‖
/// NFKC(pin))` (FS-99), with the NFKC form written here by hand from the Unicode data, never by
/// the code under test. A PIN of fewer than 6 characters of that form is not accepted (`accepted` 0).
fn pin_case(
    comment: &'static str,
    vault: u8,
    typed: &str,
    normalized: &str,
    accepted: bool,
) -> TestCase {
    let vault_id = [vault; 16];
    let case = TestCase::new(
        comment,
        &["PinAuth"],
        "Ok",
        vec![
            ("vaultId", Input::bytes(&vault_id)),
            ("pin", Input::text(typed)),
        ],
    )
    .with_extra_output("normalized", Input::text(normalized))
    .with_extra_output("accepted", Input::Int(i64::from(accepted)));
    if accepted {
        case.with_extra_output(
            "pinDigest",
            Input::bytes(&sha256(&[
                b"crypthix/v0/tpm-pin",
                &vault_id,
                normalized.as_bytes(),
            ])),
        )
    } else {
        case
    }
}

fn pin_tests() -> Vec<TestCase> {
    vec![
        pin_case("an ASCII PIN", 0x66, "123456", "123456", true),
        pin_case(
            "the same PIN in another vault",
            0x67,
            "123456",
            "123456",
            true,
        ),
        pin_case(
            "full-width digits are the ASCII PIN (NFKC)",
            0x66,
            "\u{ff11}\u{ff12}\u{ff13}\u{ff14}\u{ff15}\u{ff16}",
            "123456",
            true,
        ),
        pin_case(
            "six letters with a combining accent are the composed letters",
            0x66,
            "e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}",
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
            true,
        ),
        pin_case(
            "a ligature expands (NFKC): seven characters",
            0x66,
            "\u{fb01}nger1",
            "finger1",
            true,
        ),
        pin_case(
            "a 7-character PIN with a multi-byte letter",
            0x66,
            "p\u{e4}ssw0r",
            "p\u{e4}ssw0r",
            true,
        ),
        pin_case("five characters", 0x66, "12345", "12345", false),
        pin_case(
            "six code points that normalize to three characters",
            0x66,
            "e\u{301}e\u{301}e\u{301}",
            "\u{e9}\u{e9}\u{e9}",
            false,
        ),
        pin_case(
            "five code points that expand to six characters: the length counts the NFKC form",
            0x66,
            "\u{fb01}1234",
            "fi1234",
            true,
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    VectorSet {
        file: "tv-26-tpm-sealing.json",
        set: "TV-26",
        structure: "tpm-sealing",
        seed: None,
        extra: vec![(
            "limits",
            "the tpm map: a sealed object's public area and private part of at most 256 bytes each, a signer point of 64 bytes and a reference of 16 that are not zero, 1 to 8 PCRs of 0 to 23 in ascending order, a PIN flag and at most 8 signed policies of a 32-byte digest and a 64-byte signature; a slot of kind 3 has no kdf block and a threshold of 1; a device key file has at most one protector of kind 2 or 3, whose kind says whether the map has a PIN",
        )],
        notes: vec![
            (
                "Valid",
                &["FS-40", "M-19", "T-29"],
                "A file that reads, with the number of PCRs, the PIN flag and the number of signed policies (or the protector's kind).",
            ),
            (
                "Cap",
                &["FS-11", "M-19"],
                "Eight signed policies and 256-byte parts read; one more is refused when it is reached.",
            ),
            (
                "Selection",
                &["FS-93", "M-19"],
                "One to eight PCRs below 24, strictly ascending.",
            ),
            (
                "ZeroValue",
                &["FS-14", "M-19"],
                "A signer point or a policy reference of zeros is refused.",
            ),
            (
                "Shape",
                &["FS-10", "FS-93", "M-19"],
                "Every key of the tpm map is required, with its type and length.",
            ),
            (
                "Kind",
                &["FS-40", "M-19"],
                "A TPM slot is kind 3 with no kdf block; the protector's kind agrees with the map's PIN flag.",
            ),
            (
                "Threshold",
                &["FS-41", "M-19"],
                "A threshold of 1 only in this suite; above the count is malformed.",
            ),
            (
                "Critical",
                &["FS-10", "FS-93", "M-19"],
                "An unknown negative key is refused, in the tpm map as in the slot.",
            ),
            (
                "Frame",
                &["FS-93", "M-19"],
                "The preamble's length is the body's length.",
            ),
            (
                "Missing",
                &["FS-40", "M-14", "M-19"],
                "A device key file with no TPM protector, or with two, is not read as one.",
            ),
            (
                "WeakKey",
                &["FS-14", "M-14"],
                "A device key of small order is never accepted.",
            ),
            (
                "Digest",
                &["FS-40", "M-19", "T-29"],
                "The PolicyPCR digest: H(0^32 ‖ CC_PolicyPCR ‖ TPML_PCR_SELECTION ‖ H(values in PCR order)).",
            ),
            (
                "Binding",
                &["FS-93", "M-19"],
                "The policy reference is the slot's own ID, or the device's for a protector.",
            ),
            (
                "Order",
                &["FS-93", "M-19"],
                "Two faults in one map: the first item in byte order decides.",
            ),
            (
                "PinAuth",
                &["FS-99", "M-19"],
                "The PIN's authValue, SHA-256 of the label, the vault ID and the NFKC form of the PIN, and the length rule counted on that form.",
            ),
            (
                "Authorize",
                &["FS-38", "M-19", "T-29"],
                "The signer's Name, the policy digest of the sealed object (PolicyAuthorize with the reference, then PolicyAuthValue for a PIN) and the hash the signer signs.",
            ),
        ],
        groups: vec![
            ("TpmSlot", slot_tests()),
            ("TpmProtector", protector_tests()),
            ("PcrDigest", digest_tests()),
            ("Authorize", authorize_tests()),
            ("PinAuth", pin_tests()),
        ],
    }
}

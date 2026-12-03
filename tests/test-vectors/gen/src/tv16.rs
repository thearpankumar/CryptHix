//! TV-16: shares and the recovery text (FS-31, FS-42 to FS-45, section 9.2).
//!
//! The recovery text is written here from section 9.2 and SLIP-39's checksum (RS1024 over
//! GF(1024)), the wordlist being the vendored data file and nothing else of `crypthix-crypto`.

use crypthix_crypto::test_rng::Stream;

use crate::cx;
use crate::keyfiles::seal;
use crate::labels::full;
use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

const WORDS: &str =
    include_str!("../../../../crates/foundation/crypto/src/recovery/slip39-wordlist.txt");

/// The order of the Ristretto255 scalar field, little-endian.
const ELL: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

const GEN: [u32; 10] = [
    0x00e0_e040,
    0x01c1_c080,
    0x0383_8100,
    0x0707_0200,
    0x0e0e_0009,
    0x1c0c_2412,
    0x3808_6c24,
    0x3090_fc48,
    0x21b1_f890,
    0x03f3_f120,
];

fn seed() -> [u8; 32] {
    *blake3::hash(b"crypthix-vector-gen TV-16").as_bytes()
}

/// SLIP-39's RS1024 polymod.
fn polymod(values: &[u32]) -> u32 {
    let mut chk = 1u32;
    for value in values {
        let top = chk >> 20;
        chk = ((chk & 0xf_ffff) << 10) ^ value;
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn customisation(vault: &[u8; 16]) -> Vec<u32> {
    b"crypthix-v0"
        .iter()
        .chain(vault.iter())
        .map(|b| u32::from(*b))
        .collect()
}

/// The 55 bytes of FS-45: `share_set_id ‖ u32be version ‖ x ‖ t ‖ n ‖ y`.
fn payload(set: &[u8; 16], version: u32, x: u8, t: u8, n: u8, y: &[u8; 32]) -> Vec<u8> {
    let mut out = set.to_vec();
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&[x, t, n]);
    out.extend_from_slice(y);
    out
}

/// The 47 word indices of a payload: 44 of data, 3 of checksum.
fn indices(vault: &[u8; 16], payload: &[u8]) -> Vec<u32> {
    assert_eq!(payload.len(), 55);
    let mut data = Vec::new();
    for word in 0..44 {
        let mut value = 0u32;
        for bit in word * 10..word * 10 + 10 {
            value = (value << 1) | u32::from((payload[bit / 8] >> (7 - bit % 8)) & 1);
        }
        data.push(value);
    }
    let mut input = customisation(vault);
    input.extend_from_slice(&data);
    input.extend_from_slice(&[0, 0, 0]);
    let checksum = polymod(&input) ^ 1;
    data.extend_from_slice(&[
        (checksum >> 20) & 1023,
        (checksum >> 10) & 1023,
        checksum & 1023,
    ]);
    data
}

fn words_of(indices: &[u32]) -> Vec<&'static str> {
    let list: Vec<&str> = WORDS.lines().collect();
    assert_eq!(list.len(), 1024);
    indices.iter().map(|i| list[*i as usize]).collect()
}

fn sheet(vault: &[u8; 16], payload: &[u8]) -> String {
    words_of(&indices(vault, payload)).join(" ")
}

fn y_below_ell(stream: &mut Stream) -> [u8; 32] {
    let mut y: [u8; 32] = stream.bytes();
    y[31] &= 0x07;
    y
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn text_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "recovery text");
    let vault: [u8; 16] = stream.bytes();
    let other_vault: [u8; 16] = stream.bytes();
    let set: [u8; 16] = stream.bytes();
    let y = y_below_ell(&mut stream);
    let good = payload(&set, 2, 2, 1, 2, &y);
    let text = sheet(&vault, &good);
    let ok_outputs =
        |t: TestCase, x: u8, tt: u8, n: u8, set: &[u8; 16], version: i64, y: &[u8; 32]| {
            t.with_outputs(vec![
                ("shareSetId", Input::bytes(set)),
                ("version", Input::Int(version)),
                ("x", Input::Int(i64::from(x))),
                ("t", Input::Int(i64::from(tt))),
                ("n", Input::Int(i64::from(n))),
                ("y", Input::bytes(y)),
            ])
        };
    let case = |comment, flags: &[&'static str], expect, vault: &[u8; 16], text: &str| {
        TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("vaultId", Input::bytes(vault)),
                ("text", Input::text(text)),
            ],
        )
    };
    let words: Vec<&str> = text.split(' ').collect();
    let mut swapped = words.clone();
    swapped.swap(3, 4);
    let mut other_word = words.clone();
    other_word[10] = if other_word[10] == "academic" {
        "acid"
    } else {
        "academic"
    };
    let mut unknown = words.clone();
    unknown[0] = "crypthix";
    let mut long_token = words.clone();
    long_token[0] = "academicians";
    let spaced = format!(
        "  {}\n{}  ",
        words[..20].join("  ").to_uppercase(),
        words[20..].join("\t")
    );
    let with = |x: u8, t: u8, n: u8, version: u32, set: &[u8; 16], y: &[u8; 32]| {
        sheet(&vault, &payload(set, version, x, t, n, y))
    };
    let y_max = [0xffu8; 32];
    let mut y_ell_minus = ELL;
    y_ell_minus[0] -= 1;
    vec![
        ok_outputs(
            case("a sheet", &["RecoveryText"], "Ok", &vault, &text),
            2,
            1,
            2,
            &set,
            2,
            &y,
        ),
        ok_outputs(
            case(
                "case, spacing and line breaks are ignored",
                &["RecoveryText"],
                "Ok",
                &vault,
                &spaced,
            ),
            2,
            1,
            2,
            &set,
            2,
            &y,
        ),
        ok_outputs(
            case(
                "the widest set: x, t and n of 16",
                &["RecoveryText"],
                "Ok",
                &vault,
                &with(16, 16, 16, 1, &set, &y),
            ),
            16,
            16,
            16,
            &set,
            1,
            &y,
        ),
        ok_outputs(
            case(
                "y one below the group order is canonical",
                &["RecoveryText"],
                "Ok",
                &vault,
                &with(1, 1, 2, 1, &set, &y_ell_minus),
            ),
            1,
            1,
            2,
            &set,
            1,
            &y_ell_minus,
        ),
        case(
            "a sheet for another vault",
            &["Checksum"],
            "Checksum",
            &other_vault,
            &text,
        ),
        case(
            "two words swapped",
            &["Checksum"],
            "Checksum",
            &vault,
            &swapped.join(" "),
        ),
        case(
            "one word changed",
            &["Checksum"],
            "Checksum",
            &vault,
            &other_word.join(" "),
        ),
        case(
            "a word that is not on the list",
            &["Checksum"],
            "Checksum",
            &vault,
            &unknown.join(" "),
        ),
        case(
            "a token of more than eight letters",
            &["Checksum"],
            "Checksum",
            &vault,
            &long_token.join(" "),
        ),
        case(
            "46 words",
            &["Checksum"],
            "Checksum",
            &vault,
            &words[..46].join(" "),
        ),
        case(
            "48 words",
            &["Checksum"],
            "Checksum",
            &vault,
            &format!("{text} academic"),
        ),
        case("no words", &["Checksum"], "Checksum", &vault, ""),
        case(
            "x of 0, with a valid checksum",
            &["ShareFields"],
            "ShareInvalid",
            &vault,
            &with(0, 1, 2, 1, &set, &y),
        ),
        case(
            "x above n",
            &["ShareFields"],
            "ShareInvalid",
            &vault,
            &with(3, 1, 2, 1, &set, &y),
        ),
        case(
            "t above n",
            &["ShareFields"],
            "ShareInvalid",
            &vault,
            &with(1, 3, 2, 1, &set, &y),
        ),
        case(
            "t of 0",
            &["ShareFields"],
            "ShareInvalid",
            &vault,
            &with(1, 0, 2, 1, &set, &y),
        ),
        case(
            "n of 17",
            &["ShareFields"],
            "ShareInvalid",
            &vault,
            &with(1, 1, 17, 1, &set, &y),
        ),
        case(
            "y equal to the group order",
            &["ScalarCheck"],
            "ShareInvalid",
            &vault,
            &with(1, 1, 2, 1, &set, &ELL),
        ),
        case(
            "y of 2^256 - 1",
            &["ScalarCheck"],
            "ShareInvalid",
            &vault,
            &with(1, 1, 2, 1, &set, &y_max),
        ),
        case(
            "y of 0",
            &["ZeroKey"],
            "ZeroValue",
            &vault,
            &with(1, 1, 2, 1, &set, &[0; 32]),
        ),
        case(
            "a share set ID of zeros",
            &["ZeroKey"],
            "ZeroValue",
            &vault,
            &with(1, 1, 2, 1, &[0; 16], &y),
        ),
        case(
            "a share set version of 0",
            &["ZeroKey"],
            "ZeroValue",
            &vault,
            &with(1, 1, 2, 0, &set, &y),
        ),
    ]
}

/// One share as `share_set_id ‖ u32be version ‖ x ‖ t ‖ n ‖ y`, 54 bytes.
fn share(set: &[u8; 16], version: u32, x: u8, t: u8, n: u8, y: &[u8; 32]) -> Vec<u8> {
    payload(set, version, x, t, n, y)[..].to_vec()
}

fn combine_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "combine");
    let set: [u8; 16] = stream.bytes();
    let other_set: [u8; 16] = stream.bytes();
    let y = y_below_ell(&mut stream);
    let other_y = y_below_ell(&mut stream);
    let case = |comment, flags: &[&'static str], expect, shares: &[Vec<u8>]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![("shares", Input::Bytes(shares.concat()))],
        );
        if expect == "Ok" {
            test.with_outputs(vec![("y", Input::bytes(&y))])
        } else {
            test
        }
    };
    vec![
        case(
            "one share of a 1-of-2 set",
            &["Combine"],
            "Ok",
            &[share(&set, 1, 1, 1, 2, &y)],
        ),
        case(
            "both shares of a 1-of-2 set",
            &["Combine"],
            "Ok",
            &[share(&set, 1, 1, 1, 2, &y), share(&set, 1, 2, 1, 2, &y)],
        ),
        case("no shares", &["ShareFields"], "ShareInvalid", &[]),
        case(
            "x above n",
            &["ShareFields"],
            "ShareInvalid",
            &[share(&set, 1, 3, 1, 2, &y)],
        ),
        case(
            "the same x twice",
            &["ShareFields"],
            "ShareInvalid",
            &[share(&set, 1, 1, 1, 2, &y), share(&set, 1, 1, 1, 2, &y)],
        ),
        case(
            "shares of two sets",
            &["ShareMix"],
            "ShareMix",
            &[
                share(&set, 1, 1, 1, 2, &y),
                share(&other_set, 1, 2, 1, 2, &y),
            ],
        ),
        case(
            "shares of two versions",
            &["ShareMix"],
            "ShareMix",
            &[share(&set, 1, 1, 1, 2, &y), share(&set, 2, 2, 1, 2, &y)],
        ),
        case(
            "shares of sets of another size",
            &["ShareMix"],
            "ShareMix",
            &[share(&set, 1, 1, 1, 2, &y), share(&set, 1, 2, 1, 3, &y)],
        ),
        case(
            "a threshold above 1, not yet supported",
            &["Combine"],
            "Feature",
            &[share(&set, 1, 1, 2, 3, &y)],
        ),
        case(
            "two t = 1 shares with different secrets",
            &["ScalarCheck"],
            "ShareInvalid",
            &[
                share(&set, 1, 1, 1, 2, &y),
                share(&set, 1, 2, 1, 2, &other_y),
            ],
        ),
    ]
}

fn root_commit(y: &[u8; 32], vault: &[u8; 16]) -> [u8; 32] {
    let root_key = cx::kdf(y, None, full("kdf", "root"), vault);
    cx::kdf(&root_key, None, full("kdf", "root-commit"), vault)
}

fn commit_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "root commit");
    let vault: [u8; 16] = stream.bytes();
    let other_vault: [u8; 16] = stream.bytes();
    let y = y_below_ell(&mut stream);
    let other_y = y_below_ell(&mut stream);
    let case = |comment, expect, vault: &[u8; 16], commit: &[u8; 32]| {
        TestCase::new(
            comment,
            &["RootCommit"],
            expect,
            vec![
                ("vaultId", Input::bytes(vault)),
                ("y", Input::bytes(&y)),
                ("rootCommit", Input::bytes(commit)),
            ],
        )
    };
    vec![
        case(
            "the recovered secret gives the commitment",
            "Ok",
            &vault,
            &root_commit(&y, &vault),
        ),
        case(
            "the commitment of another secret",
            "RootCommit",
            &vault,
            &root_commit(&other_y, &vault),
        ),
        case(
            "the commitment of another vault",
            "RootCommit",
            &vault,
            &root_commit(&y, &other_vault),
        ),
        case(
            "the secret read for another vault",
            "RootCommit",
            &other_vault,
            &root_commit(&y, &vault),
        ),
    ]
}

fn plaintext_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "share plaintext");
    let key: [u8; 32] = stream.bytes();
    let aad: [u8; 40] = stream.bytes();
    let y = y_below_ell(&mut stream);
    let build = |x: u8, kind: u8, y: &[u8], stream: &mut Stream| {
        let mut plain = vec![x, kind];
        plain.extend_from_slice(y);
        seal(&key, &aad, &plain, stream)
    };
    let case = |comment, flags: &[&'static str], expect, sealed: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("key", Input::bytes(&key)),
                ("aad", Input::bytes(&aad)),
                ("sealed", Input::bytes(sealed)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![
                ("x", Input::Int(1)),
                ("slotKind", Input::Int(1)),
                ("y", Input::bytes(&y)),
            ])
        } else {
            test
        }
    };
    let good = build(1, 1, &y, &mut stream);
    let mut flipped = good.clone();
    *flipped.last_mut().expect("byte") ^= 1;
    let short = seal(&key, &aad, &[&[1u8, 1][..], &y[..31]].concat(), &mut stream);
    let long = seal(&key, &aad, &[&[1u8, 1][..], &y, &[0]].concat(), &mut stream);
    vec![
        case("a share of 34 bytes", &["SharePlaintext"], "Ok", &good),
        case("a flipped byte", &["SharePlaintext"], "Decrypt", &flipped),
        case(
            "33 bytes of plaintext",
            &["SharePlaintext"],
            "Truncated",
            &short,
        ),
        case(
            "35 bytes of plaintext",
            &["SharePlaintext"],
            "TrailingBytes",
            &long,
        ),
        case(
            "x of 0",
            &["ShareFields"],
            "ShareInvalid",
            &build(0, 1, &y, &mut stream),
        ),
        case(
            "y equal to the group order",
            &["ScalarCheck"],
            "ShareInvalid",
            &build(1, 1, &ELL, &mut stream),
        ),
        case(
            "y of 0",
            &["ZeroKey"],
            "ZeroValue",
            &build(1, 1, &[0; 32], &mut stream),
        ),
    ]
}

/// Crockford's alphabet and the 37 symbols of his check character (the last five are only ever
/// check symbols).
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CROCKFORD_CHECK: &[u8; 37] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";

/// The text of a `vault_id` (FS-45): the 128 bits behind two zero bits, cut into 26 groups of
/// five bits and written with Crockford's alphabet, then the check symbol of the number modulo
/// 37. Written from bits, and the modulus from the bytes by Horner's rule, so that it shares
/// nothing with a decoder that works on one 128-bit number.
fn vault_text(id: &[u8; 16]) -> String {
    let mut bits = vec![0u8, 0u8];
    for byte in id {
        for shift in (0..8).rev() {
            bits.push((byte >> shift) & 1);
        }
    }
    assert_eq!(bits.len(), 130);
    let mut text: String = bits
        .chunks(5)
        .map(|group| {
            let value = group.iter().fold(0usize, |v, b| v * 2 + usize::from(*b));
            char::from(CROCKFORD[value])
        })
        .collect();
    let check = id
        .iter()
        .fold(0usize, |acc, b| (acc * 256 + usize::from(*b)) % 37);
    text.push(char::from(CROCKFORD_CHECK[check]));
    text
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn vault_text_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "vault id text");
    let mut one = [0u8; 16];
    one[15] = 1;
    let mut thirty_six = [0u8; 16];
    thirty_six[15] = 36;
    let random_a: [u8; 16] = stream.bytes();
    let random_b: [u8; 16] = stream.bytes();
    let ok = |comment, text: &str, id: &[u8; 16]| {
        TestCase::new(
            comment,
            &["VaultIdText"],
            "Ok",
            vec![("text", Input::text(text))],
        )
        .with_outputs(vec![
            ("vaultId", Input::bytes(id)),
            ("canonical", Input::text(&vault_text(id))),
        ])
    };
    let refused = |comment, text: &str| {
        TestCase::new(
            comment,
            &["Checksum"],
            "Checksum",
            vec![("text", Input::text(text))],
        )
    };
    let text_a = vault_text(&random_a);
    let text_b = vault_text(&random_b);
    let zero_text = vault_text(&[0u8; 16]);
    let one_text = vault_text(&one);
    assert_eq!(one_text, "000000000000000000000000011");
    assert!(vault_text(&thirty_six).ends_with('U'), "the check symbol U");
    // One symbol changed, the check symbol changed, and two different neighbours swapped.
    let mut changed = text_a.clone().into_bytes();
    changed[7] = if changed[7] == b'7' { b'8' } else { b'7' };
    let mut wrong_check = text_b.clone().into_bytes();
    wrong_check[26] = if wrong_check[26] == b'0' { b'1' } else { b'0' };
    let mut swapped = text_a.clone().into_bytes();
    let at = (3..20)
        .find(|i| swapped[*i] != swapped[*i + 1])
        .expect("two neighbours that differ");
    swapped.swap(at, at + 1);
    let dashed: String = text_a
        .as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).expect("ascii"))
        .collect::<Vec<_>>()
        .join("-");
    vec![
        ok("the zero ID", &zero_text, &[0u8; 16]),
        ok("the number 1", &one_text, &one),
        ok(
            "the number 36: the check symbol is U",
            &vault_text(&thirty_six),
            &thirty_six,
        ),
        ok(
            "all bits set: the first symbol is 7",
            &vault_text(&[0xff; 16]),
            &[0xff; 16],
        ),
        ok("a random ID", &text_a, &random_a),
        ok("another random ID", &text_b, &random_b),
        ok("lower case", &text_a.to_lowercase(), &random_a),
        ok("dashes are ignored", &dashed, &random_a),
        ok(
            "I and L read as 1, O as 0",
            "OOOOOOOOOOOOOOOOOOOOOOOOOIl",
            &one,
        ),
        ok(
            "a lower case check symbol",
            &vault_text(&thirty_six).to_lowercase(),
            &thirty_six,
        ),
        refused(
            "one symbol changed",
            std::str::from_utf8(&changed).expect("ascii"),
        ),
        refused(
            "the check symbol changed",
            std::str::from_utf8(&wrong_check).expect("ascii"),
        ),
        refused(
            "two different neighbours swapped",
            std::str::from_utf8(&swapped).expect("ascii"),
        ),
        refused("26 symbols, no check symbol", &text_a[..26]),
        refused("28 symbols", &format!("{text_a}0")),
        refused("no text", ""),
        refused(
            "a first symbol of 8: the number does not fit 128 bits",
            "800000000000000000000000000",
        ),
        refused("U as a data symbol", "U00000000000000000000000000"),
        refused("an unknown symbol", "0000000000000000000000000!0"),
        refused(
            "a letter that is not ASCII",
            "00000000000000000000000000\u{e9}",
        ),
        refused("1,000 symbols", &"0".repeat(1000)),
    ]
}

pub(crate) fn set() -> VectorSet {
    let seed = seed();
    VectorSet {
        file: "tv-16-shares.json",
        set: "TV-16",
        structure: "share",
        seed: Some(seed),
        extra: vec![],
        notes: vec![
            (
                "RecoveryText",
                &["FS-45", "M-35", "M-18"],
                "The recovery text is 47 words of the SLIP-39 list: 44 of data and an RS1024 checksum whose customisation string is `crypthix-v0` and the vault ID. Case and spacing are ignored.",
            ),
            (
                "Checksum",
                &["FS-45", "T-80", "M-18"],
                "Any text that is not 47 words of the list with a valid checksum for this vault is `Checksum`, so a sheet of another vault fails.",
            ),
            (
                "ShareFields",
                &["FS-43", "M-18", "T-33"],
                "x must be in 1..=n and distinct, t at most n and n at most 16.",
            ),
            (
                "ScalarCheck",
                &["FS-31", "FS-43", "T-33"],
                "y must be a canonical scalar below the group order; t = 1 shares are all the secret.",
            ),
            (
                "ZeroKey",
                &["FS-03", "FS-43", "T-33"],
                "A share of zero, or an ID or version of zero, is refused.",
            ),
            (
                "Combine",
                &["FS-42", "FS-43", "M-18"],
                "In Phase 1 shares combine only for t = 1, where each is the secret.",
            ),
            (
                "ShareMix",
                &["FS-43", "M-18", "T-33"],
                "Shares of different sets, versions or sizes are never combined.",
            ),
            (
                "RootCommit",
                &["FS-43", "M-18", "T-33"],
                "The recovered secret must give the root commitment of the signed config.",
            ),
            (
                "SharePlaintext",
                &["FS-42", "M-18"],
                "A share plaintext is exactly `x ‖ slot_kind ‖ y` in 34 bytes.",
            ),
            (
                "VaultIdText",
                &["FS-45", "FS-02", "M-35"],
                "The `vault_id` on the recovery sheet is 26 Crockford Base32 symbols of its 128 bits behind two zero bits and a check symbol, the number modulo 37 (`0-9A-Z*~$=U`); case, dashes and the readings of I and L as 1 and O as 0 are ignored, and any other text is refused, so one wrong symbol is caught.",
            ),
        ],
        groups: vec![
            ("RecoveryText", text_tests(&seed)),
            ("Combine", combine_tests(&seed)),
            ("RootCommit", commit_tests(&seed)),
            ("SharePlaintext", plaintext_tests(&seed)),
            ("VaultIdText", vault_text_tests(&seed)),
        ],
    }
}

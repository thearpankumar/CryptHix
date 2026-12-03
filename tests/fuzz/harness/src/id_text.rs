//! ID and counter text: canonical text round-trips, and nothing panics (FS-92).

use std::fmt::Display;
use std::str::FromStr;

use crypthix_bus::queue_name::{self, Name};
use crypthix_types::id::{CertSeq, ConfigSeq, DeviceId, DeviceSetSeq, Epoch, KeyId, KeyringGen};
use crypthix_types::id::{JobSeq, LogSeq, ObjectVersion, RootSeq, SenderId, ShardId};
use crypthix_types::id::{ShareSetId, crockford};
use crypthix_types::id::{ShareSetVersion, SlotId, VaultId, VaultNonce};

/// Parses `text` as `T`; if it is accepted, it must print back exactly.
fn round_trip<T: FromStr + Display>(text: &str) {
    if let Ok(value) = text.parse::<T>() {
        assert_eq!(
            value.to_string(),
            text,
            "an ID or counter has one canonical text"
        );
    }
}

/// The alphabet and the 37 check symbols of Crockford's Base32 (FS-45), written out again here.
const SYMBOLS: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHECKS: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";

/// The text of an ID, from bits and Horner's rule (no 128-bit number, unlike the code under test).
fn oracle_encode(id: &[u8; 16]) -> String {
    let mut bits = vec![0_u8, 0_u8];
    bits.extend(
        id.iter()
            .flat_map(|byte| (0..8).rev().map(move |s| (byte >> s) & 1)),
    );
    let mut text: String = bits
        .chunks(5)
        .map(|group| {
            char::from(SYMBOLS[group.iter().fold(0_usize, |v, b| v * 2 + usize::from(*b))])
        })
        .collect();
    let check = id
        .iter()
        .fold(0_usize, |acc, b| (acc * 256 + usize::from(*b)) % 37);
    text.push(char::from(CHECKS[check]));
    text
}

/// What the text means, read a second way: the symbols (case, dashes, I, L, O as the rule says)
/// must be 27, the first at most 7, and the last the check symbol of the bytes.
fn oracle_decode(text: &str) -> Option<[u8; 16]> {
    let symbols: Vec<u8> = text
        .bytes()
        .filter(|b| *b != b'-')
        .map(|b| match b.to_ascii_uppercase() {
            b'I' | b'L' => b'1',
            b'O' => b'0',
            other => other,
        })
        .collect();
    if symbols.len() != 27 {
        return None;
    }
    let mut bits: Vec<u8> = Vec::new();
    for symbol in &symbols[..26] {
        let value = SYMBOLS.iter().position(|s| s == symbol)?;
        bits.extend(
            (0..5)
                .rev()
                .map(|s| u8::try_from((value >> s) & 1).expect("a bit")),
        );
    }
    if bits[..2] != [0, 0] {
        return None;
    }
    let mut id = [0_u8; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = bits[2 + 8 * i..10 + 8 * i].iter().fold(0, |v, b| v * 2 + b);
    }
    let check = id
        .iter()
        .fold(0_usize, |acc, b| (acc * 256 + usize::from(*b)) % 37);
    (symbols[26] == CHECKS[check]).then_some(id)
}

/// The text form of a vault ID (FS-45): the code and the second reading must agree on every
/// text (accepted or refused, and what it means), the first 16 bytes of the input as an ID must
/// make the oracle's text and read back, and every single changed symbol must be refused.
fn crockford_text(data: &[u8], text: Option<&str>) {
    if let Some(text) = text {
        let ours = crockford::decode(text);
        assert_eq!(ours, oracle_decode(text), "one reading of an ID text");
        if let Some(id) = ours {
            assert_eq!(
                crockford::encode(&id),
                oracle_encode(&id),
                "one canonical text"
            );
        }
    }
    let Some(head) = data.get(..16) else {
        return;
    };
    let id: [u8; 16] = head.try_into().expect("16 bytes");
    let written = crockford::encode(&id);
    assert_eq!(written, oracle_encode(&id), "one text for an ID");
    assert_eq!(crockford::decode(&written), Some(id), "the text reads back");
    for at in 0..written.len() {
        for symbol in CHECKS {
            let mut changed = written.clone().into_bytes();
            if changed[at] == *symbol {
                continue;
            }
            changed[at] = *symbol;
            let changed = String::from_utf8(changed).expect("ASCII");
            assert_ne!(
                crockford::decode(&changed),
                Some(id),
                "a changed symbol is caught: {changed}"
            );
        }
    }
}

/// Parses `data`, when it is UTF-8, as every clear ID (lowercase hex) and every counter
/// (decimal without leading zeros), as the name of a file in a queue folder, which is a sender
/// ID and a job counter (FS-92), and as the Crockford text of a vault ID with its check symbol
/// (FS-45, compared with a second reading, and the first 16 bytes as an ID written and read).
///
/// # Panics
///
/// If an accepted text does not print back exactly, a queue file name that parses as a job does
/// not make the same name again, or the Crockford code and its second reading differ.
pub fn id_text(data: &[u8]) {
    crockford_text(data, std::str::from_utf8(data).ok());
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    round_trip::<VaultId>(text);
    round_trip::<VaultNonce>(text);
    round_trip::<DeviceId>(text);
    round_trip::<SlotId>(text);
    round_trip::<ShareSetId>(text);
    round_trip::<SenderId>(text);
    round_trip::<ShardId>(text);
    round_trip::<KeyId>(text);
    round_trip::<Epoch>(text);
    round_trip::<KeyringGen>(text);
    round_trip::<ShareSetVersion>(text);
    round_trip::<RootSeq>(text);
    round_trip::<ConfigSeq>(text);
    round_trip::<DeviceSetSeq>(text);
    round_trip::<CertSeq>(text);
    round_trip::<ObjectVersion>(text);
    round_trip::<LogSeq>(text);
    round_trip::<JobSeq>(text);
    if let Name::Job(sender, seq, stage) = queue_name::parse(text) {
        assert_eq!(
            queue_name::file_name(&sender, seq, stage),
            text,
            "a queue file has one canonical name"
        );
    }
}

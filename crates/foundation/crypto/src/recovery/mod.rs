//! The recovery text of the printed recovery share (FS-45, section 9.2).
//!
//! `share_set_id[16] ‖ u32be version ‖ u8 x ‖ u8 t ‖ u8 n ‖ y[32]` is 55 bytes, 44 words of 10
//! bits from the SLIP-39 wordlist, then 3 words of RS1024 checksum whose customisation string
//! is the ASCII `crypthix-v0` followed by the 16 raw bytes of the `vault_id`, each byte one
//! value: 47 words. It is not a SLIP-39 share. Every malformed text (an unknown word, a wrong
//! number of words, a bad checksum, the wrong vault) is `Checksum`, so a sheet tells a typist
//! nothing but that it is wrong; the fields are checked after the checksum, `ShareInvalid`
//! for an `x`, `t` or `n` out of range or a `y` that is not a canonical scalar, `ZeroValue` for
//! `y` of zero.
//!
//! The secret is only ever in a [`SecretBuf`] or a [`RootSecret`]; word indices and the payload
//! are wiped when the call returns. The text a caller passes to [`decode`] is the caller's to
//! wipe, and the text [`encode`] returns is in protected memory. Looking a word up takes time
//! that depends on the word (a binary search), which the typist's keyboard and screen leak
//! far more of.

use std::num::NonZeroU8;

use zeroize::Zeroizing;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{ShareSetId, ShareSetVersion, VaultId};

use crate::key::KeyError;
use crate::root_secret::RootSecret;
use crate::secure_mem::{MemError, SecretBuf};

const WORDLIST: &str = include_str!("slip39-wordlist.txt");
/// Words in the SLIP-39 list: 10 bits each. `words()[index]` below relies on there being exactly
/// this many, so the build fails if the vendored file changes its line count.
const WORDLIST_LEN: usize = 1024;
const _: () = {
    let bytes = WORDLIST.as_bytes();
    let mut lines = 0;
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\n' {
            lines += 1;
        }
        at += 1;
    }
    assert!(
        lines == WORDLIST_LEN,
        "the SLIP-39 wordlist has 1,024 lines"
    );
};
const PAYLOAD_LEN: usize = 55;
const DATA_WORDS: usize = 44;
/// Words on a sheet: 44 of data and 3 of checksum.
pub const WORDS: usize = 47;
/// The most shares a set has (FS-45, section 9.1).
const MAX_SHARES: u8 = 16;
const CUSTOMISATION: &[u8] = b"crypthix-v0";
const GENERATORS: [u32; 10] = [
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

/// The clear fields of a recovery share (FS-45).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RecoveryMeta {
    /// The share set the sheet belongs to.
    pub share_set_id: ShareSetId,
    /// Its `share_set_version`.
    pub version: ShareSetVersion,
    /// This share's index, in `1..=n`.
    pub x: NonZeroU8,
    /// The threshold, at most `n`.
    pub t: NonZeroU8,
    /// The number of shares, at most 16.
    pub n: NonZeroU8,
}

fn polymod(values: impl Iterator<Item = u32>) -> u32 {
    let mut checksum = 1u32;
    for value in values {
        let top = checksum >> 20;
        checksum = ((checksum & 0x000f_ffff) << 10) ^ value;
        for (bit, generator) in GENERATORS.iter().enumerate() {
            if (top >> bit) & 1 == 1 {
                checksum ^= generator;
            }
        }
    }
    checksum
}

fn customisation(vault_id: &VaultId) -> impl Iterator<Item = u32> + '_ {
    CUSTOMISATION
        .iter()
        .chain(vault_id.as_bytes())
        .map(|byte| u32::from(*byte))
}

fn words() -> Vec<&'static str> {
    WORDLIST.lines().collect()
}

/// Writes the sheet of `secret`: 47 words separated by single spaces, in protected memory.
///
/// A writer refuses what [`decode`] rejects: `meta` with more than 16 shares, an `x` above `n`
/// or a `t` above `n` is `ShareInvalid` and writes no sheet.
///
/// # Errors
///
/// [`KeyError::Format`] with `ShareInvalid` for such a `meta`; [`KeyError::Memory`] if no
/// protected memory is free for the text.
pub fn encode(
    secret: &RootSecret,
    meta: &RecoveryMeta,
    vault_id: &VaultId,
) -> Result<SecretBuf, KeyError> {
    if meta.n.get() > MAX_SHARES || meta.x > meta.n || meta.t > meta.n {
        return Err(FormatError::ShareInvalid.into());
    }
    Ok(encode_bytes(secret.y(), meta, vault_id)?)
}

/// A sheet for an arbitrary `y`, canonical or not, for the test-vector runners only.
///
/// # Errors
///
/// [`MemError`] if no protected memory is free for the text.
#[cfg(feature = "vectors")]
pub fn encode_with_y(
    y: &[u8; 32],
    meta: &RecoveryMeta,
    vault_id: &VaultId,
) -> Result<SecretBuf, MemError> {
    encode_bytes(y, meta, vault_id)
}

fn encode_bytes(
    y: &[u8; 32],
    meta: &RecoveryMeta,
    vault_id: &VaultId,
) -> Result<SecretBuf, MemError> {
    let mut payload = Zeroizing::new([0u8; PAYLOAD_LEN]);
    payload[..16].copy_from_slice(meta.share_set_id.as_bytes());
    payload[16..20].copy_from_slice(&meta.version.get().to_be_bytes());
    payload[20] = meta.x.get();
    payload[21] = meta.t.get();
    payload[22] = meta.n.get();
    payload[23..].copy_from_slice(y);
    let mut indices = Zeroizing::new(Vec::with_capacity(WORDS));
    for word in 0..DATA_WORDS {
        let mut value = 0u32;
        for bit in word * 10..word * 10 + 10 {
            value = (value << 1) | u32::from((payload[bit / 8] >> (7 - bit % 8)) & 1);
        }
        indices.push(value);
    }
    let checksum = polymod(
        customisation(vault_id)
            .chain(indices.iter().copied())
            .chain([0, 0, 0]),
    ) ^ 1;
    indices.extend([
        (checksum >> 20) & 1023,
        (checksum >> 10) & 1023,
        checksum & 1023,
    ]);
    let list = words();
    let length = indices
        .iter()
        .map(|index| list[*index as usize].len())
        .sum::<usize>()
        + WORDS
        - 1;
    let mut text = SecretBuf::try_zeroed(length)?;
    let out = text.as_mut_slice();
    let mut at = 0;
    for (position, index) in indices.iter().enumerate() {
        if position > 0 {
            out[at] = b' ';
            at += 1;
        }
        let word = list[*index as usize].as_bytes();
        out[at..at + word.len()].copy_from_slice(word);
        at += word.len();
    }
    Ok(text)
}

/// Reads a sheet written for `vault_id`: case and spacing are ignored.
///
/// # Errors
///
/// [`KeyError::Format`] with `Checksum` for any text that is not 47 words of the list with a
/// valid checksum for this vault (FS-45), then `ShareInvalid` for an `x`, `t` or `n` out of
/// range or a `y` at or above the group order, and `ZeroValue` for `y` of 0 (FS-43);
/// [`KeyError::Memory`] if no protected memory is free for the secret.
pub fn decode(text: &str, vault_id: &VaultId) -> Result<(RecoveryMeta, RootSecret), KeyError> {
    let list = words();
    let mut indices = Zeroizing::new(Vec::with_capacity(WORDS));
    for token in text.split_whitespace() {
        let mut lower = Zeroizing::new([0u8; 8]);
        if token.len() > lower.len() {
            return Err(FormatError::Checksum.into());
        }
        for (slot, byte) in lower.iter_mut().zip(token.bytes()) {
            *slot = byte.to_ascii_lowercase();
        }
        let wanted = &lower[..token.len()];
        let found = list.binary_search_by(|word| word.as_bytes().cmp(wanted));
        let Ok(index) = found else {
            return Err(FormatError::Checksum.into());
        };
        indices.push(u32::from(u16::try_from(index).unwrap_or(0))); // at most 1,023
        if indices.len() > WORDS {
            return Err(FormatError::Checksum.into());
        }
    }
    if indices.len() != WORDS
        || polymod(customisation(vault_id).chain(indices.iter().copied())) != 1
    {
        return Err(FormatError::Checksum.into());
    }
    let mut payload = Zeroizing::new([0u8; PAYLOAD_LEN]);
    for (word, index) in indices[..DATA_WORDS].iter().enumerate() {
        for bit in 0..10 {
            if (index >> (9 - bit)) & 1 == 1 {
                let at = word * 10 + bit;
                payload[at / 8] |= 1 << (7 - at % 8);
            }
        }
    }
    let mut set_bytes = [0u8; 16];
    set_bytes.copy_from_slice(&payload[..16]);
    let mut version_bytes = [0u8; 4];
    version_bytes.copy_from_slice(&payload[16..20]);
    let share_set_id = ShareSetId::try_from_bytes(set_bytes)?;
    let version = ShareSetVersion::try_new(u32::from_be_bytes(version_bytes))?;
    let field = |value: u8| NonZeroU8::new(value).ok_or(FormatError::ShareInvalid);
    let (x, t, n) = (
        field(payload[20])?,
        field(payload[21])?,
        field(payload[22])?,
    );
    if n.get() > MAX_SHARES || x > n || t > n {
        return Err(FormatError::ShareInvalid.into());
    }
    let mut y = Zeroizing::new([0u8; 32]);
    y.copy_from_slice(&payload[23..]);
    let secret = RootSecret::from_y_bytes(&y)?;
    let meta = RecoveryMeta {
        share_set_id,
        version,
        x,
        t,
        n,
    };
    Ok((meta, secret))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use sha2::{Digest, Sha256};

    use super::*;

    /// The vendored list is the SLIP-39 one, byte for byte (its `SOURCE` file names the hash), and
    /// `encode` and `decode` rely on 1,024 words in strict byte order.
    #[test]
    fn the_wordlist_is_the_pinned_one_in_strict_order() {
        let list = words();
        assert_eq!(list.len(), WORDLIST_LEN);
        assert!(
            list.windows(2).all(|pair| pair[0] < pair[1]),
            "sorted, no repeats"
        );
        assert!(list.iter().all(|word| {
            (4..=8).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase())
        }));
        let digest = Sha256::digest(WORDLIST.as_bytes());
        let mut hex = String::new();
        for byte in digest {
            write!(hex, "{byte:02x}").expect("a string takes text");
        }
        assert_eq!(
            hex,
            "bcc4555340332d169718aed8bf31dd9d5248cb7da6e5d355140ef4f1e601eec3"
        );
    }
}

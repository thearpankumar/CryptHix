//! Opening pack headers on hostile input (FS-59, FS-60).
//!
//! Random bytes only reach the length and `hdr_len` checks, since they never authenticate. So
//! the target also seals the input as a header plaintext under the pack's own key and AAD,
//! which takes it past the AEAD to the padding, CBOR, binding and bounds checks.

use crypthix_core::error::ReadError;
use crypthix_core::pack::{
    MAX_SIZE_CLASS, MIN_BLOB_LEN, MIN_SIZE_CLASS, PackKeys, PackKind, VerifiedPack,
    open_pack_header,
};
use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind, OVERHEAD};
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::AadLabel;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{PackId, VaultId};

use crate::oracle::{OracleLimits, accepts};

/// The longest input whose item the padding check below looks for, since it tries each prefix.
const PADDING_CHECK_MAX: usize = 1024;

fn keys() -> PackKeys {
    PackKeys::derive(
        &KdfKey::from_bytes([9; 32]).expect("non-zero key"),
        VaultId::try_from_bytes([1; 16]).expect("non-zero ID"),
        PackId::try_from_bytes([2; 16]).expect("non-zero ID"),
    )
    .expect("keys")
}

/// Opens `data` as a pack, then as the header of a pack whose size class and kind its first
/// two bytes choose. The pack hash is not in play here: the bytes are taken as verified.
///
/// # Panics
///
/// If arbitrary bytes open, any failure is not a format error, or an accepted header has
/// entries that overlap, are out of order, are shorter than a seal, reach past the pack's
/// body or have a `loc_key` of the wrong length for the kind, or the padding rule of FS-60 differs
/// from the minicbor oracle's reading of where the item ends.
pub fn pack_header(data: &[u8]) {
    run(data);
}

/// Whether the header that `data` is sealed into opens, as [`pack_header`] checks it. The replay
/// test uses this to see that the inputs it builds reach the accepting path.
///
/// # Panics
///
/// As [`pack_header`].
#[must_use]
pub fn pack_header_accepts(data: &[u8]) -> bool {
    run(data)
}

fn run(data: &[u8]) -> bool {
    let keys = keys();
    let raw = open_pack_header(
        &keys,
        PackKind::Data,
        &VerifiedPack::assume_verified(data, MIN_SIZE_CLASS),
    );
    assert!(
        matches!(raw, Err(ReadError::Format(_))),
        "arbitrary bytes gave {raw:?}"
    );

    let [class, kind, rest @ ..] = data else {
        return false;
    };
    let size_class = MIN_SIZE_CLASS + class % (MAX_SIZE_CLASS - MIN_SIZE_CLASS + 1);
    let kind = if kind & 1 == 0 {
        PackKind::Data
    } else {
        PackKind::Meta
    };
    let hdr_len = (rest.len() + OVERHEAD).next_power_of_two().max(4096);
    let mut plaintext = rest.to_vec();
    plaintext.resize(hdr_len - OVERHEAD, 0);
    let aad = Aad::new(AadLabel::PackHeader)
        .field(keys.vault_id().as_bytes())
        .field(keys.pack_id().as_bytes())
        .u8(kind.code());
    let sealed = cx_aead::seal(keys.header_key(), &aad, &plaintext, NonceKind::Hedged)
        .expect("a header seals");
    let pack_len = 1usize << size_class;
    let mut pack = vec![0u8; pack_len - 4 - sealed.len()];
    pack.extend_from_slice(&sealed);
    pack.extend_from_slice(&u32::try_from(sealed.len()).expect("fits").to_be_bytes());
    let opened = open_pack_header(
        &keys,
        kind,
        &VerifiedPack::assume_verified(&pack, size_class),
    );
    check_padding(&plaintext, rest.len(), &opened);
    match opened {
        Ok(entries) => {
            let body_end = (pack_len - 4 - hdr_len) as u64;
            let mut next = 0u64;
            for entry in entries {
                assert!(entry.length() >= MIN_BLOB_LEN, "short entry");
                assert!(entry.offset() >= next, "overlapping or unsorted entries");
                next = entry
                    .offset()
                    .checked_add(entry.length())
                    .expect("no overflow");
                assert!(next <= body_end, "entry past the body");
                let want = if kind == PackKind::Data { 49 } else { 33 };
                assert_eq!(entry.loc_key().as_bytes().len(), want);
            }
            true
        }
        Err(ReadError::Format(_)) => false,
        Err(other) => panic!("a header gave {other:?}, which is not a format error"),
    }
}

/// FS-60 against a second reading: the item is the shortest prefix of the plaintext that the
/// minicbor oracle takes as a document, and only then is the rest required to be zero. A tail
/// with a non-zero byte after a valid item is `Padding`; a zero tail, or no valid item at all,
/// never is (the CBOR rules come first). An item that ends in zero bytes is not padding.
fn check_padding<T: std::fmt::Debug>(
    plaintext: &[u8],
    rest_len: usize,
    opened: &Result<T, ReadError>,
) {
    if rest_len > PADDING_CHECK_MAX {
        return;
    }
    let end = plaintext.len().min(rest_len + 9);
    let item_len = (1..=end).find(|len| accepts(&plaintext[..*len], &OracleLimits::FS_11));
    let is_padding = matches!(opened, Err(ReadError::Format(FormatError::Padding)));
    match item_len {
        Some(len) if plaintext[len..].iter().any(|byte| *byte != 0) => {
            assert!(
                is_padding,
                "an item of {len} bytes then a stray byte gave {opened:?}"
            );
        }
        _ => assert!(!is_padding, "no stray byte after the item, yet {opened:?}"),
    }
}

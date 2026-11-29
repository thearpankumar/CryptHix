//! Opening shards on hostile input (FS-61 to FS-64).
//!
//! The expected shard ID is the hash of the input, so the hash check passes and the rest of the
//! checks run. The input is also taken as a shard header plaintext, sealed under the pack's own
//! keys in front of an all-zero stripe, to reach the layout checks.

use crypthix_core::error::ReadError;
use crypthix_core::pack::PackKeys;
use crypthix_core::shard::{ShardExpect, open_shard};
use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind};
use crypthix_crypto::hash;
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::{AadLabel, HashLabel};
use crypthix_types::id::{PackId, ShardId, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::FileType;

fn keys() -> PackKeys {
    PackKeys::derive(
        &KdfKey::from_bytes([9; 32]).expect("non-zero key"),
        VaultId::try_from_bytes([1; 16]).expect("non-zero ID"),
        PackId::try_from_bytes([2; 16]).expect("non-zero ID"),
    )
    .expect("keys")
}

/// The pack record of a shard: its ID and index 0, the pack's true hash and the erasure
/// parameters and size class `params` gives (`k`, `m`, `size_class`).
fn expect_for(file: &[u8], pack: &[u8], params: [u8; 3]) -> ShardExpect {
    let [k, m, size_class] = params;
    ShardExpect::new(
        ShardId::try_from_bytes(*hash::hash(HashLabel::ShardId, file).as_bytes())
            .expect("a hash is not zero"),
        0,
        k,
        m,
        size_class,
        hash::hash(HashLabel::Pack, pack),
    )
}

/// Opens `data` as a shard, then as the sealed header of a shard of an all-zero 256 KiB pack,
/// with a pack record that agrees with the header on `k`, `m` and the size class.
///
/// # Panics
///
/// If arbitrary bytes open, a failure is not a format error, or an accepted shard does not
/// hold the pack it was built over or has a header outside k = 1, m = 0 with zero reserved
/// bytes.
pub fn shard_open(data: &[u8]) {
    run(data);
}

/// Whether the shard that `data` is made into opens, as [`shard_open`] checks it. The replay
/// test uses this to see that the inputs it builds reach the accepting path.
///
/// # Panics
///
/// As [`shard_open`].
#[must_use]
pub fn shard_open_accepts(data: &[u8]) -> bool {
    run(data)
}

fn run(data: &[u8]) -> bool {
    let keys = keys();
    let raw = open_shard(&keys, &expect_for(data, &[], [1, 0, 18]), data);
    assert!(
        matches!(raw, Err(ReadError::Format(_))),
        "arbitrary bytes gave {raw:?}"
    );

    let mut header = [0u8; 96];
    let used = data.len().min(96);
    header[..used].copy_from_slice(&data[..used]);
    let pack = vec![0u8; 1 << 18];
    // Bit 0 of the first byte chooses whether the header carries the pack's ID, bit 1 whether
    // it carries the true pack hash, so the checks behind each are reached; otherwise the input's
    // own bytes stand, a wrong ID or hash.
    let first = data.first().copied().unwrap_or(0);
    if first & 1 == 1 {
        header[0..16].copy_from_slice(keys.pack_id().as_bytes());
    }
    if first & 2 == 2 {
        header[28..60].copy_from_slice(hash::hash(HashLabel::Pack, &pack).as_bytes());
    }
    let body_len = u32::try_from(168 + pack.len()).expect("fits");
    let preamble = Preamble::new(FileType::Shard, body_len).expect("within the cap");
    let aad = Aad::with_preamble(AadLabel::ShardHeader, &preamble.context())
        .field(keys.vault_id().as_bytes())
        .field(keys.pack_id().as_bytes())
        .u8(0);
    let sealed = cx_aead::seal(
        keys.shard_header_key(),
        &aad,
        &header,
        NonceKind::Synthetic(keys.shard_nonce_key()),
    )
    .expect("a header seals");
    let mut file = preamble.to_bytes().to_vec();
    file.extend_from_slice(&sealed);
    file.extend_from_slice(&pack);
    // The record agrees with the header on k, m and the size class, so the fields are read.
    let params = [header[17], header[18], header[19]];
    match open_shard(&keys, &expect_for(&file, &pack, params), &file) {
        Ok(opened) => {
            assert_eq!(
                opened.as_bytes(),
                pack,
                "an accepted shard holds another pack"
            );
            // A second reading of FS-62 over the header bytes that were sealed.
            assert_eq!(&header[0..16], keys.pack_id().as_bytes(), "pack_id");
            assert_eq!((header[16], header[17], header[18]), (0, 1, 0));
            assert_eq!(header[19], 18, "size_class");
            assert_eq!(header[20..24], (1u32 << 18).to_be_bytes(), "pack_len");
            assert_eq!(header[24..28], (1u32 << 18).to_be_bytes(), "stripe_len");
            assert_eq!(
                &header[28..60],
                hash::hash(HashLabel::Pack, &pack).as_bytes(),
                "pack_hash"
            );
            assert!(header[60..].iter().all(|byte| *byte == 0), "reserved bytes");
            true
        }
        Err(ReadError::Format(_)) => false,
        Err(other) => panic!("a shard gave {other:?}, which is not a format error"),
    }
}

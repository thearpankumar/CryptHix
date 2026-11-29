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

fn expect_for(file: &[u8], pack: &[u8], size_class: u8) -> ShardExpect {
    ShardExpect {
        shard_id: ShardId::try_from_bytes(*hash::hash(HashLabel::ShardId, file).as_bytes())
            .expect("a hash is not zero"),
        shard_index: 0,
        k: 1,
        m: 0,
        size_class,
        pack_hash: hash::hash(HashLabel::Pack, pack),
    }
}

/// Opens `data` as a shard, then as the sealed header of a shard of an all-zero 256 KiB pack.
///
/// # Panics
///
/// If arbitrary bytes open, a failure is not a format error, or an accepted shard does not
/// hold the pack it was built over or has a header outside k = 1, m = 0 with zero reserved
/// bytes.
pub fn shard_open(data: &[u8]) {
    let keys = keys();
    let raw = open_shard(&keys, &expect_for(data, &[], 18), data);
    assert!(
        matches!(raw, Err(ReadError::Format(_))),
        "arbitrary bytes gave {raw:?}"
    );

    let mut header = [0u8; 96];
    let used = data.len().min(96);
    header[..used].copy_from_slice(&data[..used]);
    let pack = vec![0u8; 1 << 18];
    // The first byte of the input chooses whether the header carries the true hash, so the
    // pack hash check is reached.
    if data.first().is_some_and(|byte| byte & 1 == 1) {
        header[28..60].copy_from_slice(hash::hash(HashLabel::Pack, &pack).as_bytes());
        header[0..16].copy_from_slice(keys.pack_id().as_bytes());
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
    match open_shard(&keys, &expect_for(&file, &pack, 18), &file) {
        Ok(opened) => {
            assert_eq!(opened, pack, "an accepted shard holds another pack");
            assert_eq!((header[16], header[17], header[18]), (0, 1, 0));
            assert!(header[60..].iter().all(|byte| *byte == 0), "reserved bytes");
        }
        Err(ReadError::Format(_)) => {}
        Err(other) => panic!("a shard gave {other:?}, which is not a format error"),
    }
}

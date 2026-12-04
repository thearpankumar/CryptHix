//! Writing a shard (FS-61 to FS-63).

use std::fmt;

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind};
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::{AadLabel, HashLabel};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::ShardId;
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::FileType;

use crate::error::WriteError;
use crate::pack::{BuiltPack, PackKeys};
use crate::shard::SEALED_HEADER_LEN;
use crate::shard::shard_header::ShardHeader;

/// A shard file and its ID.
pub struct BuiltShard {
    bytes: Vec<u8>,
    shard_id: ShardId,
    pack_hash: Hash32,
}

/// Prints the ID and the length, not the up to 16 MiB of bytes.
impl fmt::Debug for BuiltShard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuiltShard")
            .field("shard_id", &self.shard_id)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl BuiltShard {
    /// The whole file.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `H(hash/pack, pack)`, the hash the shard's sealed header names (FS-62) and the pack
    /// record holds: worked out once, when the shard is built.
    #[must_use]
    pub const fn pack_hash(&self) -> &Hash32 {
        &self.pack_hash
    }

    /// `H(hash/shard-id, file)`; its lowercase hex is the file name (FS-63).
    #[must_use]
    pub const fn shard_id(&self) -> &ShardId {
        &self.shard_id
    }
}

/// Writes the one shard of a pack with k = 1 and m = 0: the stripe is the whole pack (FS-61).
/// The header is sealed with a synthetic nonce, so the same pack always gives the same file.
///
/// # Errors
///
/// - [`WriteError::Format`] with `Limit` if the pack does not fit a shard body.
/// - [`WriteError::Seal`] if the header does not seal.
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after `keys` was made.
pub fn build_shard(keys: &PackKeys, pack: &BuiltPack) -> Result<BuiltShard, WriteError> {
    let pack_len = u32::try_from(pack.bytes().len()).map_err(|_| FormatError::Limit)?;
    let pack_hash = hash::hash(HashLabel::Pack, pack.bytes());
    let header = ShardHeader {
        pack_id: *keys.pack_id(),
        shard_index: 0,
        k: 1,
        m: 0,
        size_class: pack.size_class(),
        pack_len,
        stripe_len: pack_len,
        pack_hash,
    };
    let body_len =
        u32::try_from(SEALED_HEADER_LEN + pack.bytes().len()).map_err(|_| FormatError::Limit)?;
    let bytes = assemble_shard(keys, 0, &header.to_bytes(), body_len, pack.bytes())?;
    let shard_id = ShardId::try_from_bytes(*hash::hash(HashLabel::ShardId, &bytes).as_bytes())?;
    Ok(BuiltShard {
        bytes,
        shard_id,
        pack_hash,
    })
}

/// The AAD of the shard header (FS-62): the label, `preamble[0..16]`, the vault, the pack and
/// the shard's index.
pub(crate) fn shard_header_aad(keys: &PackKeys, preamble: &Preamble, shard_index: u8) -> Aad {
    Aad::with_preamble(AadLabel::ShardHeader, &preamble.context())
        .field(keys.vault_id().as_bytes())
        .field(keys.pack_id().as_bytes())
        .u8(shard_index)
}

/// Seals `header` (96 bytes) with the shard-header AAD and puts it, behind a preamble with
/// `body_len`, in front of `stripe`, without checking the values. Tests use it to make shards
/// that break a rule.
pub(crate) fn assemble_shard(
    keys: &PackKeys,
    shard_index: u8,
    header: &[u8],
    body_len: u32,
    stripe: &[u8],
) -> Result<Vec<u8>, WriteError> {
    let preamble = Preamble::new(FileType::Shard, body_len)?;
    let aad = shard_header_aad(keys, &preamble, shard_index);
    let sealed = cx_aead::seal(
        keys.shard_header_key(),
        &aad,
        header,
        NonceKind::Synthetic(keys.shard_nonce_key()),
    )?;
    let mut out = Vec::with_capacity(Preamble::LEN + sealed.len() + stripe.len());
    out.extend_from_slice(&preamble.to_bytes());
    out.extend_from_slice(&sealed);
    out.extend_from_slice(stripe);
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use crypthix_crypto::label::HashLabel;
    use crypthix_types::registry::FileType;

    use super::*;
    use crate::pack::test_support::{data_key, keys};
    use crate::pack::{PackKind, build_pack};
    use crate::shard::{HEADER_LEN, SEALED_HEADER_LEN, ShardExpect};

    pub(crate) fn pack() -> BuiltPack {
        let blob = vec![3u8; 300];
        build_pack(&keys(), PackKind::Data, &[(data_key(1), &blob)]).expect("builds")
    }

    pub(crate) fn expect_for(shard_bytes: &[u8], pack: &BuiltPack) -> ShardExpect {
        ShardExpect::new(
            ShardId::try_from_bytes(*hash::hash(HashLabel::ShardId, shard_bytes).as_bytes())
                .expect("non-zero"),
            0,
            1,
            0,
            pack.size_class(),
            hash::hash(HashLabel::Pack, pack.bytes()),
        )
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn layout_is_fs_61() {
        let pack = pack();
        let shard = build_shard(&keys(), &pack).expect("builds");
        let bytes = shard.bytes();
        assert_eq!(bytes.len(), 20 + SEALED_HEADER_LEN + pack.bytes().len());
        assert_eq!(&bytes[..8], b"\x89CHX\r\n\x1a\n");
        assert_eq!(bytes[12], FileType::Shard.code());
        assert_eq!(
            u32::from_be_bytes(bytes[16..20].try_into().expect("4 bytes")) as usize,
            SEALED_HEADER_LEN + pack.bytes().len()
        );
        assert_eq!(&bytes[20 + SEALED_HEADER_LEN..], pack.bytes());
        assert_eq!(HEADER_LEN + 72, SEALED_HEADER_LEN);
        let id: Hash32 = hash::hash(HashLabel::ShardId, bytes);
        assert_eq!(shard.shard_id().as_bytes(), id.as_bytes());
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_rebuilt_shard_is_byte_identical() {
        let pack = pack();
        let one = build_shard(&keys(), &pack).expect("builds");
        let two = build_shard(&keys(), &pack).expect("builds");
        assert_eq!(one.bytes(), two.bytes());
        assert_eq!(one.shard_id(), two.shard_id());
    }
}

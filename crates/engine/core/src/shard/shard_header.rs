//! The 96-byte shard header plaintext (FS-61).

use crypthix_crypto::hash::Hash32;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::PackId;

use crate::shard::HEADER_LEN;

/// The fields of the sealed header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct ShardHeader {
    pub(crate) pack_id: PackId,
    pub(crate) shard_index: u8,
    pub(crate) k: u8,
    pub(crate) m: u8,
    pub(crate) size_class: u8,
    pub(crate) pack_len: u32,
    pub(crate) stripe_len: u32,
    pub(crate) pack_hash: Hash32,
}

impl ShardHeader {
    /// The fixed layout of FS-61, with 36 reserved zero bytes.
    pub(crate) fn to_bytes(self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..16].copy_from_slice(self.pack_id.as_bytes());
        out[16] = self.shard_index;
        out[17] = self.k;
        out[18] = self.m;
        out[19] = self.size_class;
        out[20..24].copy_from_slice(&self.pack_len.to_be_bytes());
        out[24..28].copy_from_slice(&self.stripe_len.to_be_bytes());
        out[28..60].copy_from_slice(self.pack_hash.as_bytes());
        out
    }

    /// Reads the layout; the reserved bytes and the values are checked by the caller.
    ///
    /// # Errors
    ///
    /// [`FormatError::Truncated`] unless `bytes` is 96 long, [`FormatError::ZeroValue`] for an
    /// all-zero pack ID or hash, [`FormatError::Layout`] for a non-zero reserved byte.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        let bytes: &[u8; HEADER_LEN] = bytes.try_into().map_err(|_| FormatError::Truncated)?;
        let word = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let mut pack_id = [0u8; 16];
        pack_id.copy_from_slice(&bytes[0..16]);
        let mut pack_hash = [0u8; 32];
        pack_hash.copy_from_slice(&bytes[28..60]);
        if bytes[60..].iter().any(|byte| *byte != 0) {
            return Err(FormatError::Layout);
        }
        Ok(Self {
            pack_id: PackId::try_from_bytes(pack_id)?,
            shard_index: bytes[16],
            k: bytes[17],
            m: bytes[18],
            size_class: bytes[19],
            pack_len: word(20),
            stripe_len: word(24),
            pack_hash: Hash32::try_from_bytes(pack_hash)?,
        })
    }
}

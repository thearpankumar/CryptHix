//! Writing a pack (FS-59, FS-60).

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind, OVERHEAD};
use crypthix_crypto::label::AadLabel;
use crypthix_crypto::random;
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crate::error::WriteError;
use crate::pack::{
    LocKey, MAX_SIZE_CLASS, MIN_BLOB_LEN, MIN_HEADER_LEN, MIN_SIZE_CLASS, PackEntry, PackKeys,
    PackKind,
};

/// A finished pack.
#[derive(Debug)]
pub struct BuiltPack {
    bytes: Vec<u8>,
    size_class: u8,
    entries: Vec<PackEntry>,
}

impl BuiltPack {
    /// The pack file: exactly `2^size_class` bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The size class, the base-2 logarithm of the length, for the pack record.
    #[must_use]
    pub const fn size_class(&self) -> u8 {
        self.size_class
    }

    /// The entries as written, in offset order.
    #[must_use]
    pub fn entries(&self) -> &[PackEntry] {
        &self.entries
    }
}

/// Packs the sealed blobs, in order, into the smallest size class that holds them with the
/// header and trailer; the rest is random fill (FS-59).
///
/// # Errors
///
/// - [`WriteError::Format`] with `Schema` for a `loc_key` that does not fit the pack's kind,
///   `Layout` for a blob shorter than a seal (72 bytes), `Limit` if the blobs, header and
///   trailer do not fit the largest class.
/// - [`WriteError::Random`] if the kernel gives no random fill or nonce.
/// - [`WriteError::Seal`] if the header does not seal.
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after `keys` was made.
pub fn build_pack(
    keys: &PackKeys,
    kind: PackKind,
    blobs: &[(LocKey, &[u8])],
) -> Result<BuiltPack, WriteError> {
    let mut entries = Vec::with_capacity(blobs.len());
    let mut offset = 0u64;
    for (loc_key, blob) in blobs {
        let length = u64::try_from(blob.len()).map_err(|_| FormatError::Limit)?;
        if loc_key.as_bytes().len() != kind.loc_key_len() {
            return Err(FormatError::Schema.into());
        }
        if length < MIN_BLOB_LEN {
            return Err(FormatError::Layout.into());
        }
        entries.push(PackEntry::new(loc_key.clone(), offset, length));
        offset = offset.checked_add(length).ok_or(FormatError::Limit)?;
    }
    let header_len = header_len(&entries)?;
    let needed = offset
        .checked_add(header_len)
        .and_then(|n| n.checked_add(4))
        .ok_or(FormatError::Limit)?;
    let size_class = (MIN_SIZE_CLASS..=MAX_SIZE_CLASS)
        .find(|class| needed <= 1u64 << class)
        .ok_or(FormatError::Limit)?;
    let body: Vec<u8> = blobs
        .iter()
        .flat_map(|(_, blob)| blob.iter().copied())
        .collect();
    let bytes = assemble(keys, kind, size_class, &entries, &body)?;
    Ok(BuiltPack {
        bytes,
        size_class,
        entries,
    })
}

/// The CBOR of `{-1: pack_id, -2: pack_kind, -3: entries}`.
fn header_cbor(
    keys: &PackKeys,
    kind: PackKind,
    entries: &[PackEntry],
) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(keys.pack_id().as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(u64::from(kind.code()));
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.array(|e| {
                for entry in entries {
                    e.array(|e| {
                        e.bytes(entry.loc_key().as_bytes());
                        e.uint(entry.offset());
                        e.uint(entry.length());
                        Ok(())
                    })?;
                }
                Ok(())
            })
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The sealed header's length for these entries: the smallest power of two of at least 4 KiB
/// that holds their CBOR and the seal's overhead. It does not depend on the size class.
fn header_len(entries: &[PackEntry]) -> Result<u64, FormatError> {
    // The CBOR length does not depend on the IDs' values, so any keys' worth of IDs will do.
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(&[0; 16]);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(1);
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.array(|e| {
                for entry in entries {
                    e.array(|e| {
                        e.bytes(entry.loc_key().as_bytes());
                        e.uint(entry.offset());
                        e.uint(entry.length());
                        Ok(())
                    })?;
                }
                Ok(())
            })
        })
    })?;
    let cbor_len = encoder.finish(&Limits::FORMAT_0)?.len() as u64;
    let needed = cbor_len + OVERHEAD as u64;
    Ok(needed.next_power_of_two().max(MIN_HEADER_LEN))
}

/// Lays out `entries` and `body` as a pack of `size_class`, without checking them: random fill,
/// then the sealed header and `hdr_len`. Tests use it to make packs that break a rule.
pub(crate) fn assemble(
    keys: &PackKeys,
    kind: PackKind,
    size_class: u8,
    entries: &[PackEntry],
    body: &[u8],
) -> Result<Vec<u8>, WriteError> {
    let cbor = header_cbor(keys, kind, entries)?;
    let hdr_len = header_len(entries)?;
    let plaintext_len = usize::try_from(hdr_len).map_err(|_| FormatError::Limit)? - OVERHEAD;
    let mut plaintext = cbor;
    plaintext.resize(plaintext_len, 0);
    let aad = Aad::new(AadLabel::PackHeader)
        .field(keys.vault_id().as_bytes())
        .field(keys.pack_id().as_bytes())
        .u8(kind.code());
    let sealed = cx_aead::seal(keys.header_key(), &aad, &plaintext, NonceKind::Hedged)?;
    let pack_len = 1usize << size_class;
    let fill_end = pack_len
        .checked_sub(4 + sealed.len())
        .filter(|end| *end >= body.len())
        .ok_or(FormatError::Limit)?;
    let mut pack = vec![0u8; pack_len];
    random::fill(&mut pack[body.len()..fill_end])?;
    pack[..body.len()].copy_from_slice(body);
    pack[fill_end..pack_len - 4].copy_from_slice(&sealed);
    let sealed_len = u32::try_from(sealed.len()).map_err(|_| FormatError::Limit)?;
    pack[pack_len - 4..].copy_from_slice(&sealed_len.to_be_bytes());
    Ok(pack)
}

#[cfg(test)]
pub(crate) mod tests {
    use crypthix_crypto::key::KdfKey;
    use crypthix_types::format_error::FormatError;
    use crypthix_types::id::{BlobId, ObjectId, PackId, VaultId};

    use super::*;
    use crate::pack::{MIN_HEADER_LEN, open_pack_header};

    pub(crate) fn keys() -> PackKeys {
        PackKeys::derive(
            &KdfKey::from_bytes([9; 32]).expect("non-zero"),
            VaultId::try_from_bytes([1; 16]).expect("non-zero"),
            PackId::try_from_bytes([2; 16]).expect("non-zero"),
        )
        .expect("derives")
    }

    pub(crate) fn data_key(n: u8) -> LocKey {
        LocKey::data(
            &ObjectId::try_from_bytes([4; 16]).expect("non-zero"),
            &BlobId::try_from_bytes([n; 32]).expect("non-zero"),
        )
    }

    #[test]
    fn small_pack_is_the_smallest_class_and_opens_to_its_entries() {
        let a = vec![0xaa; 100];
        let b = vec![0xbb; 5000];
        let built = build_pack(
            &keys(),
            PackKind::Data,
            &[(data_key(1), &a), (data_key(2), &b)],
        )
        .expect("builds");
        assert_eq!(built.size_class(), 18);
        assert_eq!(built.bytes().len(), 1 << 18);
        let entries = built.entries();
        assert_eq!((entries[0].offset(), entries[0].length()), (0, 100));
        assert_eq!((entries[1].offset(), entries[1].length()), (100, 5000));
        assert_eq!(&built.bytes()[100..5100], b.as_slice());
        let opened = open_pack_header(&keys(), PackKind::Data, 18, built.bytes()).expect("opens");
        assert_eq!(opened, entries);
    }

    #[test]
    fn the_class_grows_with_the_blobs() {
        // 1 MiB of blob plus the header and trailer does not fit 2^20.
        let big = vec![1u8; 1 << 20];
        let built = build_pack(&keys(), PackKind::Data, &[(data_key(1), &big)]).expect("builds");
        assert_eq!(built.size_class(), 21);
        // Exactly full: blobs + header + 4 fit 2^19 to the byte.
        let fits = vec![1u8; (1 << 19) - 4096 - 4];
        let built = build_pack(&keys(), PackKind::Data, &[(data_key(1), &fits)]).expect("builds");
        assert_eq!(built.size_class(), 19);
        let one_more = vec![1u8; (1 << 19) - 4096 - 3];
        let built =
            build_pack(&keys(), PackKind::Data, &[(data_key(1), &one_more)]).expect("builds");
        assert_eq!(built.size_class(), 20);
    }

    #[test]
    fn too_much_for_the_largest_class_is_a_limit_error() {
        let huge = vec![0u8; 1 << 24];
        let error = build_pack(&keys(), PackKind::Data, &[(data_key(1), &huge)]).unwrap_err();
        assert_eq!(error, WriteError::Format(FormatError::Limit));
    }

    #[test]
    fn a_loc_key_of_the_wrong_kind_or_a_tiny_blob_is_refused() {
        let blob = vec![0u8; 100];
        let meta =
            LocKey::meta(0x03, &BlobId::try_from_bytes([1; 32]).expect("non-zero")).expect("kind");
        assert_eq!(
            build_pack(&keys(), PackKind::Data, &[(meta, &blob)]).unwrap_err(),
            WriteError::Format(FormatError::Schema)
        );
        let tiny = vec![0u8; 71];
        assert_eq!(
            build_pack(&keys(), PackKind::Data, &[(data_key(1), &tiny)]).unwrap_err(),
            WriteError::Format(FormatError::Layout)
        );
    }

    #[test]
    fn fill_is_random_and_the_header_is_at_the_end() {
        let blob = vec![0u8; 100];
        let one = build_pack(&keys(), PackKind::Data, &[(data_key(1), &blob)]).expect("builds");
        let two = build_pack(&keys(), PackKind::Data, &[(data_key(1), &blob)]).expect("builds");
        assert_ne!(one.bytes()[100..4096], two.bytes()[100..4096]);
        let len = one.bytes().len();
        let hdr_len = u32::from_be_bytes(one.bytes()[len - 4..].try_into().expect("4 bytes"));
        assert_eq!(u64::from(hdr_len), MIN_HEADER_LEN);
    }
}

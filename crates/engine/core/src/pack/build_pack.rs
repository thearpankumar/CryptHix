//! Writing a pack (FS-59, FS-60).

use std::fmt;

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
pub struct BuiltPack {
    bytes: Vec<u8>,
    size_class: u8,
    entries: Vec<PackEntry>,
}

/// Prints the size class and the entries, not the up to 16 MiB of bytes.
impl fmt::Debug for BuiltPack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuiltPack")
            .field("size_class", &self.size_class)
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl BuiltPack {
    /// A pack made of given bytes, for tests that craft what a writer would not.
    #[cfg(test)]
    pub(crate) const fn from_parts(
        bytes: Vec<u8>,
        size_class: u8,
        entries: Vec<PackEntry>,
    ) -> Self {
        Self {
            bytes,
            size_class,
            entries,
        }
    }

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
/// A writer refuses what [`open_pack_header`](crate::pack::open_pack_header) would: a blob
/// shorter than a seal, a `loc_key` of the wrong length for the kind, and a pack over the
/// largest class.
///
/// # Errors
///
/// - [`WriteError::Format`] with `Schema` for a `loc_key` that does not fit the pack's kind,
///   `Layout` for a blob shorter than a seal (72 bytes), `Limit` if the blobs, header and
///   trailer do not fit the largest class (a single blob of more than
///   [`MAX_BLOB_LEN`](crate::pack::MAX_BLOB_LEN) bytes never does).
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
    let slices: Vec<&[u8]> = blobs.iter().map(|(_, blob)| *blob).collect();
    let bytes = assemble(keys, kind, size_class, &entries, &slices)?;
    Ok(BuiltPack {
        bytes,
        size_class,
        entries,
    })
}

/// The CBOR of `{-1: pack_id, -2: pack_kind, -3: entries}`. One function writes both the header
/// and, with dummy IDs, its length, so the two cannot drift apart.
fn header_cbor(
    pack_id: &[u8; 16],
    kind_code: u8,
    entries: &[PackEntry],
) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(pack_id);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(u64::from(kind_code));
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
/// that holds their CBOR and the seal's overhead. It does not depend on the size class or on
/// the IDs' values, only on the entries.
pub(crate) fn header_len(entries: &[PackEntry]) -> Result<u64, FormatError> {
    let cbor = header_cbor(&[0; 16], PackKind::Data.code(), entries)?;
    let needed = u64::try_from(cbor.len())
        .ok()
        .and_then(|len| len.checked_add(OVERHEAD as u64))
        .ok_or(FormatError::Limit)?;
    needed
        .checked_next_power_of_two()
        .map(|len| len.max(MIN_HEADER_LEN))
        .ok_or(FormatError::Limit)
}

/// Lays out `entries` and `blobs` (copied one after the other from offset 0) as a pack of
/// `size_class`, without checking the entries against them: random fill, then the sealed header
/// and `hdr_len`. Tests use it to make packs that break a rule.
pub(crate) fn assemble(
    keys: &PackKeys,
    kind: PackKind,
    size_class: u8,
    entries: &[PackEntry],
    blobs: &[&[u8]],
) -> Result<Vec<u8>, WriteError> {
    let cbor = header_cbor(keys.pack_id().as_bytes(), kind.code(), entries)?;
    let hdr_len = header_len(entries)?;
    let plaintext_len = usize::try_from(hdr_len)
        .ok()
        .and_then(|len| len.checked_sub(OVERHEAD))
        .ok_or(FormatError::Limit)?;
    // `header_len` counted the same CBOR, so this holds; a drift must not truncate the header.
    if cbor.len() > plaintext_len {
        return Err(FormatError::Limit.into());
    }
    let mut plaintext = cbor;
    plaintext.resize(plaintext_len, 0);
    let aad = Aad::new(AadLabel::PackHeader)
        .field(keys.vault_id().as_bytes())
        .field(keys.pack_id().as_bytes())
        .u8(kind.code());
    let sealed = cx_aead::seal(keys.header_key(), &aad, &plaintext, NonceKind::Hedged)?;
    let pack_len = 1usize << size_class;
    let body_len = blobs.iter().map(|blob| blob.len()).sum::<usize>();
    let fill_end = pack_len
        .checked_sub(4 + sealed.len())
        .filter(|end| *end >= body_len)
        .ok_or(FormatError::Limit)?;
    let mut pack = vec![0u8; pack_len];
    random::fill(&mut pack[body_len..fill_end])?;
    let mut at = 0usize;
    for blob in blobs {
        pack[at..at + blob.len()].copy_from_slice(blob);
        at += blob.len();
    }
    pack[fill_end..pack_len - 4].copy_from_slice(&sealed);
    let sealed_len = u32::try_from(sealed.len()).map_err(|_| FormatError::Limit)?;
    pack[pack_len - 4..].copy_from_slice(&sealed_len.to_be_bytes());
    Ok(pack)
}

#[cfg(test)]
mod tests {
    use crypthix_types::format_error::FormatError;
    use crypthix_types::id::BlobId;

    use super::*;
    use crate::pack::test_support::{data_key, keys};
    use crate::pack::{MAX_BLOB_LEN, VerifiedPack, open_pack_header};

    fn build(blobs: &[(LocKey, &[u8])]) -> BuiltPack {
        build_pack(&keys(), PackKind::Data, blobs).expect("builds")
    }

    fn hdr_len_of(pack: &BuiltPack) -> u32 {
        let bytes = pack.bytes();
        u32::from_be_bytes(bytes[bytes.len() - 4..].try_into().expect("4 bytes"))
    }

    fn open(pack: &BuiltPack) -> Vec<PackEntry> {
        let verified = VerifiedPack::new(pack.bytes(), pack.size_class());
        open_pack_header(&keys(), PackKind::Data, &verified)
            .expect("opens")
            .collect()
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn small_pack_is_the_smallest_class_and_opens_to_its_entries() {
        let a = vec![0xaa; 100];
        let b = vec![0xbb; 5000];
        let built = build(&[(data_key(1), &a), (data_key(2), &b)]);
        assert_eq!(built.size_class(), 18);
        assert_eq!(built.bytes().len(), 1 << 18);
        let entries = built.entries();
        assert_eq!((entries[0].offset(), entries[0].length()), (0, 100));
        assert_eq!((entries[1].offset(), entries[1].length()), (100, 5000));
        assert_eq!(&built.bytes()[100..5100], b.as_slice());
        assert_eq!(open(&built), entries);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_class_grows_with_the_blobs() {
        // 1 MiB of blob plus the header and trailer does not fit 2^20.
        let big = vec![1u8; 1 << 20];
        assert_eq!(build(&[(data_key(1), &big)]).size_class(), 21);
        // Exactly full: blobs + header + 4 fit 2^19 to the byte.
        let fits = vec![1u8; (1 << 19) - 4096 - 4];
        assert_eq!(build(&[(data_key(1), &fits)]).size_class(), 19);
        let one_more = vec![1u8; (1 << 19) - 4096 - 3];
        assert_eq!(build(&[(data_key(1), &one_more)]).size_class(), 20);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_largest_blob_fits_the_largest_class_and_one_more_byte_does_not() {
        let largest = vec![7u8; usize::try_from(MAX_BLOB_LEN).expect("fits")];
        let built = build(&[(data_key(1), &largest)]);
        assert_eq!(built.size_class(), 24);
        assert_eq!(hdr_len_of(&built), 4096);
        assert_eq!(built.bytes().len(), 1 << 24);
        let entries = open(&built);
        let verified = VerifiedPack::new(built.bytes(), 24);
        assert_eq!(verified.blob(&entries[0]).expect("in bounds"), largest);

        let too_long = vec![7u8; largest.len() + 1];
        assert_eq!(
            build_pack(&keys(), PackKind::Data, &[(data_key(1), &too_long)]).unwrap_err(),
            WriteError::Format(FormatError::Limit)
        );
        // 1 << 24 bytes, far over, is the same error.
        let huge = vec![0u8; 1 << 24];
        assert_eq!(
            build_pack(&keys(), PackKind::Data, &[(data_key(1), &huge)]).unwrap_err(),
            WriteError::Format(FormatError::Limit)
        );
    }

    /// Entries whose header CBOR is exactly `cbor_len` bytes long; they are not a valid layout.
    fn entries_with_cbor_len(cbor_len: usize) -> Vec<PackEntry> {
        let cbor_of =
            |entries: &[PackEntry]| header_cbor(&[0; 16], 1, entries).expect("encodes").len();
        // Offset 0 and length 72 take 1 and 2 bytes; a length of 300 takes one more.
        let entry = |length: u64| PackEntry::new(data_key(1), 0, length);
        let mut entries = vec![entry(72)];
        loop {
            let mut more = entries.clone();
            more.push(entry(72));
            if cbor_of(&more) > cbor_len {
                break;
            }
            entries = more;
        }
        for at in 0..entries.len() {
            if cbor_of(&entries) == cbor_len {
                break;
            }
            entries[at] = entry(300);
        }
        assert_eq!(
            cbor_of(&entries),
            cbor_len,
            "the target length is reachable"
        );
        entries
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_sealed_header_grows_at_exactly_4096_bytes() {
        let fits = 4096 - OVERHEAD;
        assert_eq!(header_len(&entries_with_cbor_len(fits)), Ok(4096));
        assert_eq!(header_len(&entries_with_cbor_len(fits + 1)), Ok(8192));
        let fits_8192 = 8192 - OVERHEAD;
        assert_eq!(header_len(&entries_with_cbor_len(fits_8192)), Ok(8192));
        assert_eq!(header_len(&entries_with_cbor_len(fits_8192 + 1)), Ok(16384));
        assert_eq!(header_len(&[]), Ok(4096));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn packs_with_few_and_many_entries_round_trip_across_the_header_edges() {
        let blob = vec![0x5a; 72];
        let mut seen = Vec::new();
        for count in [1usize, 2, 60, 70, 72, 74, 75, 150, 200, 400] {
            let blobs: Vec<(LocKey, Vec<u8>)> = (0..count)
                .map(|n| {
                    (
                        data_key(u8::try_from(n % 250 + 1).expect("fits")),
                        blob.clone(),
                    )
                })
                .collect();
            let refs: Vec<(LocKey, &[u8])> = blobs
                .iter()
                .map(|(key, blob)| (key.clone(), blob.as_slice()))
                .collect();
            let built = build(&refs);
            let hdr_len = hdr_len_of(&built);
            assert!(hdr_len.is_power_of_two() && hdr_len >= 4096);
            seen.push(hdr_len);
            let entries = open(&built);
            assert_eq!(entries.len(), count);
            assert_eq!(entries, built.entries());
        }
        // The headers go from 4 KiB through 8 KiB to 16 KiB as the entries grow.
        assert_eq!(seen.first(), Some(&4096));
        assert!(seen.contains(&8192) && seen.contains(&16384), "{seen:?}");
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn two_blobs_fill_the_largest_class_to_the_byte() {
        // Two blobs that fill the largest class to the byte beside a 4096-byte header, then one
        // byte more: that is over the limit and nothing is written.
        let blob = vec![1u8; usize::try_from(MAX_BLOB_LEN - 72).expect("fits")];
        let small = vec![2u8; 72];
        let built = build(&[(data_key(1), &blob), (data_key(2), &small)]);
        assert_eq!(built.size_class(), 24);
        let small_more = vec![2u8; 73];
        assert_eq!(
            build_pack(
                &keys(),
                PackKind::Data,
                &[(data_key(1), &blob), (data_key(2), &small_more)]
            )
            .unwrap_err(),
            WriteError::Format(FormatError::Limit)
        );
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
        // A data `loc_key` in a meta pack is refused as well.
        assert_eq!(
            build_pack(&keys(), PackKind::Meta, &[(data_key(1), &blob)]).unwrap_err(),
            WriteError::Format(FormatError::Schema)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn fill_is_random_and_the_header_is_at_the_end() {
        let blob = vec![0u8; 100];
        let one = build(&[(data_key(1), &blob)]);
        let two = build(&[(data_key(1), &blob)]);
        assert_ne!(one.bytes()[100..4096], two.bytes()[100..4096]);
        assert_eq!(u64::from(hdr_len_of(&one)), MIN_HEADER_LEN);
    }
}

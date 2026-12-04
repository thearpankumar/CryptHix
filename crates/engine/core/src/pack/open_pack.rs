//! Reading a pack header (FS-60).

use std::vec;

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::label::AadLabel;
use crypthix_types::cbor::{Document, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::PackId;

use crate::error::ReadError;
use crate::pack::{
    LocKey, MAX_SIZE_CLASS, MIN_BLOB_LEN, MIN_HEADER_LEN, MIN_SIZE_CLASS, PackEntry, PackKeys,
    PackKind, VerifiedPack,
};

/// Opens the header of `pack` and returns its entries, in offset order and checked against the
/// pack's length.
///
/// `pack` is a [`VerifiedPack`], which only a shard that passed its hash checks yields
/// ([`open_shard`](crate::shard::open_shard), FS-64, T-47), so no header is opened on bytes whose
/// `pack_hash` was not checked first.
///
/// The checks run in this order and the first failure is the error (FS-93): the pack length and
/// `hdr_len` (`Layout`), the seal (`Decrypt`, `Truncated`, `ZeroValue`), the CBOR item's
/// encoding and limits (`NonCanonical`, `Limit` and the like), the zero padding after it
/// (`Padding`), the schema (`Schema`, `UnknownCritical`, `ZeroValue`), that the header names this
/// pack and kind (`Binding`), then each entry in turn: its location key (`Schema`, `ZeroValue`)
/// and its bounds (`Layout`).
///
/// The header is one CBOR item followed by zero bytes: the item is decoded first, whatever its
/// last bytes are, and only then is the rest required to be zero.
///
/// # Errors
///
/// [`ReadError::Format`] as above, or [`ReadError::Memory`] if protected memory cannot be
/// allocated for the decrypted header.
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after `keys` was made.
pub fn open_pack_header(
    keys: &PackKeys,
    kind: PackKind,
    pack: &VerifiedPack<'_>,
) -> Result<vec::IntoIter<PackEntry>, ReadError> {
    let layout = FormatError::Layout;
    let (size_class, pack) = (pack.size_class(), pack.as_bytes());
    if !(MIN_SIZE_CLASS..=MAX_SIZE_CLASS).contains(&size_class) {
        return Err(layout.into());
    }
    let pack_len = u64::try_from(pack.len()).map_err(|_| layout)?;
    if pack_len != 1u64 << size_class {
        return Err(layout.into());
    }
    let trailer = pack.len() - 4;
    let hdr_len = u64::from(u32::from_be_bytes(
        pack[trailer..].try_into().map_err(|_| layout)?,
    ));
    if !hdr_len.is_power_of_two() || hdr_len < MIN_HEADER_LEN || hdr_len + 4 > pack_len {
        return Err(layout.into());
    }
    let hdr_len = usize::try_from(hdr_len).map_err(|_| layout)?;
    let sealed = &pack[trailer - hdr_len..trailer];
    let aad = Aad::new(AadLabel::PackHeader)
        .field(keys.vault_id().as_bytes())
        .field(keys.pack_id().as_bytes())
        .u8(kind.code());
    let plaintext = cx_aead::open(keys.header_key(), &aad, sealed)?;
    // One CBOR item, then only zero bytes (FS-60). The item is read whole first, so a length
    // or an unknown field that ends in zero bytes is never mistaken for padding.
    let (document, padding) = Document::parse_prefix(plaintext.as_slice(), &Limits::FORMAT_0)?;
    if padding.iter().any(|byte| *byte != 0) {
        return Err(FormatError::Padding.into());
    }
    let mut map = document.root().map()?;
    let pack_id = PackId::try_from_bytes(map.required(-1)?.bytes_exact::<16>()?)?;
    let pack_kind = map.required(-2)?.uint()?;
    let list = map.required(-3)?;
    map.finish()?;
    // The schema (`pack_kind` is 1 or 2) comes before what the header is bound to (FS-93).
    let named_kind = u8::try_from(pack_kind)
        .ok()
        .and_then(PackKind::from_code)
        .ok_or(FormatError::Schema)?;
    if pack_id != *keys.pack_id() || named_kind != kind {
        return Err(FormatError::Binding.into());
    }
    let body_end = pack_len - 4 - hdr_len as u64;
    let mut entries = Vec::new();
    let mut next_free = 0u64;
    for item in list.array()? {
        let mut fields = item?.array()?;
        let (Some(loc_key), Some(offset), Some(length), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(FormatError::Schema.into());
        };
        // The shape for this pack kind comes before the IDs inside (FS-93).
        let loc_key = loc_key?.bytes()?;
        if loc_key.len() != kind.loc_key_len() {
            return Err(FormatError::Schema.into());
        }
        let loc_key = LocKey::from_bytes(loc_key)?;
        let (offset, length) = (offset?.uint()?, length?.uint()?);
        let end = offset.checked_add(length).ok_or(layout)?;
        if length < MIN_BLOB_LEN || offset < next_free || end > body_end {
            return Err(layout.into());
        }
        next_free = end;
        entries.push(PackEntry::new(loc_key, offset, length));
    }
    Ok(entries.into_iter())
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::key::KdfKey;
    use crypthix_types::cbor::{Encoder, Limits};
    use crypthix_types::id::{BlobId, PackId, VaultId};

    use super::*;
    use crate::pack::build_pack::assemble;
    use crate::pack::test_support::{data_key, keys, seal_pack_header};
    use crate::pack::{BuiltPack, build_pack};

    const CLASS: u8 = 18;

    fn layout(error: &Result<Vec<PackEntry>, ReadError>) {
        assert_eq!(*error, Err(ReadError::Format(FormatError::Layout)));
    }

    fn open(pack: &[u8]) -> Result<Vec<PackEntry>, ReadError> {
        open_as(CLASS, pack)
    }

    fn open_as(size_class: u8, pack: &[u8]) -> Result<Vec<PackEntry>, ReadError> {
        open_with(
            &keys(),
            PackKind::Data,
            &VerifiedPack::new(pack, size_class),
        )
    }

    fn open_with(
        keys: &PackKeys,
        kind: PackKind,
        pack: &VerifiedPack<'_>,
    ) -> Result<Vec<PackEntry>, ReadError> {
        open_pack_header(keys, kind, pack).map(Iterator::collect)
    }

    fn crafted(entries: &[PackEntry], blobs: &[&[u8]]) -> Vec<u8> {
        assemble(&keys(), PackKind::Data, CLASS, entries, blobs).expect("assembles")
    }

    fn entry(n: u8, offset: u64, length: u64) -> PackEntry {
        PackEntry::new(data_key(n), offset, length)
    }

    fn good() -> BuiltPack {
        let blob = vec![5u8; 200];
        build_pack(&keys(), PackKind::Data, &[(data_key(1), &blob)]).expect("builds")
    }

    /// `{-1: pack_id, -2: kind, -3: []}`.
    fn empty_header(pack_id: [u8; 16], kind: u8) -> Vec<u8> {
        let mut encoder = Encoder::new();
        encoder
            .map(|map| {
                map.entry(-1, |e| {
                    e.bytes(&pack_id);
                    Ok(())
                })?;
                map.entry(-2, |e| {
                    e.uint(u64::from(kind));
                    Ok(())
                })?;
                map.entry(-3, |e| e.array(|_| Ok(())))
            })
            .expect("encodes");
        encoder.finish(&Limits::FORMAT_0).expect("one item")
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn crafted_valid_pack_opens() {
        let blob = [0u8; 172];
        let pack = crafted(&[entry(1, 0, 100), entry(2, 100, 72)], &[&blob]);
        assert_eq!(open(&pack).expect("opens").len(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn pack_length_must_be_its_class() {
        let pack = good();
        layout(&open(&pack.bytes()[1..]));
        let mut longer = pack.bytes().to_vec();
        longer.push(0);
        layout(&open(&longer));
        layout(&open_as(17, pack.bytes()));
        layout(&open_as(25, pack.bytes()));
        layout(&open(&[]));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn header_length_must_be_a_power_of_two_of_at_least_4096_that_fits() {
        let pack = good();
        let n = pack.bytes().len();
        for bad in [0u32, 1, 4095, 4097, 6144, 1 << 18, u32::MAX] {
            let mut bytes = pack.bytes().to_vec();
            bytes[n - 4..].copy_from_slice(&bad.to_be_bytes());
            layout(&open(&bytes));
        }
        // hdr_len + 4 == pack length is allowed by the arithmetic, then fails to open.
        let mut bytes = pack.bytes().to_vec();
        bytes[n - 4..].copy_from_slice(&(1u32 << 17).to_be_bytes());
        assert_eq!(open(&bytes), Err(ReadError::Format(FormatError::Decrypt)));
        // The largest header the arithmetic allows, 2^17 in a 2^18 pack, is the edge: one
        // more power of two does not fit with its 4 bytes.
        bytes[n - 4..].copy_from_slice(&(1u32 << 18).to_be_bytes());
        layout(&open(&bytes));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn entries_must_be_in_bounds_sorted_and_apart() {
        let body_end = (1u64 << CLASS) - 4 - 4096;
        let cases = [
            vec![entry(1, 0, 71)],
            vec![entry(1, 0, 0)],
            vec![entry(1, body_end - 71, 72)],
            vec![entry(1, body_end + 1, 72)],
            vec![entry(1, u64::MAX - 10, 72)],
            vec![entry(1, 0, u64::MAX)],
            vec![entry(1, 100, 100), entry(2, 0, 100)],
            vec![entry(1, 0, 100), entry(2, 99, 100)],
            vec![entry(1, 0, 100), entry(2, 0, 100)],
        ];
        for entries in cases {
            layout(&open(&crafted(&entries, &[])));
        }
        let ok = crafted(&[entry(1, 0, 100), entry(2, 100, 100)], &[]);
        assert!(open(&ok).is_ok());
        let at_end = crafted(&[entry(1, body_end - 72, 72)], &[]);
        assert!(open(&at_end).is_ok());
        let minimum = crafted(&[entry(1, 0, 72)], &[]);
        assert!(open(&minimum).is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_loc_key_must_fit_the_packs_kind() {
        // A 33-byte meta key in a data pack, and a 49-byte data key in a meta pack.
        let meta = PackEntry::new(
            LocKey::meta(0x03, &BlobId::try_from_bytes([1; 32]).expect("non-zero")).expect("kind"),
            0,
            72,
        );
        let schema = Err(ReadError::Format(FormatError::Schema));
        assert_eq!(open(&crafted(std::slice::from_ref(&meta), &[])), schema);
        let pack = assemble(&keys(), PackKind::Meta, CLASS, &[entry(1, 0, 72)], &[]).expect("ok");
        let verified = VerifiedPack::new(&pack, CLASS);
        assert_eq!(open_with(&keys(), PackKind::Meta, &verified), schema);
        let meta_pack = assemble(&keys(), PackKind::Meta, CLASS, &[meta], &[]).expect("assembles");
        let verified = VerifiedPack::new(&meta_pack, CLASS);
        assert!(open_with(&keys(), PackKind::Meta, &verified).is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_blob_comes_only_from_an_entry_in_the_body() {
        let pack = good();
        let verified = VerifiedPack::new(pack.bytes(), pack.size_class());
        let entries = open_with(&keys(), PackKind::Data, &verified).expect("opens");
        assert_eq!(
            verified.blob(&entries[0]).expect("in bounds"),
            &[5u8; 200][..]
        );
        let body_end = (1u64 << CLASS) - 4 - 4096;
        assert!(verified.blob(&entry(1, body_end - 72, 72)).is_ok());
        for bad in [
            entry(1, body_end - 71, 72),
            entry(1, body_end, 72),
            entry(1, u64::MAX, 72),
            entry(1, 0, u64::MAX),
        ] {
            assert_eq!(verified.blob(&bad), Err(FormatError::Layout));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn wrong_key_vault_pack_or_kind_does_not_open() {
        let pack = good();
        let decrypt = Err(ReadError::Format(FormatError::Decrypt));
        let other = |vault: u8, pack_id: u8, key: u8| {
            PackKeys::derive(
                &KdfKey::from_bytes([key; 32]).expect("non-zero"),
                VaultId::try_from_bytes([vault; 16]).expect("non-zero"),
                PackId::try_from_bytes([pack_id; 16]).expect("non-zero"),
            )
            .expect("derives")
        };
        let verified = VerifiedPack::new(pack.bytes(), CLASS);
        for keys in [other(1, 2, 8), other(3, 2, 9), other(1, 3, 9)] {
            assert_eq!(open_with(&keys, PackKind::Data, &verified), decrypt);
        }
        assert_eq!(open_with(&keys(), PackKind::Meta, &verified), decrypt);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_changed_header_byte_does_not_open() {
        let pack = good();
        let n = pack.bytes().len();
        let mut bytes = pack.bytes().to_vec();
        bytes[n - 4 - 100] ^= 1;
        assert_eq!(open(&bytes), Err(ReadError::Format(FormatError::Decrypt)));
    }

    #[test]
    fn a_header_that_names_another_pack_or_kind_is_a_binding_error() {
        let seal = |pack_id: [u8; 16], kind: u8| {
            seal_pack_header(&keys(), 1, CLASS, empty_header(pack_id, kind))
        };
        let binding = Err(ReadError::Format(FormatError::Binding));
        assert_eq!(open(&seal([3; 16], 1)), binding);
        assert_eq!(open(&seal([2; 16], 2)), binding);
        assert!(open(&seal([2; 16], 1)).is_ok());
    }

    #[test]
    fn a_header_with_an_unknown_kind_or_a_zero_pack_id_fails_its_schema_first() {
        let seal = |pack_id: [u8; 16], kind: u8| {
            seal_pack_header(&keys(), 1, CLASS, empty_header(pack_id, kind))
        };
        let schema = Err(ReadError::Format(FormatError::Schema));
        for kind in [0u8, 3, 255] {
            assert_eq!(open(&seal([2; 16], kind)), schema, "kind {kind}");
        }
        assert_eq!(
            open(&seal([0; 16], 1)),
            Err(ReadError::Format(FormatError::ZeroValue))
        );
    }

    #[test]
    fn padding_after_the_header_item_must_be_zero() {
        let seal = |tweak: &dyn Fn(&mut Vec<u8>)| {
            let mut plaintext = empty_header([2; 16], 1);
            plaintext.resize(4096 - 72, 0);
            tweak(&mut plaintext);
            seal_pack_header(&keys(), 1, CLASS, plaintext)
        };
        assert!(open(&seal(&|_| ())).is_ok());
        let padding = Err(ReadError::Format(FormatError::Padding));
        assert_eq!(open(&seal(&|p| p[2000] = 1)), padding);
        let last = 4096 - 72 - 1;
        assert_eq!(open(&seal(&|p| p[last] = 1)), padding);
    }
}

//! Reading a pack header (FS-60).

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::label::AadLabel;
use crypthix_types::cbor::{Document, Limits};
use crypthix_types::format_error::FormatError;

use crate::error::ReadError;
use crate::pack::{
    LocKey, MAX_SIZE_CLASS, MIN_BLOB_LEN, MIN_HEADER_LEN, MIN_SIZE_CLASS, PackEntry, PackKeys,
    PackKind,
};

/// Opens the header of `pack` and returns its entries, checked against the pack's length.
///
/// The checks run in this order and the first failure is the error (FS-93): the pack length and
/// `hdr_len` (`Layout`), the seal (`Decrypt`, `Truncated`, `ZeroValue`), the zero padding after
/// the one CBOR item (`Padding`), the CBOR (`NonCanonical`, `Schema`, `Limit` and the like),
/// that the header names this pack and kind (`Binding`), then every entry's bounds (`Layout`).
///
/// The header's padding is found by dropping trailing zero bytes. The last atom of the header
/// is a blob length and just before it an offset, `uint`s that are one zero byte each when 0,
/// so the item is also tried with one and with two more zero bytes; no other atom of the header
/// ends in a zero byte.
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
    size_class: u8,
    pack: &[u8],
) -> Result<Vec<PackEntry>, ReadError> {
    let layout = FormatError::Layout;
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
    let bytes = plaintext.as_slice();
    let used = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last| last + 1);
    let parse = |end: usize| {
        Document::parse(&bytes[..end], &Limits::FORMAT_0).map_err(|error| match error {
            // A non-zero byte after the item is not part of any item: it is bad padding.
            FormatError::TrailingBytes => FormatError::Padding,
            other => other,
        })
    };
    let document = match parse(used) {
        Ok(document) => document,
        Err(error) => (1..=2)
            .map(|extra| used + extra)
            .take_while(|end| *end <= bytes.len())
            .find_map(|end| parse(end).ok())
            .ok_or(error)?,
    };
    let mut map = document.root().map()?;
    let pack_id = map.required(-1)?.bytes_exact::<16>()?;
    let pack_kind = map.required(-2)?.uint()?;
    let list = map.required(-3)?;
    map.finish()?;
    if pack_id != *keys.pack_id().as_bytes() || pack_kind != u64::from(kind.code()) {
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
        let loc_key = LocKey::from_bytes(loc_key?.bytes()?)?;
        if loc_key.as_bytes().len() != kind.loc_key_len() {
            return Err(FormatError::Schema.into());
        }
        let (offset, length) = (offset?.uint()?, length?.uint()?);
        let end = offset.checked_add(length).ok_or(layout)?;
        if length < MIN_BLOB_LEN || offset < next_free || end > body_end {
            return Err(layout.into());
        }
        next_free = end;
        entries.push(PackEntry::new(loc_key, offset, length));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::key::KdfKey;
    use crypthix_types::id::{PackId, VaultId};

    use super::*;
    use crate::pack::build_pack::assemble;
    use crate::pack::build_pack::tests::{data_key, keys};
    use crate::pack::{BuiltPack, build_pack};

    const CLASS: u8 = 18;

    fn layout(error: &Result<Vec<PackEntry>, ReadError>) {
        assert_eq!(*error, Err(ReadError::Format(FormatError::Layout)));
    }

    fn open(pack: &[u8]) -> Result<Vec<PackEntry>, ReadError> {
        open_pack_header(&keys(), PackKind::Data, CLASS, pack)
    }

    fn crafted(entries: &[PackEntry], body: &[u8]) -> Vec<u8> {
        assemble(&keys(), PackKind::Data, CLASS, entries, body).expect("assembles")
    }

    fn entry(n: u8, offset: u64, length: u64) -> PackEntry {
        PackEntry::new(data_key(n), offset, length)
    }

    fn good() -> BuiltPack {
        let blob = vec![5u8; 200];
        build_pack(&keys(), PackKind::Data, &[(data_key(1), &blob)]).expect("builds")
    }

    #[test]
    fn crafted_valid_pack_opens() {
        let pack = crafted(&[entry(1, 0, 100), entry(2, 100, 72)], &[0; 172]);
        assert_eq!(open(&pack).expect("opens").len(), 2);
    }

    #[test]
    fn pack_length_must_be_its_class() {
        let pack = good();
        layout(&open(&pack.bytes()[1..]));
        let mut longer = pack.bytes().to_vec();
        longer.push(0);
        layout(&open(&longer));
        layout(&open_pack_header(&keys(), PackKind::Data, 17, pack.bytes()));
        layout(&open_pack_header(&keys(), PackKind::Data, 25, pack.bytes()));
        layout(&open(&[]));
    }

    #[test]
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
    }

    #[test]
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
    }

    #[test]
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
        for keys in [other(1, 2, 8), other(3, 2, 9), other(1, 3, 9)] {
            assert_eq!(
                open_pack_header(&keys, PackKind::Data, CLASS, pack.bytes()),
                decrypt
            );
        }
        assert_eq!(
            open_pack_header(&keys(), PackKind::Meta, CLASS, pack.bytes()),
            decrypt
        );
    }

    #[test]
    fn a_changed_header_byte_does_not_open() {
        let pack = good();
        let n = pack.bytes().len();
        let mut bytes = pack.bytes().to_vec();
        bytes[n - 4 - 100] ^= 1;
        assert_eq!(open(&bytes), Err(ReadError::Format(FormatError::Decrypt)));
    }

    #[test]
    fn a_header_that_names_another_pack_or_kind_is_a_binding_error() {
        use crypthix_crypto::aad::Aad;
        use crypthix_crypto::cx_aead::{self, NonceKind};
        use crypthix_crypto::label::AadLabel;
        use crypthix_types::cbor::{Encoder, Limits};

        let seal_header = |pack_id: [u8; 16], kind: u8| {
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
            let mut plaintext = encoder.finish(&Limits::FORMAT_0).expect("one item");
            plaintext.resize(4096 - 72, 0);
            let keys = keys();
            let aad = Aad::new(AadLabel::PackHeader)
                .field(keys.vault_id().as_bytes())
                .field(keys.pack_id().as_bytes())
                .u8(PackKind::Data.code());
            let sealed = cx_aead::seal(keys.header_key(), &aad, &plaintext, NonceKind::Hedged)
                .expect("seals");
            let mut pack = vec![0u8; (1 << CLASS) - 4 - sealed.len()];
            pack.extend_from_slice(&sealed);
            pack.extend_from_slice(&u32::try_from(sealed.len()).expect("fits").to_be_bytes());
            pack
        };
        let binding = Err(ReadError::Format(FormatError::Binding));
        assert_eq!(open(&seal_header([3; 16], 1)), binding);
        assert_eq!(open(&seal_header([2; 16], 2)), binding);
        assert!(open(&seal_header([2; 16], 1)).is_ok());
    }

    #[test]
    fn padding_after_the_header_item_must_be_zero() {
        use crypthix_crypto::aad::Aad;
        use crypthix_crypto::cx_aead::{self, NonceKind};
        use crypthix_crypto::label::AadLabel;

        let keys = keys();
        let seal = |tweak: &dyn Fn(&mut Vec<u8>)| {
            // map(3) {-1: pack_id, -2: 1, -3: []}
            let mut plaintext = vec![0xa3, 0x20, 0x50];
            plaintext.extend_from_slice(&[2; 16]);
            plaintext.extend_from_slice(&[0x21, 0x01, 0x22, 0x80]);
            plaintext.resize(4096 - 72, 0);
            tweak(&mut plaintext);
            let aad = Aad::new(AadLabel::PackHeader)
                .field(keys.vault_id().as_bytes())
                .field(keys.pack_id().as_bytes())
                .u8(1);
            let sealed = cx_aead::seal(keys.header_key(), &aad, &plaintext, NonceKind::Hedged)
                .expect("seals");
            let mut pack = vec![0u8; (1 << CLASS) - 4 - sealed.len()];
            pack.extend_from_slice(&sealed);
            pack.extend_from_slice(&u32::try_from(sealed.len()).expect("fits").to_be_bytes());
            pack
        };
        assert!(open(&seal(&|_| ())).is_ok());
        let padding = Err(ReadError::Format(FormatError::Padding));
        assert_eq!(open(&seal(&|p| p[2000] = 1)), padding);
        let last = 4096 - 72 - 1;
        assert_eq!(open(&seal(&|p| p[last] = 1)), padding);
    }
}

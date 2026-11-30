//! The key of the location tree (FS-58, section 10.5).

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, ObjectId};

/// `0x01 ‖ object_id ‖ blob_id` (49 bytes) for a data blob, `kind ‖ blob_id` (33 bytes) for a
/// meta blob of kind 0x02 to 0x06 or 0x08 (a garbage-collection candidate node, v0.25).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct LocKey(Vec<u8>);

/// The kinds a 33-byte location key may name: 0x02 to 0x06 and 0x08 (v0.25).
const fn is_meta_kind(kind: u8) -> bool {
    matches!(kind, 0x02..=0x06 | 0x08)
}

impl LocKey {
    /// The key of a data blob.
    #[must_use]
    pub fn data(object_id: &ObjectId, blob_id: &BlobId) -> Self {
        let mut bytes = Vec::with_capacity(49);
        bytes.push(0x01);
        bytes.extend_from_slice(object_id.as_bytes());
        bytes.extend_from_slice(blob_id.as_bytes());
        Self(bytes)
    }

    /// The key of a meta blob of `kind`: 0x02 (manifest) to 0x06 (pack-table node), or 0x08 (a
    /// garbage-collection candidate node). Never 0x07 (the reserved snapshot node) or an
    /// unknown kind.
    ///
    /// # Errors
    ///
    /// [`FormatError::Schema`] for any other kind byte.
    pub fn meta(kind: u8, blob_id: &BlobId) -> Result<Self, FormatError> {
        if !is_meta_kind(kind) {
            return Err(FormatError::Schema);
        }
        let mut bytes = Vec::with_capacity(33);
        bytes.push(kind);
        bytes.extend_from_slice(blob_id.as_bytes());
        Ok(Self(bytes))
    }

    /// Reads a key from a header: 33 bytes with a kind of 0x02 to 0x06 or 0x08, or 49 bytes with
    /// `0x01` first.
    ///
    /// # Errors
    ///
    /// [`FormatError::Schema`] for any other length or leading byte, then
    /// [`FormatError::ZeroValue`] if the object ID or blob ID inside is all zero (FS-03).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let valid = match (bytes.len(), bytes.first()) {
            (49, Some(0x01)) => true,
            (33, Some(kind)) => is_meta_kind(*kind),
            _ => false,
        };
        if !valid {
            return Err(FormatError::Schema);
        }
        // The IDs follow the lead byte: a 16-byte object ID (data keys only), then a 32-byte
        // blob ID.
        let (object_id, blob_id) = bytes[1..].split_at(bytes.len() - 33);
        let is_zero = |id: &[u8]| id.iter().all(|byte| *byte == 0);
        if is_zero(blob_id) || (!object_id.is_empty() && is_zero(object_id)) {
            return Err(FormatError::ZeroValue);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// The key's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob_id() -> BlobId {
        BlobId::try_from_bytes([7; 32]).expect("non-zero")
    }

    #[test]
    fn data_key_is_49_bytes_with_the_marker() {
        let key = LocKey::data(
            &ObjectId::try_from_bytes([3; 16]).expect("non-zero"),
            &blob_id(),
        );
        let mut expected = vec![1u8];
        expected.extend_from_slice(&[3; 16]);
        expected.extend_from_slice(&[7; 32]);
        assert_eq!(key.as_bytes(), expected.as_slice());
    }

    #[test]
    fn meta_key_is_kind_and_blob_id() {
        let key = LocKey::meta(0x05, &blob_id()).expect("kind");
        let mut expected = vec![5u8];
        expected.extend_from_slice(&[7; 32]);
        assert_eq!(key.as_bytes(), expected.as_slice());
    }

    #[test]
    fn a_gc_candidate_node_has_a_meta_key_and_the_reserved_and_unknown_kinds_do_not() {
        let key = LocKey::meta(0x08, &blob_id()).expect("kind 0x08");
        let mut expected = vec![8u8];
        expected.extend_from_slice(&[7; 32]);
        assert_eq!(key.as_bytes(), expected.as_slice());
        assert_eq!(LocKey::from_bytes(&expected), Ok(key));
        // 0x07 (snapshot node, reserved) and every byte above 0x08 stay refused.
        for kind in 0x07..=0xffu8 {
            let accepted = kind == 0x08;
            assert_eq!(
                LocKey::meta(kind, &blob_id()).is_ok(),
                accepted,
                "{kind:#x}"
            );
            let bytes = [&[kind][..], &[7; 32]].concat();
            assert_eq!(LocKey::from_bytes(&bytes).is_ok(), accepted, "{kind:#x}");
        }
        // 0x08 has the 33-byte shape only; with an object ID it is not a key.
        assert_eq!(LocKey::from_bytes(&[8; 49]), Err(FormatError::Schema));
    }

    #[test]
    fn other_kinds_and_shapes_are_schema_errors() {
        for kind in [0x00, 0x01, 0x07, 0x09, 0xff] {
            assert_eq!(LocKey::meta(kind, &blob_id()), Err(FormatError::Schema));
        }
        assert_eq!(LocKey::from_bytes(&[1; 33]), Err(FormatError::Schema));
        assert_eq!(LocKey::from_bytes(&[2; 49]), Err(FormatError::Schema));
        assert_eq!(LocKey::from_bytes(&[2; 32]), Err(FormatError::Schema));
        assert_eq!(LocKey::from_bytes(&[]), Err(FormatError::Schema));
        assert!(LocKey::from_bytes(&[2; 33]).is_ok());
    }

    #[test]
    fn zero_ids_are_zero_values() {
        let zero = FormatError::ZeroValue;
        let data = |object: u8, blob: u8| [&[1u8][..], &[object; 16], &[blob; 32]].concat();
        assert_eq!(LocKey::from_bytes(&data(0, 7)), Err(zero));
        assert_eq!(LocKey::from_bytes(&data(3, 0)), Err(zero));
        assert!(LocKey::from_bytes(&data(3, 7)).is_ok());
        let meta = |kind: u8, blob: u8| [&[kind][..], &[blob; 32]].concat();
        assert_eq!(LocKey::from_bytes(&meta(2, 0)), Err(zero));
        assert!(LocKey::from_bytes(&meta(6, 1)).is_ok());
        // A half-zero blob ID is not a zero ID.
        let half = [&[1u8][..], &[3; 16], &[0; 16], &[9; 16]].concat();
        assert!(LocKey::from_bytes(&half).is_ok());
    }
}

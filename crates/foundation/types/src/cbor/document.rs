//! Validated CBOR documents.

use crate::cbor::validate;
use crate::cbor::{Decoder, Limits};
use crate::format_error::FormatError;

/// A CBOR document that has passed every structural check of FS-08 to FS-11.
///
/// # Examples
///
/// ```
/// use crypthix_types::cbor::{Document, Limits};
///
/// // {-1: 7, -2: h'0102'}
/// let bytes = [0xa2, 0x20, 0x07, 0x21, 0x42, 0x01, 0x02];
/// let document = Document::parse(&bytes, &Limits::FORMAT_0)?;
/// let mut map = document.root().map()?;
/// assert_eq!(map.required(-1)?.uint()?, 7);
/// assert_eq!(map.required(-2)?.bytes()?, [1, 2]);
/// assert!(map.finish()?.is_empty());
/// # Ok::<(), crypthix_types::format_error::FormatError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Document<'a> {
    bytes: &'a [u8],
}

impl<'a> Document<'a> {
    /// Checks that `bytes` is exactly one CBOR item in the deterministic encoding of format 0.
    ///
    /// The checks are: shortest-form heads, definite lengths, map keys that are integers in
    /// i32 range and strictly increasing by their encoded bytes, no tags, floats or simple
    /// values other than `false`, `true` and `null`, valid UTF-8 text without control or
    /// bidirectional characters, the limits, and no trailing bytes.
    ///
    /// # Errors
    ///
    /// [`FormatError::NonCanonical`], [`FormatError::Schema`], [`FormatError::Limit`], [`FormatError::Truncated`] or [`FormatError::TrailingBytes`].
    pub fn parse(bytes: &'a [u8], limits: &Limits) -> Result<Self, FormatError> {
        validate::document(bytes, limits)?;
        Ok(Self { bytes })
    }

    /// Checks that `bytes` starts with one CBOR item and returns it with the bytes after it,
    /// which the caller checks (for example that they are all zero, FS-60).
    ///
    /// The rules and their order are those of [`parse`](Self::parse); the limits count the
    /// bytes after the item as bytes left.
    ///
    /// # Errors
    ///
    /// As [`parse`](Self::parse), except that bytes after the item are not an error.
    pub fn parse_prefix(bytes: &'a [u8], limits: &Limits) -> Result<(Self, &'a [u8]), FormatError> {
        let len = validate::item_len(bytes, limits)?;
        let (item, rest) = bytes.split_at(len);
        Ok((Self { bytes: item }, rest))
    }

    /// A decoder positioned on the top-level item.
    #[must_use]
    pub const fn root(&self) -> Decoder<'a> {
        Decoder::new(self.bytes)
    }

    /// The document bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_item_comes_with_the_rest() {
        // {-1: h'0000'} then three more bytes: the item ends in zero bytes, as the padding does.
        let bytes = [0xa1, 0x20, 0x42, 0, 0, 0, 7, 0];
        let (document, rest) = Document::parse_prefix(&bytes, &Limits::FORMAT_0).expect("an item");
        assert_eq!(document.as_bytes(), &bytes[..5]);
        assert_eq!(rest, &bytes[5..]);
        assert_eq!(
            Document::parse(&bytes, &Limits::FORMAT_0).map(|_| ()),
            Err(FormatError::TrailingBytes)
        );
    }

    #[test]
    fn a_prefix_that_is_not_an_item_is_still_an_error() {
        // A head cut short, a non-canonical head and an empty input.
        for bytes in [&[0x19, 1][..], &[0x18, 5, 0], &[]] {
            assert!(
                Document::parse_prefix(bytes, &Limits::FORMAT_0).is_err(),
                "{bytes:?}"
            );
        }
    }
}

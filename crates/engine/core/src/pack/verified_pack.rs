//! A pack whose hash was checked (FS-64, T-47).

use std::fmt;

use crypthix_types::format_error::FormatError;

use crate::pack::PackEntry;

/// The bytes of a pack that [`open_shard`](crate::shard::open_shard) has checked against its
/// `pack_hash`, with the size class the shard header and the pack record agree on.
///
/// FS-64 and T-47 say the hash is checked before any header or blob is opened. This type is how
/// the order is kept: [`open_pack_header`](crate::pack::open_pack_header) takes only a
/// `VerifiedPack`, and a blob's bytes come only from [`VerifiedPack::blob`]. There is no public
/// way to make one from bytes that were not hashed; the `vectors` feature adds one for the fuzz
/// targets.
#[derive(Clone, Copy)]
pub struct VerifiedPack<'file> {
    bytes: &'file [u8],
    size_class: u8,
}

/// Prints the size class and the length, not the up to 16 MiB of bytes.
impl fmt::Debug for VerifiedPack<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedPack")
            .field("size_class", &self.size_class)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'file> VerifiedPack<'file> {
    /// Marks `bytes` as checked. Only code that has checked the hash may call it.
    pub(crate) const fn new(bytes: &'file [u8], size_class: u8) -> Self {
        Self { bytes, size_class }
    }

    /// A pack nobody hashed, for the fuzz targets and test vectors, which feed the header
    /// checks arbitrary bytes. Public only with the `vectors` feature: release builds cannot
    /// skip the pack hash.
    #[cfg(feature = "vectors")]
    #[must_use]
    pub const fn assume_verified(bytes: &'file [u8], size_class: u8) -> Self {
        Self::new(bytes, size_class)
    }

    /// The whole pack.
    #[must_use]
    pub const fn as_bytes(&self) -> &'file [u8] {
        self.bytes
    }

    /// The size class the pack was verified as, `log2` of its length.
    #[must_use]
    pub const fn size_class(&self) -> u8 {
        self.size_class
    }

    /// The sealed blob that `entry` names.
    ///
    /// The entry is checked again against this pack, in u64 arithmetic: it must lie in the body,
    /// before the header the trailer announces (FS-60), so an entry from another pack, or one
    /// made by hand, cannot reach the header's bytes or past the end.
    ///
    /// # Errors
    ///
    /// [`FormatError::Layout`] if the entry does not lie in the body of this pack.
    pub fn blob(&self, entry: &PackEntry) -> Result<&'file [u8], FormatError> {
        let layout = FormatError::Layout;
        let pack_len = u64::try_from(self.bytes.len()).map_err(|_| layout)?;
        let trailer = self.bytes.len().checked_sub(4).ok_or(layout)?;
        let hdr_len = u64::from(u32::from_be_bytes(
            self.bytes[trailer..].try_into().map_err(|_| layout)?,
        ));
        let body_end = pack_len
            .checked_sub(4)
            .and_then(|end| end.checked_sub(hdr_len))
            .ok_or(layout)?;
        let end = entry.offset().checked_add(entry.length()).ok_or(layout)?;
        if end > body_end {
            return Err(layout);
        }
        let start = usize::try_from(entry.offset()).map_err(|_| layout)?;
        let end = usize::try_from(end).map_err(|_| layout)?;
        self.bytes.get(start..end).ok_or(layout)
    }
}

//! The file-system attributes of a manifest (`fs_attrs`, format spec section 11).

use crypthix_types::cbor::{Decoder, Encoder};
use crypthix_types::format_error::FormatError;

/// The largest mode: the permission bits and the set-user-ID, set-group-ID and sticky bits.
pub const MAX_MODE: u16 = 0o7777;

/// Mode and modification time of a file, as the mount shows them: the map `{-1: mode,
/// -2: mtime_ns}` at key 1 of the manifest. Extended attributes are not stored (OQ-14).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FsAttrs {
    mode: u16,
    mtime_ns: u64,
}

impl FsAttrs {
    /// Attributes with `mode` and a modification time in nanoseconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// [`FormatError::Schema`] for a mode above [`MAX_MODE`].
    pub const fn new(mode: u16, mtime_ns: u64) -> Result<Self, FormatError> {
        if mode > MAX_MODE {
            return Err(FormatError::Schema);
        }
        Ok(Self { mode, mtime_ns })
    }

    /// The mode.
    #[must_use]
    pub const fn mode(&self) -> u16 {
        self.mode
    }

    /// The modification time in nanoseconds since the Unix epoch.
    #[must_use]
    pub const fn mtime_ns(&self) -> u64 {
        self.mtime_ns
    }

    pub(crate) fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.map(|map| {
            map.entry(-1, |e| {
                e.uint(u64::from(self.mode));
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.uint(self.mtime_ns);
                Ok(())
            })
        })
    }

    /// Reads the nested map: both keys are required, a mode over [`MAX_MODE`] or a value of
    /// another type is `Schema`, an unknown critical key is `UnknownCritical` and an unknown
    /// non-critical key is ignored (FS-20).
    pub(crate) fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let mode = u16::try_from(map.required(-1)?.uint()?).map_err(|_| FormatError::Schema)?;
        let mtime_ns = map.required(-2)?.uint()?;
        map.finish()?;
        Self::new(mode, mtime_ns)
    }
}

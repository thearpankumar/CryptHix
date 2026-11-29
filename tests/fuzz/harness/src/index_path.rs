//! Path normalisation on hostile bytes (FS-71).

use crypthix_core::index::{MAX_COMPONENT_LEN, MAX_PATH_LEN, validate_path};
use crypthix_types::format_error::FormatError;

/// Checks `data` as a path against a second reading of FS-71, written as a byte loop.
///
/// # Panics
///
/// If the validator accepts a path that breaks a rule, refuses one that keeps them all, or
/// fails with anything but `Path`.
pub fn index_path(data: &[u8]) {
    let mut expected = data.len() <= MAX_PATH_LEN;
    let mut component = 0usize;
    let mut start = 0usize;
    for (at, byte) in data
        .iter()
        .copied()
        .chain(std::iter::once(b'/'))
        .enumerate()
    {
        if byte == 0 {
            expected = false;
        }
        if byte == b'/' {
            let part = &data[start..at.min(data.len())];
            if part.is_empty() || part == b"." || part == b".." || component > MAX_COMPONENT_LEN {
                expected = false;
            }
            component = 0;
            start = at + 1;
        } else {
            component += 1;
        }
    }
    match validate_path(data) {
        Ok(()) => assert!(expected, "accepted a path that breaks FS-71: {data:?}"),
        Err(FormatError::Path) => assert!(!expected, "refused a valid path: {data:?}"),
        Err(other) => panic!("a path gave {other:?}"),
    }
}

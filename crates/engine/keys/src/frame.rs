//! The 20-byte preamble around a key file's CBOR body (FS-06, FS-07).

use crypthix_types::cbor::{Document, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::FileType;

/// A file of type `file_type` whose body is `body`.
///
/// # Errors
///
/// `Limit` if the body is over the cap of the type.
pub(crate) fn frame(file_type: FileType, body: &[u8]) -> Result<Vec<u8>, FormatError> {
    let body_len = u32::try_from(body.len()).map_err(|_| FormatError::Limit)?;
    let mut file = Preamble::new(file_type, body_len)?.to_bytes().to_vec();
    file.extend_from_slice(body);
    Ok(file)
}

/// The body of `file` after its preamble, and the preamble.
///
/// # Errors
///
/// The errors of [`Preamble::parse`] in the order of FS-07, `NameMismatch` if the file is of
/// another type. Format 0 and suite 1 are the only ones [`Preamble::parse`] accepts.
pub(crate) fn unframe(file: &[u8], file_type: FileType) -> Result<&[u8], FormatError> {
    let (preamble, body) = Preamble::parse(file)?;
    if preamble.file_type() != file_type {
        return Err(FormatError::NameMismatch);
    }
    Ok(body)
}

/// The deterministic CBOR document of a body.
///
/// # Errors
///
/// The errors of [`Document::parse`] under the limits of format 0.
pub(crate) fn document(body: &[u8]) -> Result<Document<'_>, FormatError> {
    Document::parse(body, &Limits::FORMAT_0)
}

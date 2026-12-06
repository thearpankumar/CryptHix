//! The 20-byte preamble around a key file's CBOR body (FS-06, FS-07).

use crypthix_types::cbor::{Document, Limits, UnknownEntries};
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

/// Refuses any unknown key of a key file but those in `allowed`.
///
/// The AAD of a keyring, epoch or vault signing key file covers none of its clear map, so an
/// extra non-critical entry would be neither authenticated nor ever written by a writer here
/// (FS-20 says unknown non-critical keys stay authenticated, which these three AADs cannot
/// give): it is `Schema`. The slot's AAD hashes its whole map, so the slot keeps FS-20's rule.
///
/// # Errors
///
/// `Schema` if `unknown` holds a key not in `allowed`.
pub(crate) fn only_known(unknown: &UnknownEntries<'_>, allowed: &[i32]) -> Result<(), FormatError> {
    if unknown.iter().all(|(key, _)| allowed.contains(&key)) {
        Ok(())
    } else {
        Err(FormatError::Schema)
    }
}

/// `file` with one more entry `key: h'aa'` in its map, for the tests of the refusal of unknown
/// keys.
#[cfg(test)]
pub(crate) fn with_extra_entry(file: &[u8], file_type: FileType, key: i32) -> Vec<u8> {
    let body = unframe(file, file_type).expect("a key file");
    let document = document(body).expect("a document");
    let map = document.root().map().expect("a map");
    let mut encoder = crypthix_types::cbor::Encoder::new();
    encoder
        .map(|out| {
            for (existing, value) in map.iter() {
                out.raw_entry(existing, value.raw());
            }
            out.entry(key, |value| {
                value.bytes(&[0xaa]);
                Ok(())
            })
        })
        .expect("encodes");
    frame(file_type, &encoder.finish(&Limits::FORMAT_0).expect("body")).expect("frames")
}

/// `file` with `key: h'aa'` added to its first protector's map.
#[cfg(test)]
pub(crate) fn with_protector_entry(file: &[u8], key: i32) -> Vec<u8> {
    let body = unframe(file, FileType::DeviceKey).expect("a key file");
    let document = document(body).expect("a document");
    let map = document.root().map().expect("map");
    let mut encoder = crypthix_types::cbor::Encoder::new();
    encoder
        .map(|out| {
            for (existing, value) in map.iter() {
                if existing == -3 {
                    out.entry(-3, |e| {
                        e.array(|list| {
                            for protector in value.array().expect("array") {
                                let protector = protector.expect("item").map().expect("map");
                                list.map(|inner| {
                                    for (k, v) in protector.iter() {
                                        inner.raw_entry(k, v.raw());
                                    }
                                    inner.entry(key, |e| {
                                        e.bytes(&[0xaa]);
                                        Ok(())
                                    })
                                })?;
                            }
                            Ok(())
                        })
                    })?;
                } else {
                    out.raw_entry(existing, value.raw());
                }
            }
            Ok(())
        })
        .expect("encodes");
    let body = encoder.finish(&Limits::FORMAT_0).expect("body");
    frame(FileType::DeviceKey, &body).expect("frames")
}

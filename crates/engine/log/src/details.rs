//! The details of the entries a vault writes today, and a line of text for a list.

use std::fmt::Write;

use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::ObjectId;

use crate::kind::{KIND_COMMIT, KIND_PUT, KIND_ROTATE, is_grease, name};

/// The details of a Put: `{-1 object_id, -2 object_version}` (FS-84: an object, never a path).
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn put_details(object_id: &ObjectId, object_version: u64) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(object_id.as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(object_version);
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Rotate: `{-1 from_epoch, -2 to_epoch}`.
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn rotate_details(from_epoch: u32, to_epoch: u32) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(u64::from(from_epoch));
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(u64::from(to_epoch));
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Commit: `{-1 changes}`, a commit that made no object.
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn commit_details(changes: u64) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(changes);
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// One line for a list: the name of the kind and what its details say, never a path or content.
#[must_use]
pub fn describe(kind: u64, details: &[u8]) -> String {
    if is_grease(kind) {
        return format!("GREASE kind {kind:#x} (skipped)");
    }
    if let Some(line) = crate::admin_details::describe_admin(kind, details) {
        return line;
    }
    let label = name(kind);
    if label == "unknown" {
        return format!("unknown kind {kind}");
    }
    let said = Document::parse(details, &Limits::FORMAT_0)
        .ok()
        .and_then(|document| said(kind, document.root()));
    match (kind, said) {
        (_, Some(text)) => text,
        (KIND_PUT | KIND_ROTATE | KIND_COMMIT, None) => format!("{label} (details not understood)"),
        _ => label.to_owned(),
    }
}

fn said(kind: u64, details: Decoder<'_>) -> Option<String> {
    let mut map = details.map().ok()?;
    match kind {
        KIND_PUT => {
            let object = map.required(-1).ok()?.bytes_exact::<16>().ok()?;
            let version = map.required(-2).ok()?.uint().ok()?;
            let hex = object.iter().fold(String::new(), |mut text, byte| {
                let _ = write!(text, "{byte:02x}");
                text
            });
            Some(format!("Put object {hex} version {version}"))
        }
        KIND_ROTATE => {
            let from = map.required(-1).ok()?.uint().ok()?;
            let to = map.required(-2).ok()?.uint().ok()?;
            Some(format!("Rotate epoch {from} to {to}"))
        }
        KIND_COMMIT => {
            let changes = map.required(-1).ok()?.uint().ok()?;
            Some(format!("Commit of {changes} changes"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KIND_APPROVAL, KIND_COMMIT, KIND_PUT, KIND_ROTATE};

    #[test]
    fn details_are_deterministic_cbor_maps_that_describe_themselves() {
        let id = ObjectId::try_from_bytes([0xab; 16]).expect("id");
        let put = put_details(&id, 3).expect("encodes");
        assert_eq!(put[0], 0xa2, "a map of two entries");
        assert_eq!(
            describe(KIND_PUT, &put),
            format!("Put object {} version 3", "ab".repeat(16))
        );
        let rotate = rotate_details(1, 2).expect("encodes");
        assert_eq!(describe(KIND_ROTATE, &rotate), "Rotate epoch 1 to 2");
        let commit = commit_details(4).expect("encodes");
        assert_eq!(describe(KIND_COMMIT, &commit), "Commit of 4 changes");
        // An entry of a kind this reader does not know, or details that do not fit the kind, is
        // shown as what it is and never fails a list.
        assert_eq!(describe(0x0a0a, &put), "GREASE kind 0xa0a (skipped)");
        assert_eq!(describe(22, &put), "unknown kind 22");
        assert_eq!(describe(KIND_APPROVAL, &[0xa0]), "Approval");
        assert_eq!(describe(KIND_PUT, &commit), "Put (details not understood)");
        assert_eq!(describe(KIND_PUT, &[0xff]), "Put (details not understood)");
    }
}

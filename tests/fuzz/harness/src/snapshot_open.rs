//! The snapshot parsers on hostile bytes (format spec 10.5, 14.1, FS-93, FS-11): the signed record
//! of a snapshot and an entry of the snapshot tree.
//!
//! The input is `mode ‖ data`, the mode modulo 3. With mode 0, `data` is a whole record file, read
//! as the device of TV-23 (vault, device and signing key of that set). With mode 1 it is the signed
//! body, which the target signs as that device and wraps in a record file, so the decode of the
//! body and the binding checks run. With mode 2 it is the CBOR of one entry of the tree.

use crypthix_core::table::SnapshotEntry;
use crypthix_core::tree::TreeEntry;
use crypthix_crypto::label::SigLabel;
use crypthix_crypto::sign::SigningKey;
use crypthix_snapshot::{CertifiedKey, RECORD_FILE_LIMIT, SnapshotRecord, seal_record};
use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::FileType;

use crate::oracle::{OracleLimits, accepts};

/// The vault, device and signer seed of TV-23.
const VAULT: [u8; 16] = [0x23; 16];
const DEVICE: [u8; 16] = [0x24; 16];
const SIGNER_SEED: [u8; 32] = [0x25; 32];

fn signer() -> SigningKey {
    SigningKey::from_seed(&SIGNER_SEED).expect("a seed")
}

fn open(file: &[u8]) -> Result<SnapshotRecord, FormatError> {
    let key = signer().verifying_key();
    let vault = VaultId::try_from_bytes(VAULT).expect("a non-zero vault");
    SnapshotRecord::open(file, &vault, |id: &KeyId| {
        if *id == key.key_id() {
            Ok(CertifiedKey {
                key,
                device_id: DeviceId::try_from_bytes(DEVICE).expect("a non-zero device"),
            })
        } else {
            Err(FormatError::CertChain)
        }
    })
}

/// The record file whose signed body is `body`, signed as the device of TV-23.
fn file_of_body(body: &[u8]) -> Option<Vec<u8>> {
    let device = signer();
    // The signature covers the first 16 bytes of the preamble, not its length.
    let context = Preamble::new(FileType::SnapshotRoot, 0).ok()?.context();
    let signature = device.sign(SigLabel::Snapshot, &context, body).ok()?;
    let mut encoder = Encoder::new();
    encoder
        .array(|e| {
            e.bytes(body);
            e.bytes(device.verifying_key().key_id().as_bytes());
            e.bytes(signature.as_bytes());
            Ok(())
        })
        .ok()?;
    let envelope = encoder.finish(&Limits::FORMAT_0).ok()?;
    let head = Preamble::new(FileType::SnapshotRoot, u32::try_from(envelope.len()).ok()?)
        .ok()?
        .to_bytes();
    Some([head.as_slice(), &envelope].concat())
}

/// Reads `data` as the mode says.
///
/// # Panics
///
/// If a file over 4,096 bytes is not `Limit`, a record that opens does not write and read back as
/// itself, is longer when written than when read, has a zero number, or one changed bit of its file opens to the same
/// record; a body signed by the right device fails with an error of the preamble, the envelope,
/// the signer or the signature (the body alone may be cut, long or followed by bytes); an entry that reads is not a document the oracle accepts, does not
/// write back to the bytes it was read from, or has a zero number; or a reader panics.
pub fn snapshot_open(data: &[u8]) {
    let [mode, rest @ ..] = data else {
        return;
    };
    match mode % 3 {
        0 => whole(rest),
        1 => signed_body(rest),
        _ => entry(rest),
    }
}

/// Whether `data` is a record file or a signed body or an entry that reads, so a replay test can
/// show the accepting path runs.
#[must_use]
pub fn snapshot_open_accepts(data: &[u8]) -> bool {
    let [mode, rest @ ..] = data else {
        return false;
    };
    match mode % 3 {
        0 => open(rest).is_ok(),
        1 => file_of_body(rest).is_some_and(|file| open(&file).is_ok()),
        _ => read_entry(rest).is_ok(),
    }
}

fn whole(file: &[u8]) {
    let result = open(file);
    if file.len() > RECORD_FILE_LIMIT {
        assert_eq!(result, Err(FormatError::Limit), "a long file is read");
        return;
    }
    let Ok(record) = result else {
        return;
    };
    assert!(
        record.seq.get() >= 1 && record.root_seq >= 1,
        "a zero number"
    );
    // A writer drops what a reader ignores (an unknown non-critical key), so the file written
    // again is no longer than the file read and opens to the same record.
    let written = seal_record(&record, &signer()).expect("a record that opened can be written");
    assert!(written.len() <= file.len(), "a written record grew");
    assert_eq!(
        open(&written),
        Ok(record),
        "a record does not survive a write"
    );
    // One bit of the file, picked by the file itself: a record the flip opens is another record.
    let at = (usize::from(file[8]) << 8 | usize::from(file[9])) % (file.len() * 8);
    let mut flipped = file.to_vec();
    flipped[at / 8] ^= 1 << (at % 8);
    if let Ok(other) = open(&flipped) {
        assert_ne!(other, record, "a changed bit opens to the same record");
    }
}

fn signed_body(body: &[u8]) {
    let Some(file) = file_of_body(body) else {
        return;
    };
    match open(&file) {
        Ok(record) => {
            // The signed body is a document a second reader accepts, with the record's own
            // numbers in it (the oracle reads the same CBOR as the code does).
            assert!(
                accepts(body, &OracleLimits::FS_11),
                "a record read from a body the oracle refuses"
            );
            let written = seal_record(&record, &signer()).expect("a record can be written");
            assert!(written.len() <= file.len(), "a written record grew");
            assert_eq!(
                open(&written),
                Ok(record),
                "a record does not survive a write"
            );
        }
        Err(
            FormatError::NonCanonical
            | FormatError::Schema
            | FormatError::ZeroValue
            | FormatError::UnknownCritical
            | FormatError::Binding
            | FormatError::Limit
            | FormatError::Truncated
            | FormatError::TrailingBytes,
        ) => {}
        Err(other) => panic!("a body signed by the right device fails with {other:?}"),
    }
}

fn read_entry(cbor: &[u8]) -> Result<SnapshotEntry, FormatError> {
    SnapshotEntry::read(Document::parse(cbor, &Limits::FORMAT_0)?.root())
}

fn entry(cbor: &[u8]) {
    let Ok(read) = read_entry(cbor) else {
        return;
    };
    assert!(
        accepts(cbor, &OracleLimits::FS_11),
        "an entry read from a document the oracle refuses"
    );
    assert!(read.seq.get() >= 1, "an entry with number 0");
    let mut encoder = Encoder::new();
    read.write(&mut encoder)
        .expect("an entry that was read can be written");
    assert_eq!(
        encoder.finish(&Limits::FORMAT_0).as_deref(),
        Ok(cbor),
        "an entry is not its bytes written again"
    );
}

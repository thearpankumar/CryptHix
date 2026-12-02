//! The device state file on hostile bytes (FS-81): the MAC is checked before the map is read,
//! and a state that opens writes back to a file that opens to the same state.

use crypthix_crypto::key::MacKey;
use crypthix_crypto::mac::Mac;
use crypthix_store::DeviceState;
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::FileType;

use crate::oracle::{OracleLimits, accepts};

/// The key every input is read under (the key of TV-15's state files).
fn key() -> MacKey {
    MacKey::from_bytes([0x44; 32]).expect("a non-zero key")
}

/// `data` is `mode ‖ rest`. Mode 0: `rest` is a state file. Any other mode: `rest` is a CBOR
/// map, which is framed and given its MAC here, so the map decoder behind the MAC is reached.
///
/// # Panics
///
/// If a state that opens holds a map the minicbor oracle refuses (the map is read behind the MAC,
/// so the oracle is compared on what a keyed reader accepts), does not seal again, or what it seals to opens to another state, or a
/// changed file opens.
pub fn device_state(data: &[u8]) {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    let key = key();
    let file = if *mode == 0 {
        rest.to_vec()
    } else {
        let Ok(body_len) = u32::try_from(rest.len() + 32) else {
            return;
        };
        let Ok(preamble) = Preamble::new(FileType::DeviceState, body_len) else {
            return;
        };
        let preamble = preamble.to_bytes();
        let mac = Mac::new(&key).update(&preamble).update(rest).finalize();
        [preamble.as_slice(), rest, mac.as_bytes()].concat()
    };
    let Ok(state) = DeviceState::from_file(&file, &key) else {
        return;
    };
    let map = file
        .get(20..file.len().saturating_sub(32))
        .unwrap_or_default();
    assert!(
        accepts(map, &OracleLimits::FS_11),
        "a state read from a map the oracle refuses"
    );
    let sealed = state
        .to_file(&key)
        .expect("a state that opened seals again");
    assert_eq!(
        DeviceState::from_file(&sealed, &key).as_ref(),
        Ok(&state),
        "a sealed state opens to another state"
    );
    // A single changed bit of a file that opens never opens to the same state.
    let mut flipped = file.clone();
    if let Some(byte) = flipped.get_mut(file.len() / 2) {
        *byte ^= 1;
        assert_ne!(
            DeviceState::from_file(&flipped, &key).ok(),
            Some(state),
            "a changed file opened to the same state"
        );
    }
}

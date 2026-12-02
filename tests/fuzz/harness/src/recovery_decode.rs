//! The recovery text on hostile bytes (FS-45, section 9.2).

use crypthix_crypto::key::KeyError;
use crypthix_crypto::recovery;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::VaultId;

/// Reads `data` as `vault_id[16] ‖ text`. A text that decodes must encode again to the same
/// words (lower case, one space between), and every other text fails as `Checksum`,
/// `ShareInvalid` or `ZeroValue`.
///
/// # Panics
///
/// If a text decodes and does not encode back to its normalized form, decodes to fields a
/// writer would refuse, or fails with another error.
pub fn recovery_decode(data: &[u8]) {
    if data.len() < 16 {
        return;
    }
    let (vault, text) = data.split_at(16);
    let Ok(vault) = <[u8; 16]>::try_from(vault) else {
        return;
    };
    let Ok(vault) = VaultId::try_from_bytes(vault) else {
        return;
    };
    let text = String::from_utf8_lossy(text);
    match recovery::decode(&text, &vault) {
        Ok((meta, secret)) => {
            let written = recovery::encode(&secret, &meta, &vault)
                .expect("a sheet that decoded is a sheet a writer writes");
            let normalized: Vec<String> = text
                .split_whitespace()
                .map(str::to_ascii_lowercase)
                .collect();
            assert_eq!(
                written.as_slice(),
                normalized.join(" ").as_bytes(),
                "the sheet does not encode back to itself"
            );
        }
        Err(
            KeyError::Format(
                FormatError::Checksum | FormatError::ShareInvalid | FormatError::ZeroValue,
            )
            | KeyError::Memory(_),
        ) => {}
        Err(other) => panic!("a recovery text failed with {other:?}"),
    }
}

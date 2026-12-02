//! The sealed part of the vault config (section 13.1): `Seal(K_cfg, aad/config-seal ‖ fmt ‖
//! suite ‖ vault_id ‖ u64be(config_seq), CBOR {-1: chunker_seed[32], -2: padding_scheme})`, with
//! `padding_scheme = 1` meaning Padmé.
//!
//! The seed goes in and comes out as a [`KdfKey`], never as bytes a caller holds: the plaintext
//! is built and read in protected memory, as for a share (`RootSecret::seal_share`).

use crypthix_types::cbor::{Document, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{ConfigSeq, VaultId};

use crate::aad::Aad;
use crate::cx_aead::{self, NonceKind, OpenError, SealError};
use crate::key::{KdfKey, KeyError, SealKey, sealed};
use crate::label::AadLabel;
use crate::secure_mem::{MemError, SecretBuf};

/// `padding_scheme` of format 0: Padmé (FS-54).
pub const PADDING_SCHEME_PADME: u64 = 1;
/// The same value as the byte of its one-byte CBOR encoding.
const PADDING_SCHEME_BYTE: u8 = 1;

/// `a2 20 58 20 <seed> 21 01`: the map, key -1, a 32-byte string, key -2 and the value 1.
const PLAINTEXT_LEN: usize = 38;
const SEED_AT: usize = 4;

fn aad(vault_id: &VaultId, config_seq: ConfigSeq) -> Aad {
    Aad::new(AadLabel::ConfigSeal)
        .field(vault_id.as_bytes())
        .u64be(config_seq.get())
}

/// Why the sealed part of a config could not be made.
#[non_exhaustive]
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigSealError {
    /// No protected memory for the plaintext.
    Memory(MemError),
    /// The seal itself failed.
    Seal(SealError),
}

impl std::fmt::Display for ConfigSealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ConfigSealError::Memory(_) => "no protected memory for the config's secrets",
            ConfigSealError::Seal(_) => "the config's secrets did not seal",
        })
    }
}

impl std::error::Error for ConfigSealError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigSealError::Memory(error) => Some(error),
            ConfigSealError::Seal(error) => Some(error),
        }
    }
}

/// Seals `chunker_seed` with `padding_scheme` 1 under `k_cfg` (hedged nonce, FS-29): 110 bytes.
///
/// # Errors
///
/// [`ConfigSealError`] if protected memory or randomness is lacking.
pub fn seal_config_secrets(
    k_cfg: &SealKey,
    vault_id: &VaultId,
    config_seq: ConfigSeq,
    chunker_seed: &KdfKey,
) -> Result<Vec<u8>, ConfigSealError> {
    let mut plaintext = SecretBuf::try_zeroed(PLAINTEXT_LEN).map_err(ConfigSealError::Memory)?;
    let bytes = plaintext.as_mut_slice();
    bytes[..SEED_AT].copy_from_slice(&[0xa2, 0x20, 0x58, 0x20]);
    bytes[SEED_AT..SEED_AT + 32].copy_from_slice(sealed::material(chunker_seed));
    bytes[SEED_AT + 32..].copy_from_slice(&[0x21, PADDING_SCHEME_BYTE]);
    cx_aead::seal(
        k_cfg,
        &aad(vault_id, config_seq),
        plaintext.as_slice(),
        NonceKind::Hedged,
    )
    .map_err(ConfigSealError::Seal)
}

/// Opens the sealed part and returns the chunker seed as a key.
///
/// # Errors
///
/// [`KeyError::Format`] with `Decrypt` for any failed authentication (another key, vault or
/// `config_seq`, a changed byte), then for the plaintext in the order of FS-93: `NonCanonical`,
/// `Schema` (a seed that is not 32 bytes, a `padding_scheme` other than 1), `UnknownCritical`,
/// `ZeroValue` for a seed of zeros (FS-03); [`KeyError::Memory`] without protected memory.
pub fn open_chunker_seed(
    k_cfg: &SealKey,
    vault_id: &VaultId,
    config_seq: ConfigSeq,
    sealed_part: &[u8],
) -> Result<KdfKey, KeyError> {
    let plaintext = cx_aead::open(k_cfg, &aad(vault_id, config_seq), sealed_part).map_err(
        |error| match error {
            OpenError::Format(format) => KeyError::Format(format),
            OpenError::Memory(memory) => KeyError::Memory(memory),
        },
    )?;
    let document = Document::parse(plaintext.as_slice(), &Limits::FORMAT_0)?;
    let mut map = document.root().map()?;
    let seed: zeroize::Zeroizing<[u8; 32]> =
        zeroize::Zeroizing::new(map.required(-1)?.bytes_exact()?);
    if map.required(-2)?.uint()? != PADDING_SCHEME_PADME {
        return Err(FormatError::Schema.into());
    }
    // Keys 0 and above are ignored for meaning (FS-20); a negative key not read is critical.
    map.finish()?;
    if *seed == [0; 32] {
        return Err(FormatError::ZeroValue.into());
    }
    sealed::new_with(|material: &mut [u8; 32]| {
        material.copy_from_slice(seed.as_slice());
        Ok::<(), KeyError>(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> VaultId {
        VaultId::try_from_bytes([4; 16]).expect("id")
    }

    fn seq(n: u64) -> ConfigSeq {
        ConfigSeq::try_new(n).expect("seq")
    }

    /// A sealed part whose plaintext is `bytes`, under the right key and AAD.
    fn sealed_plaintext(key: &SealKey, bytes: &[u8]) -> Vec<u8> {
        cx_aead::seal(key, &aad(&vault(), seq(1)), bytes, NonceKind::Hedged).expect("seals")
    }

    fn plaintext(seed: [u8; 32], tail: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0xa2, 0x20, 0x58, 0x20];
        bytes.extend_from_slice(&seed);
        bytes.extend_from_slice(tail);
        bytes
    }

    #[test]
    fn the_seed_round_trips_and_is_bound_to_key_vault_and_sequence() {
        let key = SealKey::random().expect("key");
        let seed = KdfKey::random().expect("seed");
        let sealed = seal_config_secrets(&key, &vault(), seq(1), &seed).expect("seals");
        assert_eq!(sealed.len(), 72 + PLAINTEXT_LEN);
        let opened = open_chunker_seed(&key, &vault(), seq(1), &sealed).expect("opens");
        assert_eq!(sealed::material(&opened), sealed::material(&seed));
        let decrypt = Err(KeyError::Format(FormatError::Decrypt));
        let other = SealKey::random().expect("key");
        let open = |key: &SealKey, id: &VaultId, n: u64| {
            open_chunker_seed(key, id, seq(n), &sealed).map(|_| ())
        };
        assert_eq!(open(&other, &vault(), 1), decrypt);
        assert_eq!(
            open(&key, &VaultId::try_from_bytes([5; 16]).expect("id"), 1),
            decrypt
        );
        assert_eq!(open(&key, &vault(), 2), decrypt);
    }

    #[test]
    fn a_plaintext_that_breaks_a_rule_is_its_own_error() {
        let key = SealKey::random().expect("key");
        let open = |bytes: &[u8]| {
            open_chunker_seed(&key, &vault(), seq(1), &sealed_plaintext(&key, bytes)).map(|_| ())
        };
        assert_eq!(open(&plaintext([7; 32], &[0x21, 1])), Ok(()));
        let format = |error| Err(KeyError::Format(error));
        assert_eq!(
            open(&plaintext([7; 32], &[0x21, 2])),
            format(FormatError::Schema)
        );
        assert_eq!(
            open(&plaintext([0; 32], &[0x21, 1])),
            format(FormatError::ZeroValue)
        );
        assert_eq!(
            open(&plaintext([7; 32], &[0x21, 1, 0])),
            format(FormatError::TrailingBytes)
        );
        // A second critical key, a non-shortest integer, a missing key.
        let mut critical = plaintext([7; 32], &[0x21, 1]);
        critical[0] = 0xa3;
        critical.extend_from_slice(&[0x22, 0x00]);
        assert_eq!(open(&critical), format(FormatError::UnknownCritical));
        assert_eq!(
            open(&plaintext([7; 32], &[0x21, 0x18, 1])),
            format(FormatError::NonCanonical)
        );
        assert_eq!(open(&[0xa1, 0x20, 0x00]), format(FormatError::Schema));
    }
}

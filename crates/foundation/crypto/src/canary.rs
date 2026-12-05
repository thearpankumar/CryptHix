//! Decoy bytes for canaries and honey keys, from the canary seed (A6, A-14, FS-38).
//!
//! A decoy is content that is placed in the vault as an ordinary file, so its bytes are not a
//! secret; they come from a keyed pseudorandom stream, so nobody without the seed can predict
//! them or tell which files of a vault are decoys. The stream is HKDF-Expand under the one label
//! `canary-seed` (FS-25), keyed by the seed, with the caller's context and a block counter.

use crate::kdf;
use crate::key::{KdfKey, sealed};
use crate::label::{KdfKeyLabel, KdfLabel};

/// Fills `out` with the decoy stream of `context` under `seed`. The same seed and context give
/// the same bytes; any other context gives an unrelated stream.
pub fn stream(seed: &KdfKey, context: &[u8], out: &mut [u8]) {
    let label = KdfLabel::from(KdfKeyLabel::CanarySeed);
    for (counter, block) in (0u64..).zip(out.chunks_mut(32)) {
        let okm = kdf::expand(
            sealed::material(seed),
            label,
            &[context, &counter.to_be_bytes()],
        );
        block.copy_from_slice(&okm[..block.len()]);
    }
}

/// A decoy Ed25519 key of `context`: the 32-byte private seed as OpenSSH and PEM files hold it,
/// and the public key that goes with it, so `ssh-keygen -y` on the decoy agrees with its public
/// half. The private bytes are decoy content, not a key of the vault.
#[must_use]
pub fn ed25519(seed: &KdfKey, context: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut private = [0u8; 32];
    stream(seed, context, &mut private);
    let public = ed25519_dalek::SigningKey::from_bytes(&private)
        .verifying_key()
        .to_bytes();
    (private, public)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(byte: u8) -> KdfKey {
        sealed::from_material([byte; 32])
    }

    fn bytes(seed: &KdfKey, context: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        stream(seed, context, &mut out);
        out
    }

    #[test]
    fn the_stream_is_deterministic_and_keyed() {
        let a = bytes(&seed(1), b"ctx", 100);
        assert_eq!(a, bytes(&seed(1), b"ctx", 100));
        assert_ne!(
            a,
            bytes(&seed(2), b"ctx", 100),
            "another seed, another stream"
        );
        assert_ne!(
            a,
            bytes(&seed(1), b"other", 100),
            "another context, another stream"
        );
        assert!(a.iter().any(|b| *b != 0));
    }

    #[test]
    fn a_longer_stream_extends_a_shorter_one_and_blocks_differ() {
        let long = bytes(&seed(3), b"c", 100);
        assert_eq!(&long[..40], bytes(&seed(3), b"c", 40).as_slice());
        assert_ne!(long[..32], long[32..64], "each block has its own counter");
    }

    #[test]
    fn the_stream_is_the_hkdf_expand_it_names() {
        // Independent computation: HKDF-Expand(seed, u8 len ‖ label ‖ ctx ‖ u64be(0), 32).
        use hkdf::Hkdf;
        use sha2::Sha256;
        let label = "crypthix/v0/kdf/canary-seed";
        let mut info = vec![u8::try_from(label.len()).expect("short")];
        info.extend_from_slice(label.as_bytes());
        info.extend_from_slice(b"ctx");
        info.extend_from_slice(&0u64.to_be_bytes());
        let mut want = [0u8; 32];
        Hkdf::<Sha256>::from_prk(&[9; 32])
            .expect("32 bytes")
            .expand(&info, &mut want)
            .expect("32 bytes");
        assert_eq!(bytes(&seed(9), b"ctx", 32), want);
    }

    #[test]
    fn the_decoy_public_key_matches_its_private_seed() {
        let (private, public) = ed25519(&seed(4), b"id_ed25519");
        let key = ed25519_dalek::SigningKey::from_bytes(&private);
        assert_eq!(key.verifying_key().to_bytes(), public);
        assert_ne!(private, [0; 32]);
        assert_ne!(ed25519(&seed(4), b"other").0, private);
    }
}

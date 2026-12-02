//! The root secret `s` and its share plaintext (FS-31, FS-42, FS-43, section 9.2).
//!
//! `s` is a uniformly random, canonical Ristretto255 scalar in a slot of protected memory. With
//! t = 1 the sharing polynomial is the constant `s`, so every share's `y` is `s` (FS-42): Phase 1
//! writes no other polynomial, and a share set with t above 1 is a later item.

use std::num::NonZeroU8;

use curve25519_dalek::scalar::Scalar;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{ShareSetId, ShareSetVersion, VaultId};

use crate::aad::Aad;
use crate::cx_aead::{self, NonceKind, OpenError, SealError};
use crate::hash::Hash32;
use crate::kdf::{self, KdfContext};
use crate::key::check_nonzero;
use crate::key::sealed;
use crate::key::{KdfKey, KeyError, SealKey};
use crate::label::{CommitLabel, KdfKeyLabel};
use crate::random;
use crate::secure_mem::{MemError, SecretBuf};

/// Length of the share plaintext: `u8 x ‖ u8 slot_kind ‖ y[32]` (section 9.2).
pub const SHARE_PLAINTEXT_LEN: usize = 34;

/// The root secret `s`, never stored whole (FS-31). Wiped when dropped, no `Clone`, no bytes in
/// `Debug`.
pub struct RootSecret(KdfKey);

/// A share that opened: its index, its slot kind and the secret it carries.
#[derive(Debug)]
pub struct OpenedShare {
    /// The share index `x`, in `1..=n` (checked against `n` by the caller that knows it).
    pub x: NonZeroU8,
    /// The `slot_kind` byte inside the plaintext, which the caller compares with the slot's.
    pub slot_kind: u8,
    /// `y`, which for t = 1 is `s`.
    pub secret: RootSecret,
}

impl std::fmt::Debug for RootSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootSecret(..)")
    }
}

impl RootSecret {
    /// A new secret: `Scalar::from_bytes_mod_order_wide(getrandom[64])` (FS-31).
    ///
    /// # Errors
    ///
    /// [`KeyError::Random`], [`KeyError::Memory`], or `ZeroValue` for the one draw in 2^252 that
    /// reduces to zero.
    pub fn random() -> Result<Self, KeyError> {
        let mut wide = Zeroizing::new([0u8; 64]);
        random::fill(wide.as_mut_slice())?;
        Self::reduce(&wide)
    }

    /// The secret that 64 chosen bytes reduce to, for the test-vector runners only.
    ///
    /// # Errors
    ///
    /// As [`random`](Self::random), without the randomness.
    #[cfg(feature = "vectors")]
    pub fn from_wide(wide: &[u8; 64]) -> Result<Self, KeyError> {
        Self::reduce(wide)
    }

    fn reduce(wide: &[u8; 64]) -> Result<Self, KeyError> {
        let mut scalar = Zeroizing::new(Scalar::from_bytes_mod_order_wide(wide));
        let bytes = Zeroizing::new(scalar.to_bytes());
        zeroize::Zeroize::zeroize(&mut *scalar);
        Self::from_canonical(&bytes)
    }

    /// The secret whose `y` is `y`: canonical (`ShareInvalid`) and not zero (`ZeroValue`)
    /// (FS-43).
    fn from_canonical(y: &[u8; 32]) -> Result<Self, KeyError> {
        let canonical: Option<Scalar> = Scalar::from_canonical_bytes(*y).into();
        let Some(mut scalar) = canonical else {
            return Err(FormatError::ShareInvalid.into());
        };
        zeroize::Zeroize::zeroize(&mut scalar);
        check_nonzero::check_nonzero(y)?;
        sealed::new_with(|material| {
            *material = *y;
            Ok::<(), KeyError>(())
        })
        .map(Self)
    }

    /// The secret whose `y` is `y`, for the test-vector runners only.
    ///
    /// # Errors
    ///
    /// `ShareInvalid` for a scalar at or above the group order, `ZeroValue` for zero.
    #[cfg(feature = "vectors")]
    pub fn from_y(y: &[u8; 32]) -> Result<Self, KeyError> {
        Self::from_canonical(y)
    }

    /// A second secret with the same bytes, in a slot of its own.
    ///
    /// # Errors
    ///
    /// [`KeyError::Memory`] if no protected memory is free.
    pub fn duplicate(&self) -> Result<Self, KeyError> {
        self.0.duplicate().map(Self)
    }

    /// The root key `RK = KDF(s, -, kdf/root, vault_id)` (FS-31).
    ///
    /// # Errors
    ///
    /// [`MemError`] if no protected memory is free for the key.
    pub fn root_key(&self, vault_id: &VaultId) -> Result<KdfKey, MemError> {
        kdf::kdf(
            &self.0,
            None,
            KdfKeyLabel::Root,
            &KdfContext::new().field(vault_id.as_bytes()),
        )
    }

    /// `root_commit = KDF(RK, -, kdf/root-commit, vault_id)`, the public value the signed config
    /// holds so a recovered secret can be checked (FS-43).
    ///
    /// # Errors
    ///
    /// [`MemError`] if no protected memory is free.
    pub fn root_commit(&self, vault_id: &VaultId) -> Result<Hash32, MemError> {
        let root_key = self.root_key(vault_id)?;
        kdf::kdf(
            &root_key,
            None,
            CommitLabel::RootCommit,
            &KdfContext::new().field(vault_id.as_bytes()),
        )
    }

    /// Checks that this secret gives the `root_commit` of the signed config (FS-43).
    ///
    /// # Errors
    ///
    /// [`KeyError::Format`] with `RootCommit` for a secret of another vault or share set,
    /// [`KeyError::Memory`] if no protected memory is free.
    pub fn check_commit(&self, vault_id: &VaultId, root_commit: &Hash32) -> Result<(), KeyError> {
        if self.root_commit(vault_id)? == *root_commit {
            Ok(())
        } else {
            Err(FormatError::RootCommit.into())
        }
    }

    /// Seals the share `u8 x ‖ u8 slot_kind ‖ y` under `wrapping` and `aad` (section 9.1, a
    /// 106-byte wrap), with a hedged nonce. The plaintext is built in protected memory.
    ///
    /// # Errors
    ///
    /// [`ShareSealError::Memory`] if no protected memory is free for the plaintext,
    /// [`ShareSealError::Seal`] if the seal fails.
    pub fn seal_share(
        &self,
        wrapping: &SealKey,
        aad: &Aad,
        x: NonZeroU8,
        slot_kind: u8,
    ) -> Result<Vec<u8>, ShareSealError> {
        let mut plaintext =
            SecretBuf::try_zeroed(SHARE_PLAINTEXT_LEN).map_err(ShareSealError::Memory)?;
        let bytes = plaintext.as_mut_slice();
        bytes[0] = x.get();
        bytes[1] = slot_kind;
        bytes[2..].copy_from_slice(sealed::material(&self.0));
        cx_aead::seal(wrapping, aad, plaintext.as_slice(), NonceKind::Hedged)
            .map_err(ShareSealError::Seal)
    }

    /// Opens a share wrap and checks its layout and scalar (FS-43).
    ///
    /// # Errors
    ///
    /// [`KeyError::Format`] with `Decrypt` (any failed authentication), `Truncated` or
    /// `TrailingBytes` (a plaintext that is not 34 bytes), `ShareInvalid` (`x` of 0, or a `y`
    /// at or above the group order) or `ZeroValue` (`y` of 0); [`KeyError::Memory`] if no
    /// protected memory is free.
    pub fn open_share(
        wrapping: &SealKey,
        aad: &Aad,
        sealed: &[u8],
    ) -> Result<OpenedShare, KeyError> {
        let plaintext = cx_aead::open(wrapping, aad, sealed).map_err(|error| match error {
            OpenError::Format(format) => KeyError::Format(format),
            OpenError::Memory(memory) => KeyError::Memory(memory),
        })?;
        let bytes = plaintext.as_slice();
        if bytes.len() < SHARE_PLAINTEXT_LEN {
            return Err(FormatError::Truncated.into());
        }
        if bytes.len() > SHARE_PLAINTEXT_LEN {
            return Err(FormatError::TrailingBytes.into());
        }
        let x = NonZeroU8::new(bytes[0]).ok_or(FormatError::ShareInvalid)?;
        let mut y = Zeroizing::new([0u8; 32]);
        y.copy_from_slice(&bytes[2..]);
        Ok(OpenedShare {
            x,
            slot_kind: bytes[1],
            secret: Self::from_canonical(&y)?,
        })
    }

    /// The bytes of `y`, for the recovery text (section 9.2) inside this crate only.
    pub(crate) fn y(&self) -> &[u8; 32] {
        sealed::material(&self.0)
    }

    /// A secret from a canonical `y`, for the recovery text inside this crate only.
    pub(crate) fn from_y_bytes(y: &[u8; 32]) -> Result<Self, KeyError> {
        Self::from_canonical(y)
    }
}

/// One share offered to [`combine`]: the clear fields of its slot or sheet and its secret.
#[derive(Debug)]
pub struct ShareToCombine<'a> {
    /// `share_set_id`.
    pub share_set_id: ShareSetId,
    /// `share_set_version`.
    pub version: ShareSetVersion,
    /// The share's index `x`.
    pub x: NonZeroU8,
    /// The threshold `t` of the set.
    pub t: NonZeroU8,
    /// The number of shares `n` of the set.
    pub n: NonZeroU8,
    /// The share's `y` as a secret.
    pub secret: &'a RootSecret,
}

/// The most shares a set has (FS-45).
const MAX_SHARES: u8 = 16;

/// Combines shares into the root secret (FS-43), which Phase 1 can do only for t = 1.
///
/// The checks run in the order of FS-43: every `x` is in `1..=n` and no two are equal
/// (`ShareInvalid`; also `n` above 16, `t` above `n`, no shares), then all shares carry the same
/// set, version, `t` and `n` (`ShareMix`), then the threshold: above 1 is `Feature` (a later
/// item), and with t = 1 every share's `y` is the secret, so shares that differ are
/// `ShareInvalid`. The caller checks the result against `root_commit` with
/// [`RootSecret::check_commit`].
///
/// # Errors
///
/// As above, and [`KeyError::Memory`] if no protected memory is free for the result.
pub fn combine(shares: &[ShareToCombine<'_>]) -> Result<RootSecret, KeyError> {
    let Some(first) = shares.first() else {
        return Err(FormatError::ShareInvalid.into());
    };
    for (position, share) in shares.iter().enumerate() {
        if share.n.get() > MAX_SHARES
            || share.x > share.n
            || share.t > share.n
            || shares[..position].iter().any(|other| other.x == share.x)
        {
            return Err(FormatError::ShareInvalid.into());
        }
    }
    if shares.iter().any(|share| {
        share.share_set_id != first.share_set_id
            || share.version != first.version
            || share.t != first.t
            || share.n != first.n
    }) {
        return Err(FormatError::ShareMix.into());
    }
    if first.t.get() > 1 {
        return Err(FormatError::Feature.into());
    }
    if shares.iter().any(|share| {
        !bool::from(sealed::material(&share.secret.0).ct_eq(sealed::material(&first.secret.0)))
    }) {
        return Err(FormatError::ShareInvalid.into());
    }
    first.secret.duplicate()
}

/// Why a share could not be sealed.
#[non_exhaustive]
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShareSealError {
    /// No protected memory for the plaintext.
    Memory(MemError),
    /// The seal itself failed.
    Seal(SealError),
}

impl std::fmt::Display for ShareSealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ShareSealError::Memory(_) => "no protected memory for the share",
            ShareSealError::Seal(_) => "the share did not seal",
        })
    }
}

impl std::error::Error for ShareSealError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ShareSealError::Memory(error) => Some(error),
            ShareSealError::Seal(error) => Some(error),
        }
    }
}

//! The root secret `s` (FS-31) and its share plaintext (FS-42, FS-43, section 9.2).

use std::num::NonZeroU8;

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, KeyError, SealKey};
use crypthix_crypto::label::{AadLabel, CommitLabel, KdfKeyLabel};
use crypthix_crypto::root_secret::RootSecret;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::VaultId;

/// The group order l, little endian.
const ELL: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn vault_id() -> VaultId {
    VaultId::try_from_bytes([3; 16]).expect("id")
}

fn y(low: u8) -> [u8; 32] {
    let mut y = [0u8; 32];
    y[0] = low;
    y
}

fn format(error: KeyError) -> FormatError {
    match error {
        KeyError::Format(format) => format,
        other => panic!("not a format error: {other:?}"),
    }
}

#[test]
fn a_scalar_at_or_above_the_group_order_is_not_a_share() {
    assert!(RootSecret::from_y(&y(1)).is_ok());
    let mut below = ELL;
    below[0] -= 1;
    assert!(RootSecret::from_y(&below).is_ok(), "l - 1 is canonical");
    assert_eq!(
        format(RootSecret::from_y(&ELL).expect_err("l")),
        FormatError::ShareInvalid
    );
    assert_eq!(
        format(RootSecret::from_y(&[0xff; 32]).expect_err("all ones")),
        FormatError::ShareInvalid
    );
    assert_eq!(
        format(RootSecret::from_y(&[0; 32]).expect_err("zero")),
        FormatError::ZeroValue
    );
}

#[test]
fn sampling_reduces_64_wide_bytes_mod_l_and_refuses_zero() {
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&ELL);
    assert_eq!(
        format(RootSecret::from_wide(&wide).expect_err("l is 0")),
        FormatError::ZeroValue
    );
    wide[0] += 1; // l + 1 reduces to 1
    let reduced = RootSecret::from_wide(&wide).expect("secret");
    let one = RootSecret::from_y(&y(1)).expect("secret");
    assert_eq!(
        reduced.root_key(&vault_id()).expect("key").to_bytes(),
        one.root_key(&vault_id()).expect("key").to_bytes()
    );
    let first = RootSecret::random().expect("secret");
    let second = RootSecret::random().expect("secret");
    assert_ne!(
        first.root_key(&vault_id()).expect("key").to_bytes(),
        second.root_key(&vault_id()).expect("key").to_bytes()
    );
}

#[test]
fn the_root_key_and_commit_follow_fs_31_and_fs_38() {
    let secret = RootSecret::from_y(&y(9)).expect("secret");
    let context = KdfContext::new().field(vault_id().as_bytes());
    let by_hand_key = kdf::kdf(
        &KdfKey::from_bytes(y(9)).expect("key"),
        None,
        KdfKeyLabel::Root,
        &context,
    )
    .expect("kdf");
    let root_key = secret.root_key(&vault_id()).expect("key");
    assert_eq!(root_key.to_bytes(), by_hand_key.to_bytes());
    let commit = kdf::kdf(&by_hand_key, None, CommitLabel::RootCommit, &context).expect("kdf");
    assert_eq!(secret.root_commit(&vault_id()).expect("commit"), commit);
}

fn share_aad() -> Aad {
    Aad::new(AadLabel::ShareSlot).field(&[1; 16])
}

#[test]
fn a_share_plaintext_round_trips_with_its_index_and_kind() {
    let wrapping = SealKey::random().expect("key");
    let secret = RootSecret::from_y(&y(5)).expect("secret");
    let sealed = secret
        .seal_share(&wrapping, &share_aad(), NonZeroU8::new(2).expect("x"), 1)
        .expect("seals");
    assert_eq!(
        sealed.len(),
        106,
        "72 bytes of overhead and 34 of plaintext"
    );
    let opened = RootSecret::open_share(&wrapping, &share_aad(), &sealed).expect("opens");
    assert_eq!((opened.x.get(), opened.slot_kind), (2, 1));
    assert_eq!(
        opened.secret.root_key(&vault_id()).expect("key").to_bytes(),
        secret.root_key(&vault_id()).expect("key").to_bytes()
    );
    let other_aad = Aad::new(AadLabel::ShareSlot).field(&[2; 16]);
    assert_eq!(
        format(RootSecret::open_share(&wrapping, &other_aad, &sealed).expect_err("fails")),
        FormatError::Decrypt
    );
}

#[test]
fn a_share_plaintext_with_a_bad_index_scalar_or_length_is_refused() {
    let wrapping = SealKey::random().expect("key");
    let nonce = [7u8; 24];
    let seal =
        |plaintext: &[u8]| cx_aead::seal_with_nonce(&wrapping, &share_aad(), plaintext, &nonce);
    let plaintext = |x: u8, kind: u8, scalar: &[u8; 32]| {
        let mut bytes = vec![x, kind];
        bytes.extend_from_slice(scalar);
        bytes
    };
    let open = |sealed: &[u8]| {
        format(RootSecret::open_share(&wrapping, &share_aad(), sealed).expect_err("fails"))
    };
    assert!(
        RootSecret::open_share(&wrapping, &share_aad(), &seal(&plaintext(1, 1, &y(1)))).is_ok()
    );
    assert_eq!(
        open(&seal(&plaintext(0, 1, &y(1)))),
        FormatError::ShareInvalid,
        "x = 0"
    );
    assert_eq!(
        open(&seal(&plaintext(1, 1, &ELL))),
        FormatError::ShareInvalid,
        "y = l"
    );
    assert_eq!(
        open(&seal(&plaintext(1, 1, &[0; 32]))),
        FormatError::ZeroValue,
        "y = 0"
    );
    assert_eq!(
        open(&seal(&plaintext(1, 1, &y(1))[..33])),
        FormatError::Truncated
    );
    let mut long = plaintext(1, 1, &y(1));
    long.push(0);
    assert_eq!(open(&seal(&long)), FormatError::TrailingBytes);
}

mod combine {
    use std::num::NonZeroU8;

    use crypthix_crypto::key::KeyError;
    use crypthix_crypto::root_secret::{RootSecret, ShareToCombine, combine};
    use crypthix_types::format_error::FormatError;
    use crypthix_types::id::{ShareSetId, ShareSetVersion, VaultId};

    fn nz(value: u8) -> NonZeroU8 {
        NonZeroU8::new(value).expect("non-zero")
    }

    fn secret(byte: u8) -> RootSecret {
        let mut y = [0u8; 32];
        y[0] = byte;
        RootSecret::from_y(&y).expect("secret")
    }

    fn share(
        set: u8,
        version: u32,
        x: u8,
        t: u8,
        n: u8,
        secret: &RootSecret,
    ) -> ShareToCombine<'_> {
        ShareToCombine {
            share_set_id: ShareSetId::try_from_bytes([set; 16]).expect("id"),
            version: ShareSetVersion::try_new(version).expect("version"),
            x: nz(x),
            t: nz(t),
            n: nz(n),
            secret,
        }
    }

    fn error(shares: &[ShareToCombine<'_>]) -> FormatError {
        match combine(shares) {
            Err(KeyError::Format(format)) => format,
            other => panic!("expected a format error: {other:?}"),
        }
    }

    #[test]
    fn one_share_or_two_of_one_set_give_the_secret() {
        let s = secret(1);
        let vault = VaultId::try_from_bytes([3; 16]).expect("id");
        let one = combine(&[share(1, 1, 1, 1, 2, &s)]).expect("one");
        assert_eq!(
            one.root_commit(&vault).expect("c"),
            s.root_commit(&vault).expect("c")
        );
        assert!(combine(&[share(1, 1, 1, 1, 2, &s), share(1, 1, 2, 1, 2, &s)]).is_ok());
        assert!(
            one.check_commit(&vault, &s.root_commit(&vault).expect("c"))
                .is_ok()
        );
        let other = secret(2);
        assert_eq!(
            one.check_commit(&vault, &other.root_commit(&vault).expect("c")),
            Err(KeyError::Format(FormatError::RootCommit))
        );
    }

    #[test]
    fn the_rules_of_fs_43_each_have_their_error() {
        let (s, other) = (secret(1), secret(2));
        assert_eq!(error(&[]), FormatError::ShareInvalid, "no shares");
        assert_eq!(
            error(&[share(1, 1, 3, 1, 2, &s)]),
            FormatError::ShareInvalid,
            "x above n"
        );
        assert_eq!(
            error(&[share(1, 1, 1, 1, 2, &s), share(1, 1, 1, 1, 2, &s)]),
            FormatError::ShareInvalid,
            "a repeated x"
        );
        assert_eq!(
            error(&[share(1, 1, 1, 1, 17, &s)]),
            FormatError::ShareInvalid,
            "n above 16"
        );
        assert_eq!(
            error(&[share(1, 1, 1, 3, 2, &s)]),
            FormatError::ShareInvalid,
            "t above n"
        );
        assert!(combine(&[share(1, 1, 16, 1, 16, &s)]).is_ok(), "n at 16");
        assert_eq!(
            error(&[share(1, 1, 1, 1, 2, &s), share(2, 1, 2, 1, 2, &s)]),
            FormatError::ShareMix,
            "another set"
        );
        assert_eq!(
            error(&[share(1, 1, 1, 1, 2, &s), share(1, 2, 2, 1, 2, &s)]),
            FormatError::ShareMix,
            "another version"
        );
        assert_eq!(
            error(&[share(1, 1, 1, 1, 2, &s), share(1, 1, 2, 1, 3, &s)]),
            FormatError::ShareMix,
            "another n"
        );
        assert_eq!(
            error(&[share(1, 1, 1, 2, 3, &s)]),
            FormatError::Feature,
            "t above 1"
        );
        assert_eq!(
            error(&[share(1, 1, 1, 1, 2, &s), share(1, 1, 2, 1, 2, &other)]),
            FormatError::ShareInvalid,
            "t = 1 shares are all the secret"
        );
    }
}

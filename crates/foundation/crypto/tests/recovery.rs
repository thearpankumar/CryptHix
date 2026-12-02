//! The printed recovery share (FS-45, section 9.2): SLIP-39 words with an RS1024 checksum whose
//! customisation string is `crypthix-v0` and the `vault_id`.

use std::num::NonZeroU8;

use crypthix_crypto::key::KeyError;
use crypthix_crypto::recovery::{self, RecoveryMeta};
use crypthix_crypto::root_secret::RootSecret;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{ShareSetId, ShareSetVersion, VaultId};

fn vault_id() -> VaultId {
    VaultId::try_from_bytes([3; 16]).expect("id")
}

fn nz(value: u8) -> NonZeroU8 {
    NonZeroU8::new(value).expect("non-zero")
}

fn meta() -> RecoveryMeta {
    RecoveryMeta {
        share_set_id: ShareSetId::try_from_bytes([0x11; 16]).expect("id"),
        version: ShareSetVersion::try_new(1).expect("version"),
        x: nz(1),
        t: nz(1),
        n: nz(2),
    }
}

fn y_one() -> [u8; 32] {
    let mut y = [0u8; 32];
    y[0] = 1;
    y
}

/// Computed by a separate program (Python) from the SLIP-39 specification's checksum and the
/// layout of FS-45, for y = 1, share set 0x11.., version 1, x 1, t 1, n 2, vault 0x03...
const KNOWN: &str = "beard email beard email beard email \
beard email beard email beard email \
beard academic academic acid acrobat again \
category easy academic academic academic academic \
academic academic academic academic academic academic \
academic academic academic academic academic academic \
academic academic academic academic academic academic \
academic academic mouse software task";

fn text(secret_y: &[u8; 32], meta: &RecoveryMeta) -> String {
    let buf = recovery::encode_with_y(secret_y, meta, &vault_id()).expect("encodes");
    String::from_utf8(buf.as_slice().to_vec()).expect("utf8")
}

fn format(error: KeyError) -> FormatError {
    match error {
        KeyError::Format(format) => format,
        other => panic!("not a format error: {other:?}"),
    }
}

#[test]
fn a_known_sheet_matches_the_independent_computation_and_has_47_words() {
    let written = text(&y_one(), &meta());
    assert_eq!(written, KNOWN);
    assert_eq!(written.split(' ').count(), 47);
}

#[test]
fn a_sheet_round_trips_to_the_same_secret_and_fields() {
    let secret = RootSecret::from_y(&y_one()).expect("secret");
    let buf = recovery::encode(&secret, &meta(), &vault_id()).expect("encodes");
    let sheet = String::from_utf8(buf.as_slice().to_vec()).expect("utf8");
    let (got_meta, got_secret) = recovery::decode(&sheet, &vault_id()).expect("decodes");
    assert_eq!(got_meta, meta());
    assert_eq!(
        got_secret.root_commit(&vault_id()).expect("commit"),
        secret.root_commit(&vault_id()).expect("commit")
    );
    let spaced = format!("  {}\n", sheet.to_uppercase().replace(' ', "  \t"));
    assert!(
        recovery::decode(&spaced, &vault_id()).is_ok(),
        "case and spacing are ignored"
    );
}

#[test]
fn the_wrong_vault_a_changed_word_or_a_wrong_length_is_a_checksum_error() {
    let other = VaultId::try_from_bytes([4; 16]).expect("id");
    let checksum =
        |sheet: &str, vault: &VaultId| format(recovery::decode(sheet, vault).expect_err("fails"));
    assert_eq!(
        checksum(KNOWN, &other),
        FormatError::Checksum,
        "another vault's sheet"
    );
    for index in [0usize, 20, 43, 44, 46] {
        let mut words: Vec<&str> = KNOWN.split(' ').collect();
        words[index] = if words[index] == "acid" {
            "acne"
        } else {
            "acid"
        };
        assert_eq!(
            checksum(&words.join(" "), &vault_id()),
            FormatError::Checksum,
            "word {index}"
        );
    }
    let words: Vec<&str> = KNOWN.split(' ').collect();
    assert_eq!(
        checksum(&words[..46].join(" "), &vault_id()),
        FormatError::Checksum
    );
    assert_eq!(
        checksum(&format!("{KNOWN} acid"), &vault_id()),
        FormatError::Checksum
    );
    assert_eq!(
        checksum(&KNOWN.replacen("beard", "beardx", 1), &vault_id()),
        FormatError::Checksum
    );
    assert_eq!(checksum("", &vault_id()), FormatError::Checksum);
}

#[test]
fn a_sheet_with_a_good_checksum_but_bad_fields_or_scalar_is_refused_after_it() {
    let refuse = |y: &[u8; 32], mut meta: RecoveryMeta, change: &dyn Fn(&mut RecoveryMeta)| {
        change(&mut meta);
        format(recovery::decode(&text(y, &meta), &vault_id()).expect_err("refused"))
    };
    let ell = {
        let mut bytes = [0u8; 32];
        bytes[..16].copy_from_slice(&[
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14,
        ]);
        bytes[31] = 0x10;
        bytes
    };
    let keep = |_: &mut RecoveryMeta| {};
    assert_eq!(
        refuse(&ell, meta(), &keep),
        FormatError::ShareInvalid,
        "y = l"
    );
    assert_eq!(
        refuse(&[0; 32], meta(), &keep),
        FormatError::ZeroValue,
        "y = 0"
    );
    assert_eq!(
        refuse(&y_one(), meta(), &|m| m.x = nz(3)),
        FormatError::ShareInvalid,
        "x > n"
    );
    assert_eq!(
        refuse(&y_one(), meta(), &|m| m.t = nz(3)),
        FormatError::ShareInvalid,
        "t > n"
    );
    assert_eq!(
        refuse(&y_one(), meta(), &|m| m.n = nz(17)),
        FormatError::ShareInvalid,
        "n > 16"
    );
}

#[test]
fn a_writer_refuses_the_fields_a_reader_rejects_at_their_edge() {
    let secret = RootSecret::from_y(&y_one()).expect("secret");
    let with = |x: u8, t: u8, n: u8| RecoveryMeta {
        x: nz(x),
        t: nz(t),
        n: nz(n),
        ..meta()
    };
    let write = |meta: &RecoveryMeta| recovery::encode(&secret, meta, &vault_id()).map(|_| ());
    // The widest sheets that read back are written.
    for ok in [with(16, 16, 16), with(1, 1, 1), with(2, 2, 2)] {
        write(&ok).expect("a sheet the reader accepts");
        let sheet = String::from_utf8(
            recovery::encode(&secret, &ok, &vault_id())
                .expect("writes")
                .as_slice()
                .to_vec(),
        )
        .expect("utf8");
        assert_eq!(recovery::decode(&sheet, &vault_id()).expect("reads").0, ok);
    }
    // One past each bound is refused, as the reader does.
    for bad in [
        with(1, 1, 17),
        with(3, 1, 2),
        with(1, 3, 2),
        with(17, 1, 16),
    ] {
        assert_eq!(
            write(&bad),
            Err(KeyError::Format(FormatError::ShareInvalid)),
            "{bad:?}"
        );
    }
}

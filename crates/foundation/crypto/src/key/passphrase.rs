//! A user passphrase in protected memory.

use std::fmt;

use zeroize::Zeroize;

use crate::secure_mem::{MemError, SecretBuf};

/// A passphrase, the input of [`argon2id::derive`](crate::argon2id::derive).
///
/// Its bytes live in a [`SecretBuf`]: protected, wiped when dropped, and never printed. The bytes
/// are used as given: the caller decides any Unicode normalization.
pub struct Passphrase(SecretBuf);

impl Passphrase {
    /// Copies the passphrase into protected memory and wipes `text`, whether or not the copy
    /// could be made.
    ///
    /// # Errors
    ///
    /// The [`MemError`] of [`SecretBuf::try_copy_from`] if no protected memory for the copy can
    /// be had. `text` is wiped before the error is returned.
    pub fn new(mut text: String) -> Result<Self, MemError> {
        let copy = SecretBuf::try_copy_from(text.as_bytes());
        text.zeroize();
        copy.map(Self)
    }

    /// Copies the passphrase into protected memory in Unicode normalization form NFKC and wipes
    /// `text` (section 9.1), so a passphrase typed on one keyboard or system opens on another
    /// whichever way it composes accents or width forms. Nothing else changes: no trimming, no
    /// case folding, no check of length. Use this for every passphrase of a share slot; `new`
    /// keeps the bytes as given, for the Argon2id test vectors.
    ///
    /// The normalized form is written straight into the buffer, never into a `String` of its
    /// own. The normalizer's small working buffers (a few characters on the stack) are not
    /// wiped, which the threat model records with the other residuals of passphrase handling.
    ///
    /// # Errors
    ///
    /// The [`MemError`] of [`SecretBuf::try_zeroed`] if no protected memory can be had. `text`
    /// is wiped before the error is returned.
    pub fn new_normalized(mut text: String) -> Result<Self, MemError> {
        use unicode_normalization::UnicodeNormalization;

        let length: usize = text.nfkc().map(char::len_utf8).sum();
        let buffer = SecretBuf::try_zeroed(length).map(|mut buffer| {
            let out = buffer.as_mut_slice();
            let mut at = 0;
            for character in text.nfkc() {
                at += character.encode_utf8(&mut out[at..]).len();
            }
            buffer
        });
        text.zeroize();
        buffer.map(Self)
    }

    /// The passphrase bytes.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_normalized_form_is_nfkc_and_nothing_else() {
        let bytes = |text: &str| {
            Passphrase::new_normalized(text.to_owned())
                .expect("a buffer")
                .as_bytes()
                .to_vec()
        };
        assert_eq!(bytes("e\u{301}"), "\u{e9}".as_bytes(), "composed");
        assert_eq!(bytes("\u{e9}"), "\u{e9}".as_bytes());
        assert_eq!(bytes("\u{fb01}x"), b"fix", "compatibility: the ligature");
        assert_eq!(
            bytes("\u{ff21}\u{ff11}"),
            b"A1",
            "compatibility: full width"
        );
        assert_eq!(bytes("\u{2460}"), b"1", "compatibility: circled digit");
        assert_eq!(
            bytes("\u{1100}\u{1161}\u{11a8}"),
            "\u{ac01}".as_bytes(),
            "Hangul jamo"
        );
        assert_eq!(
            bytes(" a  b "),
            b" a  b ",
            "no trimming and no folding of case"
        );
        assert_eq!(bytes(""), b"");
        assert_eq!(bytes("hunter2"), b"hunter2");
    }

    #[test]
    fn keeps_the_bytes_and_never_prints_them() {
        let passphrase = Passphrase::new("hunter2".to_owned()).expect("a buffer");
        assert_eq!(passphrase.as_bytes(), b"hunter2");
        assert_eq!(format!("{passphrase:?}"), "Passphrase(..)");
    }
}

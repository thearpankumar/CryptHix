//! Wiping ordinary memory that held a secret for a moment (R-28).
//!
//! A typed passphrase or recovery text lives in a caller's `String` before it reaches protected
//! memory. These functions overwrite it with the `zeroize` crate's writes, which the compiler may
//! not remove, so an app that cannot use cryptography crates itself wipes through here.

use zeroize::Zeroize;

/// Overwrites `bytes` with zeros.
pub fn wipe(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// Overwrites the text and frees it, so a freed string leaves no copy of a secret behind.
pub fn wipe_string(mut text: String) {
    text.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_zero_after_a_wipe() {
        let mut bytes = *b"secret";
        wipe(&mut bytes);
        assert_eq!(bytes, [0; 6]);
    }

    #[test]
    fn an_empty_slice_and_an_empty_string_are_fine() {
        wipe(&mut []);
        wipe_string(String::new());
        wipe_string(String::from("secret"));
    }
}

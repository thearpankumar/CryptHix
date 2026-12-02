//! Crockford Base32 with its check symbol, for the `vault_id` printed on the recovery sheet
//! (FS-45) and typed back by a person (FS-02: compared by machine, on all 16 bytes).

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHECK: &[u8; 37] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";

/// 26 symbols for the 128 bits, then the check symbol (the value modulo 37).
#[must_use]
pub fn encode(id: &[u8; 16]) -> String {
    let mut value = u128::from_be_bytes(*id);
    let check = CHECK[usize::try_from(value % 37).unwrap_or(0)];
    let mut symbols = [0_u8; 26];
    for slot in symbols.iter_mut().rev() {
        *slot = ALPHABET[usize::try_from(value & 31).unwrap_or(0)];
        value >>= 5;
    }
    let mut out = String::with_capacity(27);
    out.extend(symbols.iter().map(|b| char::from(*b)));
    out.push(char::from(check));
    out
}

/// Reads the text back: case-insensitive, `I` and `L` as 1, `O` as 0, dashes ignored.
/// `None` for a wrong length, an unknown symbol, a first symbol above 7 (the value would not fit
/// 128 bits) or a wrong check symbol.
#[must_use]
pub fn decode(text: &str) -> Option<[u8; 16]> {
    let symbols: Vec<u8> = text
        .bytes()
        .filter(|b| *b != b'-')
        .map(|b| match b.to_ascii_uppercase() {
            b'I' | b'L' => b'1',
            b'O' => b'0',
            other => other,
        })
        .collect();
    if symbols.len() != 27 {
        return None;
    }
    let mut value: u128 = 0;
    for (i, symbol) in symbols[..26].iter().enumerate() {
        let digit = u128::try_from(ALPHABET.iter().position(|a| a == symbol)?).ok()?;
        if i == 0 && digit > 7 {
            return None;
        }
        value = (value << 5) | digit;
    }
    let check = CHECK[usize::try_from(value % 37).ok()?];
    (check == symbols[26]).then(|| value.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_and_one_have_known_text() {
        assert_eq!(encode(&[0; 16]), "000000000000000000000000000");
        let mut one = [0_u8; 16];
        one[15] = 1;
        assert_eq!(encode(&one), "000000000000000000000000011");
    }

    #[test]
    fn the_check_symbol_covers_the_remainder_classes() {
        let mut value = [0_u8; 16];
        value[15] = 36;
        assert_eq!(encode(&value), "00000000000000000000000014U");
    }

    #[test]
    fn round_trips_and_rejects_every_single_symbol_change() {
        let id: [u8; 16] = *b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10";
        let text = encode(&id);
        assert_eq!(decode(&text), Some(id));
        assert_eq!(decode(&text.to_lowercase()), Some(id));
        for at in 0..27 {
            for other in ALPHABET {
                let mut changed = text.clone().into_bytes();
                if changed[at] == *other {
                    continue;
                }
                changed[at] = *other;
                let changed = String::from_utf8(changed).expect("ascii");
                assert_ne!(decode(&changed), Some(id), "{changed}");
            }
        }
        assert_eq!(decode(&text[..26]), None);
        assert_eq!(decode("Z00000000000000000000000000"), None);
    }
}

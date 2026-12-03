//! Reading a passphrase without echo, and the floor on its strength (M-10).

use std::io::Read;

use crypthix_crypto::wipe::wipe;

/// The longest passphrase read: a line is read into a buffer of this capacity that never grows.
pub const MAX_BYTES: usize = 1024;

/// The weakest passphrase `init` takes, in estimated bits.
pub const MIN_BITS: f64 = 60.0;

/// Why a line was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InputError {
    /// No line before the end of input.
    Eof,
    /// Longer than [`MAX_BYTES`].
    TooLong,
    /// Not UTF-8.
    NotText,
    /// The user typed Ctrl-C at the prompt.
    Interrupted,
    /// The read failed.
    Io,
}

/// Reads one line from `input`, without its line end, into a string of fixed capacity.
///
/// It reads one byte at a time, so nothing past the line end is taken from the input and no
/// hidden buffer keeps a copy of the text; the bytes live in one buffer that never grows, an
/// erased character is zeroed where it was, and the buffer is wiped on every path; the string
/// returned is the one copy, for the caller to wipe.
///
/// # Errors
///
/// [`InputError`].
pub fn read_line(input: &mut dyn Read) -> Result<String, InputError> {
    read_line_with(input, false)
}

/// As [`read_line`], for a terminal in raw mode, where the program does the line editing: Enter
/// ends the line, Backspace and Ctrl-U edit it, Ctrl-D on an empty line is the end of input and
/// Ctrl-C is [`InputError::Interrupted`], so the caller can put the terminal back.
///
/// # Errors
///
/// [`InputError`].
pub fn read_line_editing(input: &mut dyn Read) -> Result<String, InputError> {
    read_line_with(input, true)
}

fn read_line_with(input: &mut dyn Read, editing: bool) -> Result<String, InputError> {
    let mut line = Line::new();
    let mut one = [0_u8; 1];
    let result = loop {
        match input.read(&mut one) {
            Ok(0) => {
                break if line.used == 0 {
                    Err(InputError::Eof)
                } else {
                    Ok(())
                };
            }
            Ok(_) if one[0] == b'\n' || (editing && one[0] == b'\r') => break Ok(()),
            Ok(_) if editing && one[0] == 0x03 => break Err(InputError::Interrupted),
            Ok(_) if editing && one[0] == 0x04 && line.used == 0 => break Err(InputError::Eof),
            Ok(_) if editing && (one[0] == 0x7f || one[0] == 0x08) => line.erase_char(),
            Ok(_) if editing && one[0] == 0x15 => line.clear(),
            Ok(_) => {
                if !line.push(one[0]) {
                    break Err(InputError::TooLong);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break Err(InputError::Io),
        }
    };
    wipe(&mut one);
    result?;
    if line.bytes().last() == Some(&b'\r') {
        line.erase_last();
    }
    if line.used > MAX_BYTES {
        return Err(InputError::TooLong);
    }
    // The one copy that leaves: a string of exactly the line's length, which the caller wipes.
    match std::str::from_utf8(line.bytes()) {
        Ok(text) => Ok(text.to_owned()),
        Err(_) => Err(InputError::NotText),
    }
}

/// A line being typed, in a buffer of fixed length that is never reallocated: the bytes in use
/// are `buf[..used]`, an erased byte is zeroed where it was, and the whole buffer is wiped when
/// the line is dropped.
struct Line {
    buf: Vec<u8>,
    used: usize,
}

impl Line {
    fn new() -> Self {
        Self {
            buf: vec![0; MAX_BYTES + 1],
            used: 0,
        }
    }

    fn bytes(&self) -> &[u8] {
        self.buf.get(..self.used).unwrap_or_default()
    }

    /// Adds a byte; `false` when the buffer is full.
    fn push(&mut self, byte: u8) -> bool {
        match self.buf.get_mut(self.used) {
            Some(slot) => {
                *slot = byte;
                self.used += 1;
                true
            }
            None => false,
        }
    }

    /// Erases the last byte, zeroing it; returns it.
    fn erase_last(&mut self) -> Option<u8> {
        let last = self.used.checked_sub(1)?;
        let byte = *self.buf.get(last)?;
        self.used = last;
        if let Some(erased) = self.buf.get_mut(last..=last) {
            wipe(erased);
        }
        Some(byte)
    }

    /// Erases the last character: its continuation bytes, then its lead byte.
    fn erase_char(&mut self) {
        while self.erase_last().is_some_and(|byte| byte & 0xC0 == 0x80) {}
    }

    /// Erases every byte.
    fn clear(&mut self) {
        wipe(&mut self.buf);
        self.used = 0;
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        wipe(&mut self.buf);
    }
}

/// Passphrases and phrases that every guessing list starts with. Each one found in a passphrase
/// is worth [`COMMON_BITS`] and its letters count for nothing more.
const COMMON: &[&str] = &[
    "correct horse battery staple",
    "password",
    "passw0rd",
    "letmein",
    "welcome",
    "iloveyou",
    "trustno1",
    "changeme",
    "sunshine",
    "princess",
    "football",
    "baseball",
    "superman",
    "hunter2",
    "dragon",
    "monkey",
    "master",
    "shadow",
    "secret",
    "admin",
    "login",
    "crypthix",
];

/// What a word of [`COMMON`] adds to the guess: about the rank of a short list.
const COMMON_BITS: f64 = 10.0;

/// Keyboard rows: a run along one is as easy to guess as the alphabet.
const ROWS: &[&str] = &["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];

/// Whether the characters `a` then `b` continue a run: the next or the previous code point, or
/// the next or previous key of a keyboard row.
fn continues(a: char, b: char) -> bool {
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    let step = u32::from(b).abs_diff(u32::from(a)) == 1;
    let row = ROWS.iter().any(|row| {
        row.find(a)
            .zip(row.find(b))
            .is_some_and(|(x, y)| x.abs_diff(y) == 1)
    });
    step || row
}

/// A rough guess of the bits of guessing work a typed passphrase takes.
///
/// The estimate is the number of characters that are not repeats, runs or known words, times
/// the log of the size of the character classes used (lower, upper, digit, other, wide). A
/// run of three or more characters that each continue the last (`abcd`, `4321`, `asdf`) counts
/// as two characters, a character seen before counts as a quarter, and each word of a short
/// list of famous passphrases counts as 10 bits. It is a floor against the careless,
/// not a measure of strength: a phrase that is famous and not in the list passes. The generated
/// passphrase of `init` is the one that is strong by construction.
#[must_use]
pub fn estimate_bits(text: &str) -> f64 {
    let lower = text.to_lowercase();
    let mut rest = lower.clone();
    let mut known = 0.0_f64;
    for word in COMMON {
        while let Some(at) = rest.find(word) {
            rest.replace_range(at..at + word.len(), "\u{0}");
            known += COMMON_BITS;
        }
    }
    let (mut lower_c, mut upper, mut digit, mut other, mut wide) =
        (false, false, false, false, false);
    for c in text.chars() {
        if c.is_ascii_lowercase() {
            lower_c = true;
        } else if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        } else if c.is_ascii() {
            other = true;
        } else {
            wide = true;
        }
    }
    let mut pool = 0.0_f64;
    for (present, size) in [
        (lower_c, 26.0),
        (upper, 26.0),
        (digit, 10.0),
        (other, 33.0),
        (wide, 100.0),
    ] {
        if present {
            pool += size;
        }
    }
    if pool == 0.0 {
        return 0.0;
    }
    let chars: Vec<char> = rest.chars().filter(|c| *c != '\u{0}').collect();
    let (mut effective, mut seen, mut at) = (0.0_f64, Vec::<char>::new(), 0_usize);
    while at < chars.len() {
        let mut end = at + 1;
        while end < chars.len() && continues(chars[end - 1], chars[end]) {
            end += 1;
        }
        if end - at >= 3 {
            // A run is a start and a step.
            effective += 2.0;
            seen.extend(&chars[at..end]);
            at = end;
            continue;
        }
        let c = chars[at];
        effective += if seen.contains(&c) { 0.25 } else { 1.0 };
        seen.push(c);
        at += 1;
    }
    known + effective * pool.log2()
}

/// Prompts on standard error and reads one secret line from standard input without echo.
///
/// On a terminal the echo and the terminal's own line editing and signals are switched off for
/// the read and put back by a guard, so they come back on every way out of this function,
/// including an error and an unwind; Ctrl-C arrives as a character and is
/// [`InputError::Interrupted`] instead of killing the process with the echo off. A signal that
/// cannot be caught (`SIGKILL`, and `SIGTERM` or `SIGHUP`, which this program does not handle)
/// still leaves the echo off, and `stty sane` puts it back. Standard input that is not a
/// terminal (a script, a pipe) is read as it is, one line for each call. The input is read from
/// a duplicate of the descriptor with no buffer of ours, so nothing past the line end is taken
/// and no copy stays in a buffer.
///
/// # Errors
///
/// [`InputError`].
pub fn prompt(text: &str) -> Result<String, InputError> {
    use std::io::Write;
    use std::os::fd::{AsFd, BorrowedFd};

    use rustix::termios::{
        LocalModes, OptionalActions, SpecialCodeIndex, Termios, isatty, tcgetattr, tcsetattr,
    };

    /// Puts the terminal's settings back when it is dropped.
    struct Restore<'fd> {
        fd: BorrowedFd<'fd>,
        saved: Termios,
    }

    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            let _ = tcsetattr(self.fd, OptionalActions::Flush, &self.saved);
            let _ = std::io::stderr().write_all(b"\n");
        }
    }

    let stdin = rustix::stdio::stdin();
    let mut file = std::fs::File::from(rustix::io::dup(stdin).map_err(|_| InputError::Io)?);
    let tty = isatty(file.as_fd());
    let _ = std::io::stderr().write_all(text.as_bytes());
    let _ = std::io::stderr().flush();
    if !tty {
        return read_line(&mut file);
    }
    let saved = tcgetattr(file.as_fd()).map_err(|_| InputError::Io)?;
    let mut silent = saved.clone();
    silent
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
    silent.special_codes[SpecialCodeIndex::VMIN] = 1;
    silent.special_codes[SpecialCodeIndex::VTIME] = 0;
    let fd = file.as_fd();
    let _restore = Restore { fd, saved };
    tcsetattr(fd, OptionalActions::Flush, &silent).map_err(|_| InputError::Io)?;
    read_line_editing(&mut &file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_erased_character_is_zeroed_where_it_was_and_a_dropped_line_is_wiped() {
        let mut line = Line::new();
        for byte in "ab\u{20ac}".bytes() {
            assert!(line.push(byte));
        }
        line.erase_char();
        assert_eq!(line.bytes(), b"ab");
        assert!(
            line.buf.iter().skip(2).all(|byte| *byte == 0),
            "erased bytes are zero"
        );
        line.erase_last();
        assert_eq!(line.buf.get(1), Some(&0));
        assert!(line.push(b'x'));
        line.clear();
        assert!(line.buf.iter().all(|byte| *byte == 0));
        for _ in 0..=MAX_BYTES {
            assert!(line.push(7));
        }
        assert!(!line.push(7), "the buffer never grows");
        assert_eq!(line.buf.len(), MAX_BYTES + 1);
    }

    #[test]
    fn reads_one_line_without_its_end() {
        let mut input: &[u8] = b"first line\r\nsecond\n";
        assert_eq!(read_line(&mut input).as_deref(), Ok("first line"));
        assert_eq!(read_line(&mut input).as_deref(), Ok("second"));
        assert_eq!(read_line(&mut input), Err(InputError::Eof));
    }

    #[test]
    fn a_last_line_with_no_end_is_read() {
        let mut input: &[u8] = b"tail";
        assert_eq!(read_line(&mut input).as_deref(), Ok("tail"));
    }

    #[test]
    fn a_line_over_the_cap_is_refused_at_exactly_one_byte_more() {
        let ok = vec![b'a'; MAX_BYTES];
        let mut input: &[u8] = &[ok.as_slice(), b"\n"].concat();
        assert_eq!(read_line(&mut input).map(|s| s.len()), Ok(MAX_BYTES));
        let long = vec![b'a'; MAX_BYTES + 1];
        let mut input: &[u8] = &[long.as_slice(), b"\n"].concat();
        assert_eq!(read_line(&mut input), Err(InputError::TooLong));
    }

    #[test]
    fn invalid_utf8_is_refused() {
        let mut input: &[u8] = b"\xff\xfe\n";
        assert_eq!(read_line(&mut input), Err(InputError::NotText));
    }

    #[test]
    fn weak_passphrases_fall_below_the_floor() {
        for weak in [
            "",
            "password",
            "password1234",
            "aaaaaaaaaaaaaaaaaaaa",
            "12345678901234",
            // Famous, sequential and keyboard-run passphrases that a plain count of characters
            // and classes would rate at 60 to 120 bits.
            "correct horse battery staple",
            "Password1234567890",
            "abcdefghijklm",
            "abcdefghijklmnopqrstuvwxyz",
            "qwertyuiopasdf",
            "qwertyuiopasdfghjkl",
            "zyxwvutsrqponmlkji",
            "1qaz2wsx3edc",
        ] {
            assert!(
                estimate_bits(weak) < MIN_BITS,
                "{weak}: {}",
                estimate_bits(weak)
            );
        }
    }

    #[test]
    fn long_passphrases_pass() {
        for strong in [
            "violet kettle sparrow mosaic lantern",
            "plum-vacuum-orbit-tangle-92",
            "kq7Vn2xLp9Zs4Wd8Bm",
            "tdq4-mrn7-xk2j-p9wc-h3vs",
        ] {
            assert!(
                estimate_bits(strong) >= MIN_BITS,
                "{strong}: {}",
                estimate_bits(strong)
            );
        }
    }

    #[test]
    fn a_run_adds_a_start_and_a_step_and_a_known_word_adds_a_fixed_amount() {
        let pool = 26.0_f64.log2();
        assert!((estimate_bits("abcdefgh") - 2.0 * pool).abs() < 1e-9);
        assert!((estimate_bits("hgfedcba") - 2.0 * pool).abs() < 1e-9);
        assert!((estimate_bits("password") - COMMON_BITS).abs() < 1e-9);
        // Two characters are not a run.
        assert!((estimate_bits("ab") - 2.0 * pool).abs() < 1e-9);
    }

    #[test]
    fn the_terminal_reader_edits_the_line_and_stops_on_ctrl_c() {
        let mut input: &[u8] = b"abc\x7fd\x08\x08xy\r";
        assert_eq!(read_line_editing(&mut input).as_deref(), Ok("axy"));
        let mut input: &[u8] = b"wrong\x15right\n";
        assert_eq!(read_line_editing(&mut input).as_deref(), Ok("right"));
        let mut input: &[u8] = b"abc\x03def\n";
        assert_eq!(read_line_editing(&mut input), Err(InputError::Interrupted));
        let mut input: &[u8] = b"\x04";
        assert_eq!(read_line_editing(&mut input), Err(InputError::Eof));
        // Backspace removes a whole character, not one byte of it.
        let mut input: &[u8] = "abc\u{e9}\x7f\n".as_bytes();
        assert_eq!(read_line_editing(&mut input).as_deref(), Ok("abc"));
        // A cooked read keeps these bytes as they are.
        let mut input: &[u8] = b"a\x03b\n";
        assert_eq!(read_line(&mut input).map(|s| s.len()), Ok(3));
    }
}

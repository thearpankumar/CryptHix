//! Reading a passphrase without echo, and the floor on its strength (M-10).

use std::io::Read;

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
    /// The read failed.
    Io,
}

/// Reads one line from `input`, without its line end, into a string of fixed capacity.
///
/// It reads one byte at a time, so nothing past the line end is taken from the input and no
/// hidden buffer keeps a copy of the text; the bytes live in one vector that never grows and is
/// wiped on every error.
///
/// # Errors
///
/// [`InputError`].
pub fn read_line(input: &mut dyn Read) -> Result<String, InputError> {
    let mut bytes: Vec<u8> = Vec::with_capacity(MAX_BYTES + 1);
    let mut one = [0_u8; 1];
    let result = loop {
        match input.read(&mut one) {
            Ok(0) => {
                break if bytes.is_empty() {
                    Err(InputError::Eof)
                } else {
                    Ok(())
                };
            }
            Ok(_) if one[0] == b'\n' => break Ok(()),
            Ok(_) => {
                if bytes.len() == MAX_BYTES + 1 {
                    break Err(InputError::TooLong);
                }
                bytes.push(one[0]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break Err(InputError::Io),
        }
    };
    one[0] = 0;
    std::hint::black_box(&one);
    let finished = result.and_then(|()| {
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
        if bytes.len() > MAX_BYTES {
            Err(InputError::TooLong)
        } else {
            Ok(())
        }
    });
    match finished {
        Ok(()) => String::from_utf8(bytes).map_err(|error| {
            let mut bytes = error.into_bytes();
            wipe(&mut bytes);
            InputError::NotText
        }),
        Err(error) => {
            wipe(&mut bytes);
            Err(error)
        }
    }
}

fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY-free wipe: a volatile-style barrier is `black_box`, enough for a best effort here.
        *byte = 0;
    }
    std::hint::black_box(&bytes);
}

/// A rough guess of the bits of guessing work a typed passphrase takes.
#[must_use]
pub fn estimate_bits(text: &str) -> f64 {
    let mut pool = 0.0_f64;
    let (mut lower, mut upper, mut digit, mut other, mut wide) =
        (false, false, false, false, false);
    let mut seen: Vec<char> = Vec::new();
    for c in text.chars() {
        if c.is_ascii_lowercase() {
            lower = true;
        } else if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        } else if c.is_ascii() {
            other = true;
        } else {
            wide = true;
        }
        if !seen.contains(&c) {
            seen.push(c);
        }
    }
    for (present, size) in [
        (lower, 26.0),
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
    let length = text.chars().count();
    // Repeated characters add a quarter of their length: "aaaa..." is not strong.
    let distinct = f64::from(u32::try_from(seen.len()).unwrap_or(u32::MAX));
    let repeated = f64::from(u32::try_from(length - seen.len()).unwrap_or(u32::MAX));
    let effective = distinct + repeated / 4.0;
    effective * pool.log2()
}

/// Prompts on standard error and reads one secret line from standard input without echo.
///
/// On a terminal the echo is switched off for the read and restored afterwards, also on an
/// error. Standard input that is not a terminal (a script, a pipe) is read as it is, one line
/// for each call. The input is read from a duplicate of the descriptor with no buffer of ours,
/// so nothing past the line end is taken and no copy stays in a buffer.
///
/// # Errors
///
/// [`InputError`].
pub fn prompt(text: &str) -> Result<String, InputError> {
    use std::io::Write;
    use std::os::fd::AsFd;

    use rustix::termios::{LocalModes, OptionalActions, isatty, tcgetattr, tcsetattr};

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
    silent.local_modes.remove(LocalModes::ECHO);
    tcsetattr(file.as_fd(), OptionalActions::Flush, &silent).map_err(|_| InputError::Io)?;
    let result = read_line(&mut file);
    let _ = tcsetattr(file.as_fd(), OptionalActions::Flush, &saved);
    let _ = std::io::stderr().write_all(b"\n");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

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
        ] {
            assert!(estimate_bits(weak) < MIN_BITS, "{weak}");
        }
    }

    #[test]
    fn long_passphrases_pass() {
        for strong in [
            "correct horse battery staple",
            "Tr0ub4dor&3-xylophone-quartz",
            "kq7Vn2xLp9Zs4Wd8Bm",
        ] {
            assert!(estimate_bits(strong) >= MIN_BITS, "{strong}");
        }
    }
}
